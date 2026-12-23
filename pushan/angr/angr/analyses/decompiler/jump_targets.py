"""
Make the target of every jump agree with the edge of the graph it stands for.

The blocks of a devirtualised function do not keep the addresses of the code they were lifted from:
the same native handler runs for many virtual instructions, so every block gets a synthetic address.
The edges of the AIL graph are right, and conditional jumps are rewritten to the new addresses, but
a block that simply continues somewhere else may still end in ``Goto(<address of the original
code>)``.  Most of the decompiler follows edges and never looks, with one important exception: when
a loop has several exits, the structurer searches the loop body for the jump *whose target is the
loop successor* in order to turn it into a ``break``.  It does not find these, drops the edge, and
the stale ``goto`` is later removed as redundant -- the output is a ``while (true)`` whose exit
paths fall through to the next iteration::

    while (true) {
        if (i >= n) { FreeLibrary(h); result = 0; }        /* no break */
        else { ... }
    }
    return result;

A block with one successor that ends in a jump to a constant goes to that successor, and a
conditional jump with two successors of which exactly one is named by a target goes to the other
successor with the other target; nothing else is touched.
"""
import logging

from ailment.expression import Const
from ailment.statement import Jump, ConditionalJump

_l = logging.getLogger(name=__name__)


def _names(target, target_idx, node) -> bool:
    return isinstance(target, Const) and target.value == node.addr and (target_idx is None or target_idx == node.idx)


def _const_like(target, value):
    return Const(target.idx, None, value, target.bits, **target.tags)


def retarget_jumps_to_successors(graph) -> int:
    """
    Rewrite stale jump targets in place (statement lists are replaced, statements are not mutated).

    :return: The number of blocks changed.
    """
    changed = 0
    for block in list(graph.nodes()):
        statements = getattr(block, "statements", None)
        if not statements:
            continue
        last = statements[-1]
        succs = list(graph.successors(block))
        new_last = None

        if type(last) is Jump and len(succs) == 1 and isinstance(last.target, Const):
            succ = succs[0]
            if last.target.value != succ.addr or last.target_idx != succ.idx:
                new_last = Jump(last.idx, _const_like(last.target, succ.addr), succ.idx, **last.tags)

        elif type(last) is ConditionalJump and len(succs) == 2 \
                and isinstance(last.true_target, Const) and isinstance(last.false_target, Const):
            a, b = succs
            true_hits = [n for n in (a, b) if _names(last.true_target, last.true_target_idx, n)]
            false_hits = [n for n in (a, b) if _names(last.false_target, last.false_target_idx, n)]
            if len(true_hits) == 1 and not false_hits:
                other = b if true_hits[0] is a else a
                new_last = ConditionalJump(
                    last.idx, last.condition, last.true_target, _const_like(last.false_target, other.addr),
                    true_target_idx=last.true_target_idx, false_target_idx=other.idx, **last.tags)
            elif len(false_hits) == 1 and not true_hits:
                other = b if false_hits[0] is a else a
                new_last = ConditionalJump(
                    last.idx, last.condition, _const_like(last.true_target, other.addr), last.false_target,
                    true_target_idx=other.idx, false_target_idx=last.false_target_idx, **last.tags)

        if new_last is not None:
            block.statements = statements[:-1] + [new_last]
            changed += 1
    if changed:
        _l.debug("Retargeted the final jump of %d blocks to their successors.", changed)
    return changed
