"""
Give a path that ends the function with its own value its own ``return``.

Compilers emit one epilogue per function and jump to it from wherever the source says ``return``; in
the AIL graph that is a single block ``return eax`` with one predecessor per ``return`` statement,
each of which ends in ``eax = <value>; goto <return block>``.  Structured as it stands, the function
has to funnel everything to that one block, and the result is the deepest possible nesting::

    if (!h) { result = -1; }
    else {
        ...
        if (!a || !b) { FreeLibrary(h); result = -1; }
        else {
            ...
            while (true) {
                if (i >= n) { FreeLibrary(h); result = 0; break; }
                ...
                    if (!p) { FreeLibrary(h); result = -1; break; }
            }
        }
    }
    return result;

where the source has five plain ``return`` statements.  The decompiler has a pass for this
(``EagerReturnsSimplifier``), but it runs on the fresh AIL graph, where the return block of a
devirtualised function is still the VM's whole exit sequence, and it is switched off for functions
without recorded end points -- which a function assembled from a VM trace does not have.

This one runs on the final graph.  It looks at blocks that consist of nothing but ``return <reg>``
and at their predecessors that end in ``<reg> = <value>; goto`` -- exactly the shape a ``return
<value>;`` in the source compiles to -- and turns each of those into ``return <value>``.  Once a
return block has lost a predecessor that way, a predecessor that reaches it through one arm of a
conditional jump gets a copy of the block of its own.  Everything else keeps the shared block: where
two paths simply meet again in front of a common ``return 0;`` (``if (c) A; else B; return 0;``)
there is nothing to gain from saying ``return 0;`` twice.

What is not done here: giving early exits out of loops (``if (failed) goto out; ... out: return;``)
their own return block.  It was tried; the structurer then takes one of the new return blocks for
the loop's successor and nests the rest of the function inside the loop.  Those gotos are replaced
after structuring instead, by :func:`replace_gotos_to_returns`.
"""
from typing import List, Optional
import logging

from ailment import Block
from ailment.expression import Const, Register
from ailment.statement import Assignment, ConditionalJump, Jump, Label, Return

_l = logging.getLogger(name=__name__)


def _pure_return(block) -> Optional[Return]:
    """The Return statement of a block that contains nothing else (labels aside), or None."""
    statements = getattr(block, "statements", None)
    if not statements:
        return None
    body = [s for s in statements if not isinstance(s, Label)]
    if len(body) != 1 or type(body[0]) is not Return:
        return None
    return body[0]


def _copy_return(ret: Return) -> Return:
    return Return(ret.idx, list(ret.ret_exprs), **ret.tags)


def _same_register(a, b) -> bool:
    return isinstance(a, Register) and isinstance(b, Register) and a.reg_offset == b.reg_offset and a.size == b.size


def _return_of_assigned_value(statements: List, ret: Return) -> Optional[List]:
    """
    `statements` (the trailing jump already removed) with its final ``reg = v`` and the ``return reg`` that
    follows merged into ``return v``; or None if the statements do not end that way.
    """
    if not statements or len(ret.ret_exprs) != 1:
        return None
    last = statements[-1]
    value = ret.ret_exprs[0]
    if type(last) is not Assignment or not _same_register(last.dst, value) \
            or getattr(last.src, "bits", None) != value.bits:
        return None
    new_ret = _copy_return(ret)
    new_ret.ret_exprs = [last.src]  # ``eax = v; return eax`` returns v, whatever v reads
    return statements[:-1] + [new_ret]


def duplicate_returns(graph) -> int:
    """
    Rewrite the AIL graph in place.

    :return: The number of return statements added (0 when nothing changed).
    """
    added = 0
    next_idx = 1 + max((n.idx for n in graph.nodes() if isinstance(getattr(n, "idx", None), int)), default=0)

    for block in list(graph.nodes()):
        if block not in graph or graph.out_degree(block) != 0:
            continue
        ret = _pure_return(block)
        if ret is None:
            continue
        preds = [p for p in graph.predecessors(block) if p is not block]
        if len(preds) < 2 or len(preds) != graph.in_degree(block):
            continue

        # the paths that set the value and come straight here
        merged = 0
        for pred in preds:
            if graph.out_degree(pred) != 1:
                continue
            statements = list(getattr(pred, "statements", None) or [])
            if statements and type(statements[-1]) is Jump:
                statements.pop()
            new_statements = _return_of_assigned_value(statements, ret)
            if new_statements is None:
                continue
            pred.statements = new_statements
            graph.remove_edge(pred, block)
            merged += 1
        added += merged
        if not merged:
            continue

        # the block is one of several returns now: an arm of a conditional jump that leads here may as well
        # have its own copy
        for pred in preds:
            if not graph.has_edge(pred, block) or graph.out_degree(pred) != 2:
                continue
            statements = list(getattr(pred, "statements", None) or [])
            last = statements[-1] if statements else None
            if type(last) is not ConditionalJump:
                continue
            true_here = isinstance(last.true_target, Const) and last.true_target.value == block.addr \
                and last.true_target_idx in (None, block.idx)
            false_here = isinstance(last.false_target, Const) and last.false_target.value == block.addr \
                and last.false_target_idx in (None, block.idx)
            if true_here == false_here:
                continue  # cannot tell which arm it is
            clone = Block(block.addr, block.original_size, statements=[_copy_return(ret)], idx=next_idx)
            next_idx += 1
            new_jump = ConditionalJump(
                last.idx, last.condition, last.true_target, last.false_target,
                true_target_idx=clone.idx if true_here else last.true_target_idx,
                false_target_idx=clone.idx if false_here else last.false_target_idx,
                **last.tags)
            pred.statements = statements[:-1] + [new_jump]
            graph.add_edge(pred, clone)
            graph.remove_edge(pred, block)
            added += 1

        if graph.in_degree(block) == 0:
            graph.remove_node(block)
    if added:
        _l.debug("Gave %d paths their own return statement.", added)
    return added


def replace_gotos_to_returns(seq_node) -> int:
    """
    In structured code, turn every ``goto L;`` whose label stands in front of nothing but a ``return`` into
    that return statement, and drop the label once nothing jumps to it (in place).

    :param seq_node: The root of the structured tree.
    :return:         The number of gotos replaced.
    """
    from .sequence_walker import SequenceWalker  # pylint:disable=import-outside-toplevel

    blocks: List[Block] = []

    def collect(block, **kwargs):  # pylint:disable=unused-argument
        blocks.append(block)

    SequenceWalker(handlers={Block: collect}).walk(seq_node)

    returning = {}
    for block in blocks:
        ret = _pure_return(block)
        if ret is not None:
            returning.setdefault(block.addr, []).append((block, ret))

    def target_of(block):
        statements = getattr(block, "statements", None)
        if not statements or type(statements[-1]) is not Jump:
            return None
        target = statements[-1].target
        if not (isinstance(target, Const) and isinstance(target.value, int)):
            return None
        candidates = returning.get(target.value)
        if not candidates:
            return None
        idx = statements[-1].target_idx
        if idx is not None:
            candidates = [c for c in candidates if c[0].idx == idx]
        return candidates[0] if len(candidates) == 1 else None

    replaced = 0
    for block in blocks:
        hit = target_of(block)
        if hit is None or hit[0] is block:
            continue
        block.statements = block.statements[:-1] + [_copy_return(hit[1])]
        replaced += 1
    if not replaced:
        return 0

    # labels nothing jumps to any more
    still_targeted = set()
    for block in blocks:
        for stmt in getattr(block, "statements", None) or ():
            if type(stmt) is Jump and isinstance(stmt.target, Const):
                still_targeted.add(stmt.target.value)
            elif type(stmt) is ConditionalJump:
                for target in (stmt.true_target, stmt.false_target):
                    if isinstance(target, Const):
                        still_targeted.add(target.value)
    for addr, entries in returning.items():
        if addr in still_targeted:
            continue
        for block, _ in entries:
            if any(isinstance(s, Label) for s in block.statements):
                block.statements = [s for s in block.statements if not isinstance(s, Label)]
    return replaced
