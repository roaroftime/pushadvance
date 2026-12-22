"""
Recover a branch condition that a virtual machine computed on its own stack.

See :mod:`._block_eval` for how.  This statement-level pass runs the block
evaluator on the block that ends in a conditional jump and, if the jump's
condition turns out to be a function of a few elementary comparisons over
values that are still available at the jump, replaces the condition with that
function -- typically a single comparison such as ``a < b``.

The rewrite is only made when it is an improvement: the new condition must be
smaller, or (same size) it must be expressed through flag-derived comparisons
where the old one read VM scratch state defined earlier in the block.

``VMConditionEvaluation`` handles the case in which everything the recovered
comparison reads is still intact at the jump.  ``VMConditionSnapshot`` handles
the rest: if a compared value has been overwritten since -- or might have been,
as with anything read through a pointer once another store has happened -- it
inserts ``tN = <read>`` where the value was read and compares ``tN``.
"""
import logging
from typing import Optional

from ailment.expression import Const, Expression
from ailment.statement import ConditionalJump

from .base import PeepholeOptimizationStmtBase, PeepholeOptimizationBlockBase
from ._block_eval import BlockEvaluator

l = logging.getLogger(name=__name__)

# Set by the tests, so that a bug surfaces instead of being logged and swallowed.
RAISE_ERRORS = False


def _node_count(expr, limit: int = 100000) -> int:
    """Number of expression nodes (iterative; stops counting at ``limit``)."""
    n = 0
    stack = [expr]
    while stack and n < limit:
        e = stack.pop()
        if not isinstance(e, Expression):
            continue
        n += 1
        ops = getattr(e, "operands", None)
        if ops:
            stack.extend(ops)
        for attr in ("operand", "addr", "dirty_expr", "cond", "iftrue", "iffalse"):
            o = getattr(e, attr, None)
            if o is not None:
                stack.append(o)
    return n


class VMConditionEvaluation(PeepholeOptimizationStmtBase):
    """Replace a VM-computed branch condition by the comparison it stands for."""

    __slots__ = ()

    NAME = "Evaluate VM-computed branch conditions"
    stmt_classes = (ConditionalJump,)

    def _read_ro(self, addr: int, size: int, endness: str) -> Optional[int]:
        """Value at a constant address, if it lies in read-only memory."""
        project = self.project
        if project is None:
            return None
        try:
            arch_end = project.arch.memory_endness
            if endness != getattr(arch_end, "value", arch_end) and endness != str(arch_end):
                return None
            sec = project.loader.find_section_containing(addr)
            if sec is None or not sec.is_readable or sec.is_writable:
                return None
            if not sec.contains_addr(addr + size - 1):
                return None
            return project.loader.memory.unpack_word(addr, size=size)
        except Exception:  # pylint:disable=broad-except
            return None

    def _is_static_addr(self, addr: int) -> bool:
        """Is this constant an address inside a loaded binary image?"""
        project = self.project
        if project is None:
            return False
        try:
            return project.loader.find_object_containing(addr) is not None
        except Exception:  # pylint:disable=broad-except
            return False

    def optimize(self, stmt: ConditionalJump, stmt_idx: int = None, block=None, **kwargs):
        try:
            return self._optimize(stmt, stmt_idx, block)
        except Exception:  # pylint:disable=broad-except
            if RAISE_ERRORS:
                raise
            # an optional readability pass must never take a multi-hour run down with it
            l.warning("VMConditionEvaluation failed on the block at %#x; leaving the condition as it is.",
                      getattr(block, "addr", 0), exc_info=True)
            return None

    def _optimize(self, stmt: ConditionalJump, stmt_idx, block):
        if block is None or stmt_idx is None:
            return None
        cond = stmt.condition
        if not isinstance(cond, Expression) or isinstance(cond, Const):
            return None
        if not 0 <= stmt_idx < len(block.statements):
            return None

        has_project = self.project is not None
        evaluator = BlockEvaluator(
            block,
            stmt_idx,
            read_ro=self._read_ro if has_project else None,
            is_static_addr=self._is_static_addr if has_project else None,
        )
        bit = evaluator.evaluate_bool(cond)
        if bit is None or not bit[0]:
            # unknown, or a constant (an opaque predicate: left for a dedicated pass)
            return None
        new_cond = evaluator.to_expr(bit, cond.tags)
        if new_cond is None or isinstance(new_cond, Const) or new_cond.likes(cond):
            return None

        old_size, new_size = _node_count(cond), _node_count(new_cond)
        better = new_size < old_size or (
            new_size == old_size and evaluator.used_block_defs and evaluator.uses_flag_atoms(bit)
        )
        if not better:
            return None

        return ConditionalJump(
            stmt.idx,
            new_cond,
            stmt.true_target,
            stmt.false_target,
            true_target_idx=stmt.true_target_idx,
            false_target_idx=stmt.false_target_idx,
            **stmt.tags,
        )


class VMConditionSnapshot(PeepholeOptimizationBlockBase):
    """Recover a VM-computed branch condition whose operands do not survive
    until the jump, by saving them in temporaries where they were read."""

    __slots__ = ()

    NAME = "Evaluate VM-computed branch conditions (with operand snapshots)"

    # shared with the statement-level pass
    _read_ro = VMConditionEvaluation._read_ro
    _is_static_addr = VMConditionEvaluation._is_static_addr

    def optimize(self, block, **kwargs):
        try:
            return self._optimize(block)
        except Exception:  # pylint:disable=broad-except
            if RAISE_ERRORS:
                raise
            l.warning("VMConditionSnapshot failed on the block at %#x; leaving it as it is.",
                      getattr(block, "addr", 0), exc_info=True)
            return None

    def _optimize(self, block):
        stmts = getattr(block, "statements", None)
        if not stmts or not isinstance(stmts[-1], ConditionalJump):
            return None
        idx = len(stmts) - 1
        stmt = stmts[idx]
        cond = stmt.condition
        if not isinstance(cond, Expression) or isinstance(cond, Const):
            return None
        old_size = _node_count(cond)
        if old_size <= 6:
            return None  # nothing a snapshot could pay for

        has_project = self.project is not None
        evaluator = BlockEvaluator(
            block,
            idx,
            read_ro=self._read_ro if has_project else None,
            is_static_addr=self._is_static_addr if has_project else None,
        )
        bit = evaluator.evaluate_bool(cond)
        if bit is None or not bit[0] or not evaluator.uses_flag_atoms(bit):
            return None
        snapshots: list = []
        new_cond = evaluator.to_expr(bit, cond.tags, snapshots=snapshots)
        if new_cond is None or isinstance(new_cond, Const) or not snapshots:
            # without snapshots this is the statement-level pass's case (taken or declined there)
            return None
        # each snapshot adds a statement of about three nodes
        if _node_count(new_cond) + 3 * len(snapshots) >= old_size:
            return None

        new_stmts = list(stmts)
        new_stmts[idx] = ConditionalJump(
            stmt.idx,
            new_cond,
            stmt.true_target,
            stmt.false_target,
            true_target_idx=stmt.true_target_idx,
            false_target_idx=stmt.false_target_idx,
            **stmt.tags,
        )
        # insert back to front so the recorded positions stay valid
        for at, assignment in sorted(snapshots, key=lambda item: -item[0]):
            new_stmts.insert(at, assignment)
        return block.copy(statements=new_stmts)
