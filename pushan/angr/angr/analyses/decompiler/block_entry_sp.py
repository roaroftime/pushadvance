"""
Recover the stack pointer at the entry of every block when the stack pointer tracker cannot.

Block-level simplification propagates each block on its own, starting from an initial state in
which the stack pointer is ``stack_base+0``.  That is only true for the entry block; for every
other block the propagator relies on the stack pointer tracker to say what the stack pointer is.
When the tracker gives up -- in a devirtualised VMProtect "ultra" function it does so at the first
VM exit, where the native stack pointer is reloaded from the VM context through a chain of NOR
gates -- each later block is silently simplified as if it began at ``stack_base+0``.  The blocks
then disagree about where the frame is: a local written through a pointer passed to a call in one
block is read from a different slot in the next one, and VM-private pushes land on top of real
locals.

A function-level propagation does carry the stack pointer (and the stack memory it is reloaded
from) across blocks.  It leaves the value as an unfolded expression over ``stack_base``, such as
``~((~stack_base | ~stack_base) + 0x38)``, so the expression is folded here by evaluating it for
several concrete stack bases and checking that the distance to the base is the same every time.
"""
from typing import Callable, Dict, Hashable, Iterable, Optional, Tuple
import logging

import ailment
from ailment import Expr, Stmt

from ...utils.constants import is_alignment_mask

_l = logging.getLogger(name=__name__)

# stack bases used for the n-point evaluation.  They differ in their low bits too, so that anything
# depending on how the stack happens to be aligned (other than the alignment the propagator itself
# ignores) is rejected, and they are far from both ends of the address space so that small offsets
# never wrap.
_SAMPLE_BASES = (0x0000_7FFE_F1E2_D3C8, 0x0000_1234_5678_9AE5, 0x0000_6A5B_4C3D_2E12, 0x0000_0BAD_F00D_CA3F)
MAX_ABS_OFFSET = 1 << 28
MAX_EXPR_NODES = 4096

BlockKey = Tuple[int, Optional[int]]


class _Unfoldable(Exception):
    pass


def _eval(expr, base: int, budget: list) -> int:
    budget[0] -= 1
    if budget[0] < 0:
        raise _Unfoldable()
    bits = getattr(expr, "bits", None)
    if not bits:
        raise _Unfoldable()
    mask = (1 << bits) - 1
    if isinstance(expr, Expr.StackBaseOffset):
        return (base + expr.offset) & mask
    if isinstance(expr, Expr.Const):
        if not isinstance(expr.value, int):
            raise _Unfoldable()
        return expr.value & mask
    if isinstance(expr, Expr.Convert):
        # only width changes that keep an address intact
        if expr.from_bits == expr.to_bits:
            return _eval(expr.operand, base, budget)
        raise _Unfoldable()
    if isinstance(expr, Expr.UnaryOp):
        v = _eval(expr.operand, base, budget)
        if expr.op == "BitwiseNeg":
            return ~v & mask
        if expr.op == "Neg":
            return -v & mask
        raise _Unfoldable()
    if isinstance(expr, Expr.BinaryOp):
        a_expr, b_expr = expr.operands
        if expr.op == "And":
            # the propagator treats aligning a stack address as the identity; do the same so that
            # the offsets recovered here agree with the ones block-level propagation derives
            for x, y in ((a_expr, b_expr), (b_expr, a_expr)):
                if isinstance(y, Expr.Const) and isinstance(y.value, int) and _is_sp_alignment_mask(y.value, bits) \
                        and not isinstance(x, Expr.Const):
                    return _eval(x, base, budget)
        a = _eval(a_expr, base, budget)
        b = _eval(b_expr, base, budget)
        if expr.op == "Add":
            return (a + b) & mask
        if expr.op == "Sub":
            return (a - b) & mask
        if expr.op == "And":
            return a & b
        if expr.op == "Or":
            return a | b
        if expr.op == "Xor":
            return a ^ b
        raise _Unfoldable()
    raise _Unfoldable()


def _is_sp_alignment_mask(value: int, bits: int) -> bool:
    return is_alignment_mask(value) and (value >> (bits - 1)) == 1


def fold_stack_offset(expr, bits: int) -> Optional[int]:
    """
    Fold an AIL expression over ``stack_base`` to a constant offset from the stack base.

    :return: The (signed) offset, or None if the expression is not ``stack_base + constant``.
    """
    if expr is None or getattr(expr, "bits", None) != bits:
        return None
    if isinstance(expr, Expr.StackBaseOffset):
        return expr.offset
    mask = (1 << bits) - 1
    offset = None
    for base in _SAMPLE_BASES:
        base &= mask if bits >= 64 else 0x7FFF_FFFF
        try:
            v = _eval(expr, base, [MAX_EXPR_NODES])
        except _Unfoldable:
            return None
        delta = (v - base) & mask
        if delta >> (bits - 1):
            delta -= 1 << bits
        if offset is None:
            offset = delta
        elif offset != delta:
            return None
    if offset is None or abs(offset) > MAX_ABS_OFFSET:
        return None
    return offset


def _first_real_statement(block):
    for stmt in block.statements:
        if not isinstance(stmt, Stmt.Label):
            return stmt
    return None


def tracker_is_blind(block, spt, sp_reg_offset: int) -> bool:
    """
    True if the stack pointer tracker has nothing to say about the stack pointer at the start of the block.
    """
    if spt is None:
        return True
    stmt = _first_real_statement(block)
    if stmt is None or getattr(stmt, "ins_addr", None) is None:
        return True
    try:
        return spt.offset_before(stmt.ins_addr, sp_reg_offset) is None
    except Exception:  # pylint:disable=broad-except
        return True


def entry_offsets_from_exits(graph, exit_offset: Callable[[Hashable], Optional[int]], blocks: Iterable) -> Dict:
    """
    The stack offset at the entry of each given block: the offset every predecessor leaves with, if all
    of them are known and agree.  Blocks for which that does not hold are left out.
    """
    result = {}
    for block in blocks:
        offsets = set()
        for pred in graph.predecessors(block):
            offsets.add(exit_offset(pred))
            if len(offsets) > 1:
                break
        if len(offsets) == 1:
            off = next(iter(offsets))
            if off is not None:
                result[block] = off
    return result


def _callee_cleanup(project, function, block) -> Optional[int]:
    """
    Bytes a callee-cleanup callee pops in addition to the return address, 0 if there is nothing to pop, or
    None if that cannot be told.
    """
    if not block.statements:
        return 0
    last = block.statements[-1]
    if not isinstance(last, Stmt.Call):
        return 0
    if project.arch.bits != 32 or project.arch.name != "X86":
        return 0
    target = last.target
    if not isinstance(target, Expr.Const):
        return None
    try:
        callee = project.kb.functions.function(addr=target.value)
    except Exception:  # pylint:disable=broad-except
        callee = None
    if callee is None or callee.calling_convention is None:
        return None
    if not callee.calling_convention.CALLEE_CLEANUP:
        return 0
    if callee.prototype is None:
        return None
    return project.arch.bytes * len(callee.prototype.args)


def recover_block_entry_sp(project, function, ail_graph, spt=None, ail_propagator_init_values=None) -> Dict[BlockKey, int]:
    """
    For every non-entry block whose entry stack pointer the tracker does not know, derive it from a
    function-level propagation.

    :return: A dict mapping (block address, block idx) to the offset of the stack pointer from the stack base at
             the entry of that block.  Blocks whose entry stack pointer could not be derived are absent.
    """
    sp_reg_offset = project.arch.sp_offset
    bits = project.arch.bits
    blind = [b for b in ail_graph.nodes() if ail_graph.in_degree(b) > 0 and tracker_is_blind(b, spt, sp_reg_offset)]
    if not blind:
        return {}

    rd = project.analyses.ReachingDefinitions(subject=function, func_graph=ail_graph, observe_all=False).model
    prop = project.analyses.Propagator(
        func=function,
        func_graph=ail_graph,
        reaching_definitions=rd,
        stack_pointer_tracker=spt,
        ail_propagator_init_values=ail_propagator_init_values,
    )
    sp_reg = Expr.Register(None, None, sp_reg_offset, bits)
    cache: Dict = {}

    def exit_offset(block) -> Optional[int]:
        if block in cache:
            return cache[block]
        off = None
        state = prop.model.states.get((block.addr, block.idx))
        if state is not None:
            value = state.load_register(sp_reg)
            expr = value.one_expr if value is not None else None
            off = fold_stack_offset(expr, bits)
            if off is not None:
                cleanup = _callee_cleanup(project, function, block)
                off = None if cleanup is None else off + cleanup
        cache[block] = off
        return off

    by_block = entry_offsets_from_exits(ail_graph, exit_offset, blind)
    result = {(b.addr, b.idx): off for b, off in by_block.items()}
    _l.info("Recovered the entry stack pointer of %d of %d blocks the tracker could not resolve.",
            len(result), len(blind))
    return result


def entry_sp_init_values(arch, block, sp_offset: int, base_init_values=None) -> dict:
    """
    Build the ``ail_propagator_init_values`` for a block-level propagation of `block` that starts with the stack
    pointer at ``stack_base + sp_offset``.
    """
    # imported here: these modules import the decompiler package
    import claripy  # pylint:disable=import-outside-toplevel
    from ...code_location import CodeLocation  # pylint:disable=import-outside-toplevel
    from ...knowledge_plugins.propagations.prop_value import PropValue, Detail  # pylint:disable=import-outside-toplevel

    codeloc = CodeLocation(block.addr, stmt_idx=0, ins_addr=block.addr)
    value = PropValue(
        claripy.BVV((0x7FFF_FF00 + sp_offset) & ((1 << arch.bits) - 1), arch.bits),
        offset_and_details={0: Detail(arch.bytes, Expr.StackBaseOffset(None, arch.bits, sp_offset), codeloc)},
    )
    regs = list(base_init_values["reg"]) if base_init_values else []
    stack = list(base_init_values["stack"]) if base_init_values else []
    regs.append((arch.sp_offset, value))
    return {"reg": regs, "stack": stack}
