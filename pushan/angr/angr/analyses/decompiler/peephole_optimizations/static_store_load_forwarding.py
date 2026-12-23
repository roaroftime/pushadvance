"""
Forward constants stored at static addresses to loads later in the same block.

Themida keeps its VM context in the data section, so a devirtualised block that wants the
address of a string does ::

    STORE(0x7ff75452ef16) = 0x7d67
    printf(Load(0x7ff75452ef16) + 0x7ff7544f42a9)

The propagator forwards values through registers and stack slots but not through global memory, so
the load survives to the output as ``g_7ff75452ef16 = 32103; printf(g_7ff75452ef16 + sub_...)``.
Within one block there is nothing to prove beyond straight-line order: a load of bytes that were
all written with constants earlier in the block, with nothing in between that could have written
them again, reads those constants.  "Nothing in between" means no call, no store through a pointer
and no statement this pass does not understand; stores to the stack cannot alias a static address.

Only constants are forwarded, so nothing has to be re-validated at the use, and the store itself
is kept: whether global memory is dead is not for a peephole to decide.
"""
from typing import Dict, List, Optional
import logging

from ailment import Expr, Stmt

from .base import PeepholeOptimizationBlockBase

_l = logging.getLogger(name=__name__)

RAISE_ERRORS = False  # set by the tests


def _children(node) -> Optional[list]:
    """The sub-expressions of a statement or expression, or None if its kind is not known here."""
    if isinstance(node, (Expr.Const, Expr.Tmp, Expr.Register, Expr.BasePointerOffset)):
        return []
    if isinstance(node, Expr.Load):
        return [node.addr] if node.guard is None and node.alt is None else None
    if isinstance(node, (Expr.UnaryOp, Expr.BinaryOp, Expr.TernaryOp, Expr.VEXCCallExpression)):
        return list(node.operands)
    if isinstance(node, Expr.ITE):
        return [node.cond, node.iftrue, node.iffalse]
    if isinstance(node, Expr.DirtyExpression):
        return [node.dirty_expr]
    if isinstance(node, Stmt.Call):
        out = [a for a in (node.args or [])]
        if isinstance(node.target, Expr.Expression):
            out.append(node.target)
        return out
    if isinstance(node, Stmt.Assignment):
        return [node.src]
    if isinstance(node, Stmt.Store):
        out = [node.addr, node.data]
        if node.guard is not None:
            out.append(node.guard)
        return out
    if isinstance(node, Stmt.ConditionalJump):
        return [x for x in (node.condition, node.true_target, node.false_target) if isinstance(x, Expr.Expression)]
    if isinstance(node, Stmt.Jump):
        return [node.target] if isinstance(node.target, Expr.Expression) else []
    if isinstance(node, Stmt.Return):
        return list(node.ret_exprs or [])
    if isinstance(node, Stmt.Label):
        return []
    return None


class _Scan:
    """Static loads in a statement, and whether it calls something or contains something unknown."""

    __slots__ = ("loads", "calls", "unknown")

    def __init__(self, stmt):
        self.loads: List[Expr.Load] = []
        self.calls = False
        self.unknown = False
        self._visit(stmt, 0)

    def _visit(self, node, depth):
        if depth > 200:
            self.unknown = True
            return
        if isinstance(node, Stmt.Call):
            self.calls = True
        children = _children(node)
        if children is None:
            self.unknown = True
            return
        if isinstance(node, Expr.Load) and isinstance(node.addr, Expr.Const) and isinstance(node.addr.value, int) \
                and isinstance(node.size, int):
            self.loads.append(node)
        for child in children:
            if isinstance(child, (Expr.Expression, Stmt.Call)):
                self._visit(child, depth + 1)
            elif child is not None:
                self.unknown = True


def forward_static_stores(statements: list) -> Optional[list]:
    """
    :return: The new statement list, or None if nothing changed.
    """
    known: Dict[int, int] = {}  # address -> byte, for bytes last written with a constant in this block
    out = None

    for idx, stmt in enumerate(statements):
        scan = _Scan(stmt)
        new_stmt = stmt

        if not scan.unknown and known:
            for load in scan.loads:
                addr, size = load.addr.value, load.size
                data = [known.get(addr + i) for i in range(size)]
                if any(b is None for b in data) or load.bits != size * 8:
                    continue
                if load.endness == "Iend_BE":
                    data.reverse()
                elif load.endness != "Iend_LE":
                    continue
                value = sum(b << (8 * i) for i, b in enumerate(data))
                const = Expr.Const(load.idx, None, value, load.bits, **load.tags)
                replaced, candidate = new_stmt.replace(load, const)
                if replaced and candidate is not None:
                    new_stmt = candidate

        if new_stmt is not stmt:
            if out is None:
                out = list(statements[:idx])
        if out is not None:
            out.append(new_stmt)

        # the statement's own effect on memory
        if scan.unknown or scan.calls:
            known.clear()
        elif isinstance(stmt, Stmt.Store):
            addr = stmt.addr
            if isinstance(addr, Expr.StackBaseOffset):
                pass  # the stack does not alias static addresses
            elif isinstance(addr, Expr.Const) and isinstance(addr.value, int) and isinstance(stmt.size, int):
                data = stmt.data
                if stmt.guard is None and isinstance(data, Expr.Const) and isinstance(data.value, int) \
                        and data.bits == stmt.size * 8 and stmt.endness in ("Iend_LE", "Iend_BE"):
                    raw = [(data.value >> (8 * i)) & 0xFF for i in range(stmt.size)]
                    if stmt.endness == "Iend_BE":
                        raw.reverse()
                    for i, b in enumerate(raw):
                        known[addr.value + i] = b
                else:
                    for i in range(stmt.size):
                        known.pop(addr.value + i, None)
            else:
                known.clear()  # a store through a pointer may hit anything
        elif not isinstance(stmt, (Stmt.Assignment, Stmt.Label, Stmt.ConditionalJump, Stmt.Jump, Stmt.Return)):
            known.clear()

    return out


class StaticStoreLoadForwarding(PeepholeOptimizationBlockBase):
    """Forward constants stored at static addresses to loads later in the same block."""

    __slots__ = ()

    NAME = "Forward constants stored at static addresses to later loads in the block"

    def optimize(self, block, **kwargs):  # pylint:disable=unused-argument
        try:
            new_statements = forward_static_stores(block.statements)
        except Exception:  # pylint:disable=broad-except
            if RAISE_ERRORS:
                raise
            _l.warning("Static store-to-load forwarding failed on block %#x; leaving it alone.", block.addr,
                       exc_info=True)
            return None
        if new_statements is None:
            return None
        return block.copy(statements=new_statements)
