# pylint:disable=too-many-return-statements,too-many-branches
"""
Hoist ITE (conditional select) expressions toward the root so the surrounding
constant arithmetic can fold per-branch.

After flag recovery and masked-select recovery, a VMProtect next-handler key
check looks like::

    K == f( *sel , sel )    where   sel = ITE(c, A, B)   (A, B constant addrs)

The real branch condition ``c`` is buried: the decompiler cannot fold the key
arithmetic because it straddles the select.  This pass pushes the ITE up
through Load / Convert / unary ops and through binary ops whose other operand
is a constant (or a same-condition ITE)::

    Load(ITE(c, A, B))              -> ITE(c, Load(A), Load(B))
    unary(ITE(c, x, y))            -> ITE(c, unary(x), unary(y))
    binop(ITE(c, x, y), K)         -> ITE(c, binop(x, K), binop(y, K))
    binop(ITE(c, x, y), ITE(c,p,q))-> ITE(c, binop(x, p), binop(y, q))

Once the ITE reaches the comparison, each branch is pure constant arithmetic
(the addresses are initialized data in the binary, so Load folds via
constant-dereference).  The existing eager-eval / constant-deref passes reduce
each branch to 0/1, and this pass then collapses::

    ITE(c, 1, 0) -> c ,  ITE(c, 0, 1) -> !c ,  ITE(c, k, k) -> k

yielding a clean ``if (c)``.

Only constants are duplicated across branches, so the tree cannot blow up; the
transformation is a semantics-preserving identity in every case.
"""
from typing import Optional, Tuple

from ailment.expression import BinaryOp, UnaryOp, Convert, Const, ITE, Load, Expression

from .base import PeepholeOptimizationExprBase


class ITEHoisting(PeepholeOptimizationExprBase):
    """Pull ITEs toward the root and collapse boolean ITEs."""

    __slots__ = ()

    NAME = "Hoist ITE selects for per-branch constant folding"
    expr_classes = (UnaryOp, BinaryOp, Load, ITE)

    def optimize(self, expr: Expression, **kwargs):
        if isinstance(expr, ITE):
            return self._collapse_bool_ite(expr)
        # Fast reject: hoisting can only do something if the subtree contains an
        # ITE. Scanning is far cheaper than the allocating recursive hoist, so
        # this keeps the pass near-free on the (overwhelming) majority of
        # ITE-free expressions.
        if not self._contains_ite(expr):
            return None
        new, changed = self._hoist(expr)
        return new if changed else None

    @staticmethod
    def _contains_ite(expr: Expression, _depth: int = 0) -> bool:
        if isinstance(expr, ITE):
            return True
        if _depth > 64:
            # Be conservative on pathologically deep trees: assume it might.
            return True
        if isinstance(expr, Load):
            return ITEHoisting._contains_ite(expr.addr, _depth + 1)
        operands = getattr(expr, "operands", None)
        if operands:
            return any(ITEHoisting._contains_ite(o, _depth + 1) for o in operands)
        operand = getattr(expr, "operand", None)
        if operand is not None:
            return ITEHoisting._contains_ite(operand, _depth + 1)
        return False

    # ------------------------------------------------------------------
    def _hoist(self, expr: Expression) -> Tuple[Expression, bool]:
        if isinstance(expr, Load):
            addr, ch = self._hoist(expr.addr)
            if isinstance(addr, ITE):
                return self._mk_ite(addr,
                                    self._rebuild_load(expr, addr.iffalse),
                                    self._rebuild_load(expr, addr.iftrue)), True
            if ch:
                return self._rebuild_load(expr, addr), True
            return expr, False

        if isinstance(expr, Convert):
            operand, ch = self._hoist(expr.operand)
            if isinstance(operand, ITE):
                return self._mk_ite(operand,
                                    self._rebuild_convert(expr, operand.iffalse),
                                    self._rebuild_convert(expr, operand.iftrue)), True
            if ch:
                return self._rebuild_convert(expr, operand), True
            return expr, False

        if isinstance(expr, UnaryOp):
            operand, ch = self._hoist(expr.operand)
            if isinstance(operand, ITE):
                return self._mk_ite(operand,
                                    UnaryOp(expr.idx, expr.op, operand.iffalse, **expr.tags),
                                    UnaryOp(expr.idx, expr.op, operand.iftrue, **expr.tags)), True
            if ch:
                return UnaryOp(expr.idx, expr.op, operand, **expr.tags), True
            return expr, False

        if isinstance(expr, BinaryOp):
            l, cl = self._hoist(expr.operands[0])
            r, cr = self._hoist(expr.operands[1])
            l_ite = isinstance(l, ITE)
            r_ite = isinstance(r, ITE)
            if l_ite and r_ite and l.cond.likes(r.cond):
                return self._mk_ite(l,
                                    self._rebuild_binop(expr, l.iffalse, r.iffalse),
                                    self._rebuild_binop(expr, l.iftrue, r.iftrue)), True
            if l_ite and self._is_simple(r):
                return self._mk_ite(l,
                                    self._rebuild_binop(expr, l.iffalse, r),
                                    self._rebuild_binop(expr, l.iftrue, r)), True
            if r_ite and self._is_simple(l):
                return self._mk_ite(r,
                                    self._rebuild_binop(expr, l, r.iffalse),
                                    self._rebuild_binop(expr, l, r.iftrue)), True
            if cl or cr:
                return self._rebuild_binop(expr, l, r), True
            return expr, False

        return expr, False

    # ------------------------------------------------------------------
    @staticmethod
    def _is_simple(expr: Expression) -> bool:
        # Only duplicate constants across branches; never side-effecting or
        # large subtrees.
        return isinstance(expr, Const)

    def _mk_ite(self, template: ITE, iffalse: Expression, iftrue: Expression) -> Expression:
        ite = ITE(template.idx, template.cond, iffalse, iftrue,
                  variable=template.variable, variable_offset=template.variable_offset, **template.tags)
        collapsed = self._collapse_bool_ite(ite)
        return collapsed if collapsed is not None else ite

    @staticmethod
    def _rebuild_load(load: Load, addr: Expression) -> Load:
        return Load(load.idx, addr, load.size, load.endness,
                    variable=load.variable, variable_offset=load.variable_offset,
                    guard=load.guard, alt=load.alt, **load.tags)

    @staticmethod
    def _rebuild_convert(conv: Convert, operand: Expression) -> Convert:
        return Convert(conv.idx, conv.from_bits, conv.to_bits, conv.is_signed, operand,
                       from_type=conv.from_type, to_type=conv.to_type,
                       rounding_mode=conv.rounding_mode, **conv.tags)

    @staticmethod
    def _rebuild_binop(binop: BinaryOp, op0: Expression, op1: Expression) -> BinaryOp:
        return BinaryOp(binop.idx, binop.op, [op0, op1], binop.signed,
                        bits=binop.bits, floating_point=binop.floating_point,
                        rounding_mode=binop.rounding_mode, **binop.tags)

    # ------------------------------------------------------------------
    def _collapse_bool_ite(self, ite: ITE) -> Optional[Expression]:
        """ITE(c, 1, 0) -> c ; ITE(c, 0, 1) -> !c ; ITE(c, k, k) -> k."""
        t, f = ite.iftrue, ite.iffalse
        if isinstance(t, Const) and isinstance(f, Const):
            if t.value == f.value:
                return t
            # ITE(c, 1, 0) == c only holds when c is a genuine 1-bit boolean.
            if {t.value, f.value} == {0, 1} and getattr(ite.cond, "bits", None) == 1:
                cond = ite.cond if t.value == 1 else self._negate(ite.cond)
                if ite.bits == 1 or (isinstance(cond, Expression) and cond.bits == ite.bits):
                    return cond
                return Convert(None, 1, ite.bits, False, cond, **ite.tags)
        return None

    @staticmethod
    def _negate(cond: Expression) -> Expression:
        if isinstance(cond, UnaryOp) and cond.op == "Not":
            return cond.operand
        if isinstance(cond, BinaryOp) and cond.op in BinaryOp.COMPARISON_NEGATION:
            return BinaryOp(cond.idx, BinaryOp.COMPARISON_NEGATION[cond.op],
                            list(cond.operands), cond.signed, bits=1, **cond.tags)
        return UnaryOp(None, "Not", cond, **cond.tags)
