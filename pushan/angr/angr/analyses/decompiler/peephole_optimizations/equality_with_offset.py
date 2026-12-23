"""
Compare with the value, not with the difference.

A compare instruction is a subtraction whose result is tested for zero, and that is how conditions
come out once the flags have been resolved: ``if ((int)v0 - 5)``, ``if (!(handle + 1))``.  Equality
is the one comparison for which moving a term to the other side is exact in modular arithmetic:

    x + C == K   <=>   x == K - C
    x - C == K   <=>   x == K + C
    C - x == K   <=>   x == C - K
    x - y == 0   <=>   x == y

(all modulo 2**bits, for == and != alike).  Nothing of the kind holds for the ordered comparisons,
which are left alone.
"""
from ailment.expression import BinaryOp, Const

from .base import PeepholeOptimizationExprBase


class EqualityWithOffset(PeepholeOptimizationExprBase):
    """(x + C) == K  ==>  x == K - C, and (x - y) == 0  ==>  x == y."""

    __slots__ = ()

    NAME = "Fold an added or subtracted term into the other side of an equality"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):  # pylint:disable=unused-argument
        if expr.op not in ("CmpEQ", "CmpNE"):
            return None
        lhs, rhs = expr.operands
        if isinstance(lhs, Const) and not isinstance(rhs, Const):
            lhs, rhs = rhs, lhs
        if not (isinstance(rhs, Const) and isinstance(rhs.value, int)):
            return None
        if not (isinstance(lhs, BinaryOp) and lhs.op in ("Add", "Sub")) or getattr(lhs, "floating_point", False):
            return None
        bits = lhs.bits
        if not bits or rhs.bits != bits:
            return None
        a, b = lhs.operands
        if getattr(a, "bits", None) != bits or getattr(b, "bits", None) != bits:
            return None
        mask = (1 << bits) - 1
        k = rhs.value & mask

        def const(value):
            return Const(rhs.idx, None, value & mask, bits, **rhs.tags)

        def compare(x, y):
            return BinaryOp(expr.idx, expr.op, [x, y], False, bits=expr.bits, **expr.tags)

        a_const = isinstance(a, Const) and isinstance(a.value, int)
        b_const = isinstance(b, Const) and isinstance(b.value, int)
        if a_const and b_const:
            return None  # constant folding is someone else's job
        if lhs.op == "Add":
            if b_const:
                return compare(a, const(k - b.value))
            if a_const:
                return compare(b, const(k - a.value))
            return None
        # Sub
        if b_const:
            return compare(a, const(k + b.value))
        if a_const:
            return compare(b, const(a.value - k))
        if k == 0:
            return compare(a, b)
        return None
