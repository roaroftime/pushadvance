# pylint:disable=too-many-boolean-expressions,too-many-return-statements
"""
Recover conditional selects (cmov idioms) from boolean-mask MBA.

Virtualization obfuscators implement ``cond ? A : B`` branchlessly as

    (mask & A) | (~mask & B)

where ``mask`` is a full-width boolean mask -- all ones when a 1-bit
predicate is true, all zeros otherwise.  VMProtect in particular builds the
mask arithmetically from a flag bit, e.g. ``mask = (b - 1)`` (all ones when
``b`` is false) and pairs it with ``~mask``.

This pass recognizes ``(mask & A) | (~mask & B)`` when ``mask`` is provably a
boolean mask and rewrites it to ``ITE(cond, A, B)``.  Combined with the flag
recovery pass, a VMProtect next-key selector such as

    (-1 + ((v0 - 5) != 0)) & g0  |  ~(-1 + ((v0 - 5) != 0)) & g1

becomes the readable ``(v0 == 5) ? g0 : g1``.

Conservative: if the mask cannot be proven to be exactly 0/~0 as a function of
a boolean, no rewrite happens.
"""
from typing import Optional, Tuple

from ailment.expression import BinaryOp, UnaryOp, Convert, Const, ITE, Expression

from .base import PeepholeOptimizationExprBase


def _is_all_ones(expr: Expression) -> bool:
    return isinstance(expr, Const) and expr.value == (1 << expr.bits) - 1


class MaskedSelectToITE(PeepholeOptimizationExprBase):
    """Rewrite ``(mask & A) | (~mask & B)`` to ``ITE(cond, A, B)``."""

    __slots__ = ()

    NAME = "Recover cond ? A : B from boolean-mask MBA"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op != "Or":
            return None
        a1, a2 = expr.operands
        if not (isinstance(a1, BinaryOp) and a1.op == "And" and isinstance(a2, BinaryOp) and a2.op == "And"):
            return None

        found = self._match_complementary_masks(a1, a2)
        if found is None:
            return None
        mask, a_operand, b_operand = found

        cond = self._bool_mask_cond(mask)
        if cond is None:
            return None

        # mask == (cond ? ~0 : 0)  =>  (mask & A) | (~mask & B) == (cond ? A : B)
        if a_operand.bits != b_operand.bits:
            return None
        return ITE(expr.idx, cond, b_operand, a_operand, **expr.tags)

    def _match_complementary_masks(
        self, a1: BinaryOp, a2: BinaryOp
    ) -> Optional[Tuple[Expression, Expression, Expression]]:
        """Find (mask, A, B) such that a1 == mask & A and a2 == ~mask & B.
        Tries every operand pairing; returns the mask in its *positive* form."""
        for m1 in a1.operands:
            other1 = self._other(a1, m1)
            for m2 in a2.operands:
                other2 = self._other(a2, m2)
                # a2's mask is the bitwise-negation of a1's mask
                if self._is_bitwise_neg_of(m2, m1):
                    return m1, other1, other2
                # or a1's mask is the negation of a2's mask
                if self._is_bitwise_neg_of(m1, m2):
                    return m2, other2, other1
        return None

    @staticmethod
    def _other(binop: BinaryOp, operand: Expression) -> Expression:
        return binop.operands[1] if binop.operands[0] is operand else binop.operands[0]

    @staticmethod
    def _is_bitwise_neg_of(maybe_neg: Expression, base: Expression) -> bool:
        return (
            isinstance(maybe_neg, UnaryOp)
            and maybe_neg.op == "BitwiseNeg"
            and maybe_neg.operand.likes(base)
        )

    # ------------------------------------------------------------------
    # Boolean-mask recognition
    # ------------------------------------------------------------------
    def _bool_mask_cond(self, mask: Expression) -> Optional[Expression]:
        """If ``mask`` is provably 0 or all-ones as a function of a 1-bit
        predicate, return ``cond`` such that ``mask == (cond ? ~0 : 0)``.
        Otherwise return ``None``."""
        # ~inner  ->  flip polarity
        if isinstance(mask, UnaryOp) and mask.op == "BitwiseNeg":
            inner = self._bool_mask_cond(mask.operand)
            return self._negate(inner) if inner is not None else None

        # sign-extended boolean: Conv(1 -> w, signed) == (b ? ~0 : 0)
        if isinstance(mask, Convert) and mask.from_bits == 1 and mask.is_signed:
            return mask.operand

        # arithmetic negation of a zero-extended boolean: -(b) == (b ? ~0 : 0)
        if isinstance(mask, UnaryOp) and mask.op == "Neg":
            b = self._zext_bool(mask.operand)
            return b

        if isinstance(mask, BinaryOp):
            # b - 1  (as Add(-1, b) or Sub(b, 1)) == (b ? 0 : ~0) == (!b ? ~0 : 0)
            if mask.op == "Add":
                x, y = mask.operands
                if _is_all_ones(x):
                    b = self._zext_bool(y)
                    return self._negate(b) if b is not None else None
                if _is_all_ones(y):
                    b = self._zext_bool(x)
                    return self._negate(b) if b is not None else None
            if mask.op == "Sub":
                x, y = mask.operands
                if isinstance(y, Const) and y.value == 1:
                    b = self._zext_bool(x)
                    return self._negate(b) if b is not None else None
        return None

    @staticmethod
    def _zext_bool(expr: Expression) -> Optional[Expression]:
        """Return the 1-bit predicate underlying a zero-extended boolean, or
        the expression itself if it is already 1-bit; else None."""
        if isinstance(expr, Convert) and expr.from_bits == 1 and not expr.is_signed:
            return expr.operand
        if expr.bits == 1:
            return expr
        return None

    @staticmethod
    def _negate(cond: Optional[Expression]) -> Optional[Expression]:
        if cond is None:
            return None
        # double negation: ~!x -> x
        if isinstance(cond, UnaryOp) and cond.op == "Not":
            return cond.operand
        # negate a comparison cleanly (== <-> !=, < <-> >=, ...)
        if isinstance(cond, BinaryOp) and cond.op in BinaryOp.COMPARISON_NEGATION:
            return BinaryOp(
                cond.idx,
                BinaryOp.COMPARISON_NEGATION[cond.op],
                list(cond.operands),
                cond.signed,
                bits=1,
                **cond.tags,
            )
        return UnaryOp(None, "Not", cond, **cond.tags)
