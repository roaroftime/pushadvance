"""
Unsigned division and remainder of a zero-extended value.

x86 divides a double-width dividend, and VEX models that faithfully: ``n / 10`` and ``n % 10`` are both
taken out of one DivModU128to64 whose dividend is ``0:n``, the quotient in the low half of the result and
the remainder in the high half.  In the pseudocode that reads

    (0 CONCAT n) /m 10            and            (0 CONCAT n) /m 10 >> 64

When the high half of the dividend is zero the double width never comes into play: the quotient is at most
``n`` and fits, and both results are those of the ordinary single-width operation.

    Conv(2N->N, DivMod(0:x, d))          ==>   x / d
    Conv(2N->N, DivMod(0:x, d) >> N)     ==>   x % d

Compiled code often wants less than the full register: ``iCbneeded / sizeof(DWORD)`` on 32-bit operands,
divided with a 64-bit ``div``, comes out as ``Conv(128->32, (0:Conv(32->64, n)) /m 4)``.  A conversion to fewer than N bits takes the low bits of the
same quotient or remainder, and when ``x`` is itself the zero extension of an M-bit value and the divisor
fits in M bits, so do the quotient and the remainder -- the whole operation is the M-bit one:

    Conv(2N->M, DivMod(0:x, d))             ==>   Conv(N->M, x / d)
    Conv(2N->M, DivMod(0:zext(y), d))       ==>   y / d              (y and d of M bits)

Only the unsigned DivMod with a provably zero high half is rewritten.
"""
from ailment.expression import BinaryOp, Convert, Const

from .base import PeepholeOptimizationExprBase


class DivModOfZeroExtended(PeepholeOptimizationExprBase):
    """Conv(2N->N, DivMod(0:x, d)) ==> x / d, and its high half ==> x % d."""

    __slots__ = ()

    NAME = "Division and remainder of a zero-extended dividend"
    expr_classes = (Convert,)

    @staticmethod
    def _narrow(expr, n):
        """`expr`, known to be the zero extension of an N-bit value, as that N-bit value (or None)."""
        if isinstance(expr, BinaryOp) and expr.op == "Concat":
            hi, lo = expr.operands
            if isinstance(hi, Const) and hi.value == 0 and getattr(hi, "bits", None) == n \
                    and getattr(lo, "bits", None) == n:
                return lo
            return None
        if isinstance(expr, Convert) and not expr.is_signed and expr.from_bits == n and expr.to_bits == 2 * n \
                and getattr(expr, "from_type", Convert.TYPE_INT) == Convert.TYPE_INT \
                and getattr(expr, "to_type", Convert.TYPE_INT) == Convert.TYPE_INT:
            return expr.operand
        if isinstance(expr, Const) and isinstance(expr.value, int) and 0 <= expr.value < (1 << n):
            return Const(expr.idx, None, expr.value, n, **expr.tags)
        return None

    def optimize(self, expr: Convert, **kwargs):  # pylint:disable=unused-argument
        m = expr.to_bits
        n = expr.from_bits // 2
        if expr.from_bits != 2 * n or n not in (8, 16, 32, 64) or m > n or m not in (8, 16, 32, 64):
            return None
        if getattr(expr, "from_type", Convert.TYPE_INT) != Convert.TYPE_INT \
                or getattr(expr, "to_type", Convert.TYPE_INT) != Convert.TYPE_INT:
            return None
        inner = expr.operand
        op = "Div"
        if isinstance(inner, BinaryOp) and inner.op == "Shr":
            amount = inner.operands[1]
            if not (isinstance(amount, Const) and amount.value == n):
                return None
            inner = inner.operands[0]
            op = "Mod"
        if not (isinstance(inner, BinaryOp) and inner.op == "DivMod") or inner.signed:
            return None
        if getattr(inner, "floating_point", False) or inner.bits != 2 * n:
            return None
        dividend, divisor = inner.operands
        x = self._narrow(dividend, n)
        if x is None or isinstance(x, Const):
            return None
        if getattr(divisor, "bits", None) == n:
            d = divisor  # VEX's divisor operand is single width
        else:
            d = self._narrow(divisor, n)
        if d is None or (isinstance(d, Const) and d.value == 0):
            return None
        if m == n:
            return BinaryOp(expr.idx, op, [x, d], False, bits=n, **expr.tags)
        # fewer bits are wanted than the operation has
        y = self._narrow(x, m) if m * 2 == n else self._zero_extended_from(x, m, n)
        if y is not None and not isinstance(y, Const):
            if isinstance(d, Const) and isinstance(d.value, int) and 0 < d.value < (1 << m):
                return BinaryOp(expr.idx, op, [y, Const(d.idx, None, d.value, m, **d.tags)], False, bits=m,
                                **expr.tags)
            d_m = self._zero_extended_from(d, m, n)
            if d_m is not None:
                return BinaryOp(expr.idx, op, [y, d_m], False, bits=m, **expr.tags)
        inner_op = BinaryOp(None, op, [x, d], False, bits=n, **expr.tags)
        return Convert(expr.idx, n, m, False, inner_op, **expr.tags)

    @staticmethod
    def _zero_extended_from(expr, m, n):
        """The M-bit value that the N-bit `expr` is the zero extension of (or None)."""
        if isinstance(expr, Convert) and not expr.is_signed and expr.from_bits == m and expr.to_bits == n                 and getattr(expr, "from_type", Convert.TYPE_INT) == Convert.TYPE_INT                 and getattr(expr, "to_type", Convert.TYPE_INT) == Convert.TYPE_INT:
            return expr.operand
        return None
