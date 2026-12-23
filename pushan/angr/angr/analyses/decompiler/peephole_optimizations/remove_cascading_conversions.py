from ailment.expression import Convert

from .base import PeepholeOptimizationExprBase


class RemoveCascadingConversions(PeepholeOptimizationExprBase):
    """
    Two integer conversions in a row become one, where one conversion can say the same.

    Upstream folded every pair: ``Conv(b->c, Conv(a->b, x))`` became ``x`` when ``a == c`` and
    ``Conv(a->c, x)`` otherwise.  That is right when the inner conversion widens, but a truncation followed by
    an extension keeps only the low bits -- ``(unsigned long long)(unsigned int)x`` is ``x & 0xffffffff``, not
    ``x`` -- and folding it silently dropped the mask (or the sign extension of the low part).  Those pairs
    are now left alone, and so is a sign extension followed by a zero extension.
    """

    __slots__ = ()

    NAME = "Remove adjacent conversions"
    expr_classes = (Convert,)

    @staticmethod
    def _is_int(conv: Convert) -> bool:
        return (
            getattr(conv, "from_type", Convert.TYPE_INT) == Convert.TYPE_INT
            and getattr(conv, "to_type", Convert.TYPE_INT) == Convert.TYPE_INT
        )

    def optimize(self, expr: Convert, **kwargs):
        inner = expr.operand
        if not isinstance(inner, Convert):
            return None
        if not self._is_int(expr) or not self._is_int(inner) or expr.from_bits != inner.to_bits:
            return None
        a, b, c = inner.from_bits, inner.to_bits, expr.to_bits

        if b == a:
            # the inner conversion does nothing
            return Convert(expr.idx, a, c, expr.is_signed, inner.operand, **expr.tags)

        if b > a:
            # the inner conversion widens
            if c == a:
                return inner.operand  # ... and the outer one cuts back to what it was
            if c < a:
                return Convert(expr.idx, a, c, expr.is_signed, inner.operand, **expr.tags)  # one truncation
            if c <= b:
                return Convert(expr.idx, a, c, inner.is_signed, inner.operand, **expr.tags)  # widened less far
            # widened twice.  after a zero extension the top bit is clear, so either kind of second
            # extension is a zero extension; two sign extensions are one
            if not inner.is_signed or expr.is_signed:
                return Convert(expr.idx, a, c, inner.is_signed, inner.operand, **expr.tags)
            return None  # sign extension, then zero extension

        # the inner conversion truncates
        if c <= b:
            return Convert(expr.idx, a, c, expr.is_signed, inner.operand, **expr.tags)  # truncated twice
        return None  # truncated, then extended: the low bits only
