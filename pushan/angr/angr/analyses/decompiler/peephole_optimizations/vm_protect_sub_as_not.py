from ailment.expression import BinaryOp, UnaryOp

from .base import PeepholeOptimizationExprBase


class VMPSubAsNot(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "Remove redundant Ands"
    expr_classes = (UnaryOp,)  # all expressions are allowed

    def optimize(self, expr: UnaryOp, **kwargs):
        # not(not(rsp)+0x18) == rsp-0x18 an
        if (
            expr.op == "BitwiseNeg" and isinstance(expr.operand, BinaryOp)
            and expr.operand.op == "Add"
            and isinstance(expr.operand.operands[0], UnaryOp)
            and expr.operand.operands[0].op == "BitwiseNeg"
        ):
            return BinaryOp(expr.operand.idx, "Sub", [expr.operand.operands[0].operand, expr.operand.operands[1]], expr.operand.signed,
                            **expr.operand.tags,)

        # the same identity in the two other shapes it shows up in once an earlier rule has reordered the sum or
        # turned "+ 0xffffffff" into "- 1":   not(b + not(a)) == a - b,   not(not(a) - b) == a + b
        if expr.op == "BitwiseNeg" and isinstance(expr.operand, BinaryOp) and expr.operand.op in ("Add", "Sub"):
            inner = expr.operand
            first, second = inner.operands
            if getattr(first, "bits", None) == getattr(second, "bits", None) == expr.bits:
                if inner.op == "Add" and isinstance(second, UnaryOp) and second.op == "BitwiseNeg":
                    return BinaryOp(inner.idx, "Sub", [second.operand, first], inner.signed, **inner.tags)
                if inner.op == "Sub" and isinstance(first, UnaryOp) and first.op == "BitwiseNeg":
                    return BinaryOp(inner.idx, "Add", [first.operand, second], inner.signed, **inner.tags)

        return None
