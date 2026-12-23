"""
Rebuild bitwise logic that is really a function of at most two inputs with native operators.

VMProtect's virtual machine has a single logic handler, NOR (some builds: NAND), and every
``&``, ``|``, ``^`` and ``~`` of the protected code is compiled to a network of it::

    a ^ b   ==>   t1 = ~a | ~b ... ~(~(~a | b) | ~(a | ~b))        (and many other shapes)

Pattern rules for individual shapes never end, so this rule does not look at the shape at all.
It takes a maximal tree of And/Or/Xor/BitwiseNeg nodes, treats whatever hangs below it as opaque
inputs, and computes the truth table of the tree over those inputs (bitwise operators act on every
bit position independently, so the table of one bit is the table of the word).  If the table turns
out to depend on no more than two of the inputs, the tree is replaced by the direct expression of
that table -- a constant, an input, its complement, or one operator on two inputs with at most one
complement -- provided that uses fewer operators than the tree did.

Functions of three inputs are left alone on purpose: their shortest forms (a multiplexer is
``b ^ (c & (a ^ b))``) are harder to read than what the code already says, and other rules match
the readable ones.  An input that contains a call is never dropped or duplicated.
"""
from typing import List, Optional

from ailment.expression import BinaryOp, UnaryOp, Const, Expression
from ailment.statement import Call

from .base import PeepholeOptimizationExprBase

MAX_INPUTS = 3
_VAR_MASKS = (0xAA, 0xCC, 0xF0)  # the truth table of input 0, 1, 2 over the 8 assignments
_FULL = 0xFF

# two-input functions as (table over index a + 2b) -> (operator or None, complement a, complement b, complement
# the result).  Only forms with at most one complement.
_TWO_INPUT = {
    0b1000: ("And", False, False, False),
    0b1110: ("Or", False, False, False),
    0b0110: ("Xor", False, False, False),
    0b0111: ("And", False, False, True),
    0b0001: ("Or", False, False, True),
    0b1001: ("Xor", False, False, True),
    0b0010: ("And", False, True, False),
    0b0100: ("And", True, False, False),
    0b1011: ("Or", False, True, False),
    0b1101: ("Or", True, False, False),
}


class _TooManyInputs(Exception):
    pass


def _is_logic(expr) -> bool:
    if isinstance(expr, BinaryOp):
        return expr.op in ("And", "Or", "Xor") and not getattr(expr, "floating_point", False)
    return isinstance(expr, UnaryOp) and type(expr) is UnaryOp and expr.op == "BitwiseNeg"


def _has_call(expr, depth=0) -> bool:
    if isinstance(expr, Call):
        return True
    if depth > 60:
        return True  # give up on anything this deep
    for attr in ("operands", "args"):
        children = getattr(expr, attr, None)
        if isinstance(children, (list, tuple)):
            if any(_has_call(c, depth + 1) for c in children if isinstance(c, (Expression, Call))):
                return True
    for attr in ("operand", "addr", "cond", "iftrue", "iffalse", "dirty_expr", "target"):
        child = getattr(expr, attr, None)
        if isinstance(child, (Expression, Call)) and _has_call(child, depth + 1):
            return True
    return False


class _Tree:
    """The truth table of a tree of bitwise operators over its (at most three) distinct inputs."""

    def __init__(self, root):
        self.bits = root.bits
        self.inputs: List[Expression] = []
        self.operators = 0
        self.table = self._eval(root, 0)

    def _input(self, expr) -> int:
        for i, known in enumerate(self.inputs):
            if known is expr or known.likes(expr):
                return _VAR_MASKS[i]
        if len(self.inputs) == MAX_INPUTS:
            raise _TooManyInputs()
        self.inputs.append(expr)
        return _VAR_MASKS[len(self.inputs) - 1]

    def _eval(self, expr, depth) -> int:
        if depth > 80 or getattr(expr, "bits", None) != self.bits:
            raise _TooManyInputs()
        if isinstance(expr, Const) and isinstance(expr.value, int):
            if expr.value == 0:
                return 0
            if expr.value == (1 << self.bits) - 1:
                return _FULL
            return self._input(expr)
        if not _is_logic(expr):
            return self._input(expr)
        self.operators += 1
        if isinstance(expr, UnaryOp):
            return ~self._eval(expr.operand, depth + 1) & _FULL
        a = self._eval(expr.operands[0], depth + 1)
        b = self._eval(expr.operands[1], depth + 1)
        if expr.op == "And":
            return a & b
        if expr.op == "Or":
            return a | b
        return a ^ b

    def support(self) -> List[int]:
        """Indices of the inputs the table really depends on."""
        out = []
        for i in range(len(self.inputs)):
            shift = 1 << i
            lo = [self.table >> n & 1 for n in range(8) if not n & shift]
            hi = [self.table >> n & 1 for n in range(8) if n & shift]
            if lo != hi:
                out.append(i)
        return out


class BitwiseCanonicalization(PeepholeOptimizationExprBase):
    """Rebuild bitwise logic of at most two inputs (NOR/NAND encodings) with native operators."""

    __slots__ = ()

    NAME = "Rebuild two-input bitwise logic with native operators"
    expr_classes = (BinaryOp, UnaryOp)

    def optimize(self, expr, **kwargs):  # pylint:disable=unused-argument
        if not _is_logic(expr) or not getattr(expr, "bits", None):
            return None
        try:
            tree = _Tree(expr)
        except _TooManyInputs:
            return None
        if tree.operators < 2:
            return None
        support = tree.support()
        if len(support) > 2:
            return None
        if any(_has_call(e) for e in tree.inputs):
            return None

        bits, tags = expr.bits, expr.tags
        table = tree.table

        def neg(e):
            return UnaryOp(None, "BitwiseNeg", e, **tags)

        if not support:
            return Const(expr.idx, None, ((1 << bits) - 1) if table & 1 else 0, bits, **tags)

        if len(support) == 1:
            a = tree.inputs[support[0]]
            positive = bool(table >> (1 << support[0]) & 1)  # the value when that input is 1 and the others 0
            if positive:
                return a  # 0 operators
            if tree.operators <= 1:
                return None
            return UnaryOp(expr.idx, "BitwiseNeg", a, **tags)

        i, j = support
        a, b = tree.inputs[i], tree.inputs[j]
        two = 0
        for n in range(4):
            assignment = ((n & 1) << i) | ((n >> 1) << j)
            two |= (table >> assignment & 1) << n
        form = _TWO_INPUT.get(two)
        if form is None:
            return None
        op, neg_a, neg_b, neg_out = form
        cost = 1 + neg_a + neg_b + neg_out
        if cost >= tree.operators:
            return None
        x = neg(a) if neg_a else a
        y = neg(b) if neg_b else b
        if neg_out:
            return UnaryOp(expr.idx, "BitwiseNeg", BinaryOp(None, op, [x, y], False, bits=bits, **tags), **tags)
        return BinaryOp(expr.idx, op, [x, y], False, bits=bits, **tags)
