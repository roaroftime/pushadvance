"""An equality against a sum or difference is rewritten as an equality against the value, and
VMProtect's subtraction identity is recognised in all three shapes."""
import itertools

from ailment.expression import BinaryOp, UnaryOp, Convert, Const, Tmp
from angr.analyses.decompiler.peephole_optimizations import EXPR_OPTS
from angr.analyses.decompiler.peephole_optimizations.equality_with_offset import EqualityWithOffset
from angr.analyses.decompiler.peephole_optimizations.vm_protect_sub_as_not import VMPSubAsNot

EQ = EqualityWithOffset(None, None)
SUB = VMPSubAsNot(None, None)
BITS = 8
MASK = (1 << BITS) - 1


def var(n, bits=BITS):
    return Tmp(None, None, n, bits)


def c(v, bits=BITS):
    return Const(None, None, v & ((1 << bits) - 1), bits)


def op(name, a, b, bits=None):
    return BinaryOp(None, name, [a, b], False, bits=bits if bits is not None else a.bits)


def cmp(name, a, b):
    return op(name, a, b, bits=1)


def NOT(a):
    return UnaryOp(None, "BitwiseNeg", a)


def ev(e, env):
    if isinstance(e, Const):
        return e.value
    if isinstance(e, Tmp):
        return env[e.tmp_idx]
    if isinstance(e, UnaryOp):
        return ~ev(e.operand, env) & MASK
    x, y = ev(e.operands[0], env), ev(e.operands[1], env)
    return {"Add": (x + y) & MASK, "Sub": (x - y) & MASK, "CmpEQ": int(x == y), "CmpNE": int(x != y),
            "CmpLT": int(x < y)}[e.op]


def exhaustively_equal(a, b, nvars=2):
    return all(ev(a, dict(enumerate(p))) == ev(b, dict(enumerate(p)))
               for p in itertools.product(range(1 << BITS), repeat=nvars))


x, y = var(0), var(1)


def test_registered():
    assert EqualityWithOffset in EXPR_OPTS


def test_constant_moves_to_the_other_side():
    cases = [
        (cmp("CmpNE", op("Sub", x, c(5)), c(0)), "CmpNE", 5),          # if (v0 - 5)
        (cmp("CmpEQ", op("Add", x, c(1)), c(0)), "CmpEQ", 0xFF),       # handle + 1 == 0: INVALID_HANDLE_VALUE
        (cmp("CmpEQ", op("Add", c(3), x), c(10)), "CmpEQ", 7),
        (cmp("CmpEQ", op("Sub", x, c(250)), c(10)), "CmpEQ", 4),       # wraps
        (cmp("CmpNE", op("Sub", c(3), x), c(10)), "CmpNE", 0xF9),      # 3 - x == 10  <=>  x == -7
        (cmp("CmpEQ", c(0), op("Sub", x, c(5))), "CmpEQ", 5),          # constant on the left
    ]
    for e, want_op, want_const in cases:
        r = EQ.optimize(e)
        assert r is not None and r.op == want_op and r.operands[0] is x, e
        assert isinstance(r.operands[1], Const) and r.operands[1].value == want_const, (e, r)
        assert r.bits == 1 and exhaustively_equal(e, r, nvars=1)


def test_difference_against_zero():
    for name in ("CmpEQ", "CmpNE"):
        e = cmp(name, op("Sub", x, y), c(0))
        r = EQ.optimize(e)
        assert r.op == name and r.operands[0] is x and r.operands[1] is y
        assert exhaustively_equal(e, r)


def test_left_alone():
    assert EQ.optimize(cmp("CmpEQ", op("Sub", x, y), c(1))) is None          # x - y == 1 has no shorter form
    assert EQ.optimize(cmp("CmpEQ", op("Add", x, y), c(0))) is None
    assert EQ.optimize(cmp("CmpLT", op("Sub", x, c(5)), c(0))) is None        # ordered comparisons do not commute
    assert EQ.optimize(cmp("CmpEQ", x, c(5))) is None
    assert EQ.optimize(cmp("CmpEQ", op("Sub", x, c(5)), y)) is None
    assert EQ.optimize(cmp("CmpEQ", op("Add", c(1), c(2)), c(3))) is None
    # the comparison must be at the width of the arithmetic
    wide = Convert(None, 8, 16, False, op("Sub", x, c(5)))
    assert EQ.optimize(cmp("CmpEQ", wide, c(0, 16))) is None


def test_ordered_comparison_really_differs():
    """Why only equality: x - 5 < 0 (unsigned: never) is not x < 5."""
    e = cmp("CmpLT", op("Sub", x, c(5)), c(0))
    assert not exhaustively_equal(e, cmp("CmpLT", x, c(5)), nvars=1)


def test_tags_survive():
    e = BinaryOp(9, "CmpNE", [op("Sub", x, c(5)), c(0)], False, bits=1, ins_addr=0x4010)
    r = EQ.optimize(e)
    assert r.idx == 9 and r.tags.get("ins_addr") == 0x4010


def test_vmprotect_subtraction_shapes():
    cases = [
        (NOT(op("Add", NOT(x), y)), "Sub"),      # ~(~x + y) = x - y   (the shape upstream handled)
        (NOT(op("Add", y, NOT(x))), "Sub"),      # ~(y + ~x) = x - y
        (NOT(op("Sub", NOT(x), y)), "Add"),      # ~(~x - y) = x + y   ("+ 0xffffffff" already turned into "- 1")
    ]
    for e, want in cases:
        r = SUB.optimize(e)
        assert r is not None and r.op == want and r.operands[0] is x and r.operands[1] is y, e
        assert exhaustively_equal(e, r)
    assert SUB.optimize(NOT(op("Sub", x, NOT(y)))) is None
    assert SUB.optimize(NOT(op("Add", x, y))) is None


def test_together_on_the_handle_check():
    """if (~(~h - 1) == 0)   ->   if (h == 0xff...f)"""
    h = x
    e = cmp("CmpEQ", NOT(op("Sub", NOT(h), c(1))), c(0))
    inner = SUB.optimize(e.operands[0])
    r = EQ.optimize(cmp("CmpEQ", inner, c(0)))
    assert r.op == "CmpEQ" and r.operands[0] is h and r.operands[1].value == MASK
    assert exhaustively_equal(e, r, nvars=1)


def test_narrowing_a_comparison_through_a_sign_extension_masks_the_constant():
    """Conv(32->s64, x) == 0xfffffffffffb1458  is  x == 0xfffb1458, not x == <a 64-bit value in a 32-bit Const>.

    samples/just_if_vmp: the equality rule above moved a handler-table base to the other side of a
    comparison, the difference was negative, and the narrowed comparison could never be true: `if (0)`."""
    from angr.analyses.decompiler.peephole_optimizations.remove_redundant_conversions import RemoveRedundantConversions
    rrc = RemoveRedundantConversions(None, None)
    x32 = var(0, 32)
    sext = Convert(None, 32, 64, True, x32)
    for name in ("CmpEQ", "CmpNE"):
        r = rrc.optimize(BinaryOp(None, name, [sext, c(0xFFFFFFFFFFFB1458, 64)], False, bits=1))
        assert r is not None and r.op == name and r.operands[0] is x32
        k = r.operands[1]
        assert k.bits == 32 and k.value == 0xFFFB1458, hex(k.value)
    r = rrc.optimize(BinaryOp(None, "And", [sext, c(0xFFFFFFFFFFFFFF00, 64)], False, bits=64))
    assert isinstance(r, Convert) and r.operand.operands[1].value == 0xFFFFFF00
    # small constants are untouched
    r = rrc.optimize(BinaryOp(None, "CmpEQ", [sext, c(5, 64)], False, bits=1))
    assert r.operands[1].value == 5 and r.operands[1].bits == 32


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS " + fn.__name__)
        except AssertionError as e:
            failed += 1
            print("FAIL " + fn.__name__ + "  " + str(e)[:600])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
