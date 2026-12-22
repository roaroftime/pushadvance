"""Tests for the constant-folding additions to EagerEvaluation: comparisons,
BitwiseNeg, logical Not, and widening Converts over constants. These are what
let a fully-constant VM key check collapse to a boolean."""
from ailment.expression import BinaryOp, UnaryOp, Convert, Const
from angr.analyses.decompiler.peephole_optimizations.eager_eval import EagerEvaluation

OPT = EagerEvaluation(None, None)


def _c(v, bits=64):
    return Const(None, None, v, bits)


def test_cmpeq_true():
    out = OPT.optimize(BinaryOp(None, "CmpEQ", [_c(5), _c(5)], False, bits=1))
    assert isinstance(out, Const) and out.value == 1 and out.bits == 1


def test_cmpeq_false():
    out = OPT.optimize(BinaryOp(None, "CmpEQ", [_c(5), _c(6)], False, bits=1))
    assert isinstance(out, Const) and out.value == 0


def test_cmpne():
    out = OPT.optimize(BinaryOp(None, "CmpNE", [_c(5), _c(6)], False, bits=1))
    assert isinstance(out, Const) and out.value == 1


def test_cmplt_unsigned():
    # 0xFFFFFFFF <u 1 is false
    out = OPT.optimize(BinaryOp(None, "CmpLT", [_c(0xFFFFFFFF, 32), _c(1, 32)], False, bits=1))
    assert isinstance(out, Const) and out.value == 0


def test_cmplt_signed():
    # -1 <s 1 is true
    out = OPT.optimize(BinaryOp(None, "CmpLT", [_c(0xFFFFFFFF, 32), _c(1, 32)], True, bits=1))
    assert isinstance(out, Const) and out.value == 1


def test_bitwise_neg():
    out = OPT.optimize(UnaryOp(None, "BitwiseNeg", _c(0xAFA2F736, 32)))
    assert isinstance(out, Const) and out.value == (~0xAFA2F736 & 0xFFFFFFFF)


def test_logical_not():
    assert OPT.optimize(UnaryOp(None, "Not", _c(0, 1))).value == 1
    assert OPT.optimize(UnaryOp(None, "Not", _c(1, 1))).value == 0


def test_convert_sign_extend():
    # 0xFFFB1458 as signed 32 -> 64 keeps the sign
    out = OPT.optimize(Convert(None, 32, 64, True, _c(0xFFFB1458, 32)))
    assert isinstance(out, Const) and out.value == 0xFFFFFFFFFFFB1458


def test_convert_zero_extend():
    out = OPT.optimize(Convert(None, 32, 64, False, _c(0xFFFB1458, 32)))
    assert isinstance(out, Const) and out.value == 0x00000000FFFB1458


def test_convert_truncate():
    out = OPT.optimize(Convert(None, 64, 32, False, _c(0x1234567890, 64)))
    assert isinstance(out, Const) and out.value == 0x34567890


def test_neg_is_arithmetic():
    # -5 in 32 bits
    out = OPT.optimize(UnaryOp(None, "Neg", _c(5, 32)))
    assert isinstance(out, Const) and out.value == (-5 & 0xFFFFFFFF)


# The exact just_if_vmp branch value chain: the v0!=5 branch must evaluate true.
def test_just_if_vmp_false_branch_is_true():
    # Add(0x140170d95, Conv(32->s64, Xor(BitwiseNeg(0x505b8600), 0x505f6da7))) == 0x1401221ed
    inner = BinaryOp(None, "Xor",
                     [OPT.optimize(UnaryOp(None, "BitwiseNeg", _c(0x505B8600, 32))), _c(0x505F6DA7, 32)],
                     False, bits=32)
    inner_c = OPT.optimize(inner)
    wide = OPT.optimize(Convert(None, 32, 64, True, inner_c))
    s = OPT.optimize(BinaryOp(None, "Add", [_c(0x140170D95), wide], False, bits=64))
    cmp = OPT.optimize(BinaryOp(None, "CmpEQ", [_c(0x1401221ED), s], False, bits=1))
    assert isinstance(cmp, Const) and cmp.value == 1


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS " + fn.__name__)
        except AssertionError as e:
            failed += 1
            print("FAIL " + fn.__name__ + "  " + str(e))
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    import sys
    sys.exit(1 if failed else 0)
