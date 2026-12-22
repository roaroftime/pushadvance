"""Tests for the MaskedSelectToITE peephole optimization.

Builds the branchless-select AIL shapes virtualization obfuscators emit --
including the exact ``(-1 + b) & C0 | ~(-1 + b) & C1`` selector observed in
samples/just_if_vmp after flag recovery -- and asserts they become ITEs, while
masks that are not provably boolean are left untouched.
"""
from ailment.expression import BinaryOp, UnaryOp, Convert, Const, ITE, Tmp
from angr.analyses.decompiler.peephole_optimizations.masked_select_to_ite import (
    MaskedSelectToITE,
)

OPT = MaskedSelectToITE(None, None)
TAGS = {"ins_addr": 0x1000, "vex_block_addr": 0x1000, "vex_stmt_idx": 0}


def _c(v, bits=64):
    return Const(None, None, v, bits)


def _b(op, a, b, signed=False, bits=None):
    return BinaryOp(None, op, [a, b], signed, bits=bits, **TAGS)


def _not(x):
    return UnaryOp(None, "Not", x, **TAGS)


def _bneg(x):
    return UnaryOp(None, "BitwiseNeg", x, **TAGS)


V0 = Tmp(None, None, 0, 32)
C0 = _c(0x1400A0000)
C1 = _c(0x1400A0AAF)


def _flag_pass_bit():
    """b = (v0 - 5) != 0, as produced by FlagConditionRecovery."""
    pred = _b("CmpEQ", _b("Sub", V0, _c(5, 32)), _c(0, 32), bits=1)
    return _not(pred), pred


# The real selector: (-1 + b) & C0 | ~(-1 + b) & C1  ->  (v0 - 5 == 0) ? C0 : C1
def test_vmp_minus_one_mask_selector():
    b, pred = _flag_pass_bit()
    mask = _b("Add", _c(-1 & 0xFFFFFFFFFFFFFFFF), Convert(None, 1, 64, False, b))
    sel = _b("Or", _b("And", mask, C0), _b("And", _bneg(mask), C1))
    out = OPT.optimize(sel)
    assert isinstance(out, ITE)
    s = str(out)
    assert "0x1400a0000" in s and "0x1400a0aaf" in s
    assert "- 0x5<32>" in s and "== 0x0<32>" in s
    # cond is the negation of b: the Not is cancelled, leaving the bare CmpEQ
    assert out.cond.likes(pred)


# Sign-extended boolean mask: sext(b) & A | ~sext(b) & B  ->  b ? A : B
def test_sign_extended_mask():
    b = _b("CmpLT", V0, _c(10, 32), bits=1)
    mask = Convert(None, 1, 64, True, b)  # signed widening -> 0/~0
    sel = _b("Or", _b("And", mask, C0), _b("And", _bneg(mask), C1))
    out = OPT.optimize(sel)
    assert isinstance(out, ITE)
    assert out.iftrue.likes(C0) and out.iffalse.likes(C1)
    assert out.cond.likes(b)


# Operand order should not matter.
def test_operand_order_insensitive():
    b = _b("CmpEQ", V0, _c(7, 32), bits=1)
    mask = Convert(None, 1, 64, True, b)
    sel = _b("Or", _b("And", C0, mask), _b("And", C1, _bneg(mask)))
    out = OPT.optimize(sel)
    assert isinstance(out, ITE)
    assert out.iftrue.likes(C0) and out.iffalse.likes(C1)


# Soundness: a non-boolean mask (an arbitrary value) must not be rewritten.
def test_bail_non_boolean_mask():
    mask = Tmp(None, None, 3, 64)  # not provably 0/~0
    sel = _b("Or", _b("And", mask, C0), _b("And", _bneg(mask), C1))
    assert OPT.optimize(sel) is None


# Soundness: two unrelated masks (a2 is not ~a1's mask) -> no rewrite.
def test_bail_unrelated_masks():
    b = _b("CmpEQ", V0, _c(7, 32), bits=1)
    mask = Convert(None, 1, 64, True, b)
    other = Convert(None, 1, 64, True, _b("CmpEQ", V0, _c(8, 32), bits=1))
    sel = _b("Or", _b("And", mask, C0), _b("And", other, C1))
    assert OPT.optimize(sel) is None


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
