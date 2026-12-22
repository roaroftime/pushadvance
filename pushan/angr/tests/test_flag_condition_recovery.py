"""Tests for the FlagConditionRecovery peephole optimization.

These build AIL expressions directly (no binary needed) in the exact shapes
produced for VMProtect/Themida virtualized comparisons -- including the real
decoy-pair tree observed in samples/just_if_vmp -- and assert that extracted
condition-flag bits are rewritten to clean comparisons, while unmodeled cases
are left untouched.

Run standalone (inside the pushan container):
    /opt/pushan/bin/python -m pytest pushan/angr/tests/test_flag_condition_recovery.py
or just:
    /opt/pushan/bin/python pushan/angr/tests/test_flag_condition_recovery.py
"""
from ailment.expression import (
    BinaryOp, UnaryOp, Convert, Const, Tmp, DirtyExpression, VEXCCallExpression,
)
from angr.analyses.decompiler.peephole_optimizations.flag_condition_recovery import (
    FlagConditionRecovery,
)

OPT = FlagConditionRecovery(None, None)
TAGS = {"ins_addr": 0x1000, "vex_block_addr": 0x1000, "vex_stmt_idx": 0}


def _c(v, bits=64):
    return Const(None, None, v, bits)


def _rflags(cc_op, dep1, dep2=0, ndep=0, name="amd64g_calculate_rflags_all"):
    ops = [_c(cc_op), dep1,
           dep2 if not isinstance(dep2, int) else _c(dep2),
           ndep if not isinstance(ndep, int) else _c(ndep)]
    return DirtyExpression(None, VEXCCallExpression(None, name, ops, bits=64), bits=64)


def _conv32to64(x):
    return Convert(None, 32, 64, False, x)


def _shr(a, n):
    return BinaryOp(None, "Shr", [a, _c(n)], False, **TAGS)


def _and(a, b):
    return BinaryOp(None, "And", [a, b], False, **TAGS)


def _extract_bit(E, k):
    """(E & (1<<k)) >> k"""
    return _shr(_and(_c(1 << k), E), k)


INPUT = Tmp(None, None, 0, 32)   # stand-in for a 32-bit input variable


# ZF of LOGICL(x) -> x == 0
def test_zf_logicl_eq_zero():
    E = _rflags(0x13, _conv32to64(INPUT))
    s = str(OPT.optimize(_extract_bit(E, 6)))
    assert "== 0x0<32>" in s and "rflags" not in s and "0x40" not in s


# Real VMProtect decoy pair: ~(0x7ea & LOGICL(input-5) | 0x815 & ADDL(~input,5)), bit 6.
# Only the first helper's mask covers bit 6, so the decoy must drop out, leaving
# NOT((input-5)==0).
def test_decoy_pair_collapses():
    sub = BinaryOp(None, "Sub", [INPUT, _c(5, 32)], False, **TAGS)
    call_a = _rflags(0x13, _conv32to64(sub))                                   # LOGICL(input-5)
    call_b = _rflags(0x3, _conv32to64(UnaryOp(None, "BitwiseNeg", INPUT)), 5)   # ADDL(~input,5) decoy
    decoy = UnaryOp(None, "BitwiseNeg",
                    BinaryOp(None, "Or",
                             [_and(_c(0x7ea), call_a), _and(_c(0x815), call_b)], False, **TAGS))
    s = str(OPT.optimize(_extract_bit(decoy, 6)))
    assert "Not" in s and "- 0x5<32>" in s and "== 0x0<32>" in s
    assert "rflags" not in s and "0x815" not in s and "0x7ea" not in s


# CF of SUBL(a,b) -> a <u b (bit 0)
def test_cf_subl_unsigned_lt():
    E = _rflags(0x7, _conv32to64(INPUT), _conv32to64(Tmp(None, None, 1, 32)))
    s = str(OPT.optimize(_extract_bit(E, 0)))
    assert "t0" in s and "t1" in s and "rflags" not in s


# ZF of SUBL(a,b) -> a == b
def test_zf_subl_eq():
    E = _rflags(0x7, _conv32to64(INPUT), _conv32to64(Tmp(None, None, 1, 32)))
    s = str(OPT.optimize(_extract_bit(E, 6)))
    assert "==" in s and "t0" in s and "t1" in s and "rflags" not in s


# The (E >> k) & 1 shape is also recognized.
def test_shape_shr_then_and1():
    E = _rflags(0x13, _conv32to64(INPUT))
    s = str(OPT.optimize(_and(_shr(E, 6), _c(1))))
    assert "== 0x0<32>" in s and "rflags" not in s


# Soundness: an unmodeled cc_op (SHLL = 0x1f) must not be rewritten.
def test_bail_unmodeled_ccop():
    E = _rflags(0x1f, _conv32to64(INPUT))
    assert OPT.optimize(_extract_bit(E, 6)) is None


# Soundness: the parity flag (bit 2) is not modeled -> no rewrite.
def test_bail_parity_flag():
    E = _rflags(0x13, _conv32to64(INPUT))
    assert OPT.optimize(_extract_bit(E, 2)) is None


# A bit extraction that does not bottom out in a flag helper is left alone.
def test_bail_non_flag_bit():
    assert OPT.optimize(_extract_bit(Tmp(None, None, 9, 64), 6)) is None


# COPY op: dep1 is the raw flags word; any bit -> (dep1 >> k) & 1 style predicate.
def test_copy_raw_flag_bit():
    E = _rflags(0x0, Tmp(None, None, 5, 64))
    s = str(OPT.optimize(_extract_bit(E, 11)))
    assert "t5" in s and "!=" in s and "rflags" not in s


# Themida shape: (rflags_SUBL(v0,5) & 0x40) == 0  ->  !(v0 == 5)  ==  v0 != 5
def test_flag_zero_compare_themida():
    rf = _rflags(0x7, _conv32to64(INPUT), 5)  # SUBL(v0, 5); ZF at bit 6 = (v0==5)
    anded = BinaryOp(None, "And", [Convert(None, 64, 32, False, rf), _c(0x40, 32)], False, **TAGS)
    cond = BinaryOp(None, "CmpEQ", [anded, _c(0, 32)], False, bits=1)
    s = str(OPT.optimize(cond))
    assert "!=" in s and "t0" in s and "0x5" in s and "rflags" not in s


# (rflags_SUBL(v0,5) & 0x40) != 0  ->  v0 == 5
def test_flag_nonzero_compare():
    rf = _rflags(0x7, _conv32to64(INPUT), 5)
    anded = BinaryOp(None, "And", [Convert(None, 64, 32, False, rf), _c(0x40, 32)], False, **TAGS)
    cond = BinaryOp(None, "CmpNE", [anded, _c(0, 32)], False, bits=1)
    s = str(OPT.optimize(cond))
    assert "==" in s and "t0" in s and "0x5" in s and "rflags" not in s


# Soundness: a multi-bit mask is not a single-flag test -> no rewrite.
def test_flag_zero_compare_bails_multibit_mask():
    rf = _rflags(0x7, _conv32to64(INPUT), 5)
    anded = BinaryOp(None, "And", [Convert(None, 64, 32, False, rf), _c(0xC0, 32)], False, **TAGS)
    cond = BinaryOp(None, "CmpEQ", [anded, _c(0, 32)], False, bits=1)
    assert OPT.optimize(cond) is None


# --- Path C: signed comparison via the SF/OF flag pair (loop_themida shape) ---
def _flagbit(ccall, k):
    """Conv(64->32, Shr(Conv(32->64, And(Conv(64->32, ccall), 1<<k)), k)) -- the
    exact mask-and-shift the Themida loop uses to isolate flag bit k."""
    inner = BinaryOp(None, "And", [Convert(None, 64, 32, False, ccall), _c(1 << k, 32)], False, **TAGS)
    shr = BinaryOp(None, "Shr", [Convert(None, 32, 64, False, inner), Const(None, None, k, 8)], False, **TAGS)
    return Convert(None, 64, 32, False, shr)


def test_signed_ge_from_sf_eq_of():
    rf = _rflags(0x7, _conv32to64(INPUT), 5)  # SUBL(v0, 5)
    cond = BinaryOp(None, "CmpEQ", [_flagbit(rf, 7), _flagbit(rf, 11)], False, bits=1)  # SF == OF
    out = OPT.optimize(cond)
    assert isinstance(out, BinaryOp) and out.op == "CmpGE" and out.signed
    s = str(out)
    assert "t0" in s and "0x5" in s and "rflags" not in s


def test_signed_lt_from_sf_ne_of():
    rf = _rflags(0x7, _conv32to64(INPUT), 5)
    cond = BinaryOp(None, "CmpNE", [_flagbit(rf, 7), _flagbit(rf, 11)], False, bits=1)  # SF != OF
    out = OPT.optimize(cond)
    assert isinstance(out, BinaryOp) and out.op == "CmpLT" and out.signed


def test_signed_compare_operand_order():
    rf = _rflags(0x7, _conv32to64(INPUT), 5)
    cond = BinaryOp(None, "CmpEQ", [_flagbit(rf, 11), _flagbit(rf, 7)], False, bits=1)  # OF == SF
    out = OPT.optimize(cond)
    assert isinstance(out, BinaryOp) and out.op == "CmpGE" and out.signed


# Soundness: SF compared to SF (not the SF/OF pair) must not become a compare.
def test_signed_compare_bails_same_bit():
    rf = _rflags(0x7, _conv32to64(INPUT), 5)
    cond = BinaryOp(None, "CmpEQ", [_flagbit(rf, 7), _flagbit(rf, 7)], False, bits=1)
    assert OPT.optimize(cond) is None


# Soundness: SF/OF from different SUBs must not be merged.
def test_signed_compare_bails_different_calls():
    rf1 = _rflags(0x7, _conv32to64(INPUT), 5)
    rf2 = _rflags(0x7, _conv32to64(INPUT), 6)
    cond = BinaryOp(None, "CmpEQ", [_flagbit(rf1, 7), _flagbit(rf2, 11)], False, bits=1)
    assert OPT.optimize(cond) is None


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
