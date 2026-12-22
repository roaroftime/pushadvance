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
from ailment import Block
from ailment.expression import (
    BinaryOp, UnaryOp, Convert, Const, Tmp, DirtyExpression, VEXCCallExpression,
    Load, Register, StackBaseOffset,
)
from ailment.statement import Assignment, Store, Call
from angr.analyses.decompiler.peephole_optimizations import flag_condition_recovery
from angr.analyses.decompiler.peephole_optimizations.flag_condition_recovery import (
    FlagConditionRecovery,
)

flag_condition_recovery.RAISE_ERRORS = True   # a crash in the pass must fail the test, not be logged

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


# --- helper results carry only O|S|Z|A|C|P: other bits must never become a
# predicate over dep1 (COPY would otherwise leak e.g. bit 21 of the raw word).
def test_copy_non_flag_bit_not_leaked():
    E = _rflags(0x0, Tmp(None, None, 5, 64))
    assert OPT.optimize(_extract_bit(E, 21)) is None
    assert OPT.optimize(_extract_bit(E, 1)) is None


# --- x86 numbers its cc_ops differently from amd64 (three widths per family) ---
def test_x86_helper_uses_x86_ccop_numbering():
    from angr.analyses.decompiler.peephole_optimizations.flag_condition_recovery import _decode_cc_op
    x86, amd64 = "x86g_calculate_eflags_all", "amd64g_calculate_rflags_all"
    assert _decode_cc_op(6, x86) == ("SUB", 32) and _decode_cc_op(6, amd64) == ("SUB", 16)
    assert _decode_cc_op(15, x86) == ("LOGIC", 32) and _decode_cc_op(15, amd64) == ("SBB", 32)
    assert _decode_cc_op(21, x86) == ("DEC", 32) and _decode_cc_op(22, x86) == ("SHL", 8)
    assert _decode_cc_op(28, amd64) == ("DEC", 64) and _decode_cc_op(29, amd64) == ("SHL", 8)
    assert _decode_cc_op(34, x86) is None and _decode_cc_op(45, amd64) is None and _decode_cc_op(7, "other") is None
    assert _decode_cc_op(0, x86) == ("COPY", 32)
    # x86 SUBL is cc_op 6: ZF -> a == b over the full 32 bits (not a 16-bit compare)
    a, b = Tmp(None, None, 0, 32), Tmp(None, None, 1, 32)
    ops = [_c(6, 32), a, b, _c(0, 32)]
    E = DirtyExpression(None, VEXCCallExpression(None, x86, ops, bits=32), bits=32)
    out = OPT.optimize(BinaryOp(None, "Shr", [BinaryOp(None, "And", [_c(0x40, 32), E], False, **TAGS),
                                              Const(None, None, 6, 8)], False, **TAGS))
    s = str(out)
    assert out is not None and "t0" in s and "t1" in s and "Conv" not in s.replace("Conv(1->32", "")


# --- Block-local forwarding (VMProtect "ultra": flags word kept in a VM slot) ---
def _slot(off, size=8):
    return Load(None, StackBaseOffset(None, 64, off), size, "Iend_LE")


def _store(off, data, size=8, **kw):
    return Store(None, StackBaseOffset(None, 64, off), data, size, "Iend_LE", **kw)


def _reg(off, bits=64):
    return Register(None, None, off, bits)


INPUT_SLOT = _slot(32, 4)   # the scanf'd int lives at stack_base+32


def _ultra_flag():
    """rflags(LOGICL, input - 5): ZF <=> input == 5."""
    sub = BinaryOp(None, "Sub", [INPUT_SLOT, _c(5, 32)], False, **TAGS)
    return _rflags(0x13, _conv32to64(sub))


def _ultra_use(read):
    """~(0x..f7ea & <read> | 0x815 & ADDL(~input, 5)), bit 6 -- the real
    just_if_ultra_vmp extraction, with the flags word behind a read."""
    decoy_call = _rflags(0x3, _conv32to64(UnaryOp(None, "BitwiseNeg", INPUT_SLOT)), 5)
    decoy = UnaryOp(None, "BitwiseNeg",
                    BinaryOp(None, "Or",
                             [_and(_c(0xfffffffffffff7ea), read), _and(_c(0x815), decoy_call)],
                             False, **TAGS))
    return _extract_bit(decoy, 6)


def _run(stmts, use):
    blk = Block(0x1000, 0, statements=list(stmts))
    return OPT.optimize(use, stmt_idx=len(stmts), block=blk)


def _is_recovered(out):
    s = str(out)
    return out is not None and "rflags" not in s and "- 0x5<32>" in s and "== 0x0<32>" in s


def test_forward_stack_store_ultra_shape():
    stmts = [
        _store(-456, _ultra_flag()),
        _store(-40, _slot(-120)),          # unrelated slot copy
        _store(-88, _reg(64)),             # unrelated register spill
    ]
    assert _is_recovered(_run(stmts, _ultra_use(_slot(-456))))


def test_forward_needs_block_context():
    assert OPT.optimize(_ultra_use(_slot(-456))) is None


def test_forward_only_sees_earlier_statements():
    blk = Block(0x1000, 0, statements=[_store(-40, _reg(64)), _store(-456, _ultra_flag())])
    assert OPT.optimize(_ultra_use(_slot(-456)), stmt_idx=1, block=blk) is None


def test_forward_bails_when_slot_overwritten():
    stmts = [_store(-456, _ultra_flag()), _store(-456, _reg(64))]
    assert _run(stmts, _ultra_use(_slot(-456))) is None


def test_forward_bails_on_partial_overwrite():
    stmts = [_store(-456, _ultra_flag()), _store(-456, _reg(64, 8), size=1)]
    assert _run(stmts, _ultra_use(_slot(-456))) is None


def test_forward_bails_when_input_overwritten():
    # the flag was computed from stack_base+32, which then changes
    stmts = [_store(-456, _ultra_flag()), _store(32, Const(None, None, 7, 32), size=4)]
    assert _run(stmts, _ultra_use(_slot(-456))) is None


def test_forward_bails_when_input_partially_overwritten():
    stmts = [_store(-456, _ultra_flag()), _store(34, Const(None, None, 7, 8), size=1)]
    assert _run(stmts, _ultra_use(_slot(-456))) is None


def test_forward_bails_on_call_statement():
    stmts = [_store(-456, _ultra_flag()), Call(None, _c(0x140001762))]
    assert _run(stmts, _ultra_use(_slot(-456))) is None


def test_forward_bails_on_call_in_expression():
    call_expr = Call(None, _c(0x140001762), bits=64)
    for mid in (Assignment(None, _reg(16), call_expr),
                _store(-40, call_expr),
                _store(-40, BinaryOp(None, "Add", [call_expr, _c(1)], False, **TAGS))):
        stmts = [_store(-456, _ultra_flag()), mid]
        assert _run(stmts, _ultra_use(_slot(-456))) is None


def test_forward_bails_on_store_through_pointer():
    ptr_store = Store(None, _reg(16), _c(0), 8, "Iend_LE")
    stmts = [_store(-456, _ultra_flag()), ptr_store]
    assert _run(stmts, _ultra_use(_slot(-456))) is None


def test_forward_bails_on_guarded_store():
    stmts = [_store(-456, _ultra_flag(), guard=Tmp(None, None, 3, 1))]
    assert _run(stmts, _ultra_use(_slot(-456))) is None
    stmts = [_store(-456, _ultra_flag()), _store(-40, _c(0), guard=Tmp(None, None, 3, 1))]
    assert _run(stmts, _ultra_use(_slot(-456))) is None


def test_forward_bails_on_big_endian():
    be = Store(None, StackBaseOffset(None, 64, -456), _ultra_flag(), 8, "Iend_BE")
    assert _run([be], _ultra_use(_slot(-456))) is None


def test_forward_partial_width_store():
    # 4-byte store, 8-byte read: bit 6 lives in the bytes that were written...
    stmts = [_store(-456, Convert(None, 64, 32, False, _ultra_flag()), size=4)]
    assert _is_recovered(_run(stmts, _ultra_use(_slot(-456))))
    # ...but a bit in the upper half was not, so it must not be resolved.
    upper = _shr(_and(_c(1 << 38), _slot(-456)), 38)
    assert _run(stmts, upper) is None


def test_forward_read_at_byte_offset():
    # Reading the slot one byte in: bit 6 of the read is bit 14 of the stored
    # word, which is not a flag bit of the helper (a constant 0), so there is
    # no predicate to recover.
    stmts = [_store(-456, _ultra_flag())]
    assert _run(stmts, _ultra_use(_slot(-455, 4))) is None
    # The flags word stored one byte above the read's base: ZF is bit 6 + 8.
    stmts = [_store(-455, _ultra_flag())]
    assert _is_recovered(_run(stmts, _shr(_and(_c(1 << 14), _slot(-456)), 14)))
    # ...and bit 6 of that read is byte -456, which nothing in the block wrote.
    assert _run(stmts, _shr(_and(_c(1 << 6), _slot(-456)), 6)) is None


def test_forward_through_tmp():
    t = Tmp(None, None, 77, 64)
    stmts = [Assignment(None, t, _ultra_flag()), _store(-40, _reg(64))]
    assert _is_recovered(_run(stmts, _ultra_use(t)))


def test_forward_through_register():
    r = _reg(16)
    stmts = [Assignment(None, r, _ultra_flag()), Assignment(None, _reg(24), _c(1))]
    assert _is_recovered(_run(stmts, _ultra_use(r)))


def test_forward_register_bails_on_redefinition_and_partial_write():
    r = _reg(16)
    stmts = [Assignment(None, r, _ultra_flag()), Assignment(None, _reg(16, 32), Const(None, None, 1, 32))]
    assert _run(stmts, _ultra_use(r)) is None      # low half overwritten
    stmts = [Assignment(None, r, _ultra_flag()), Assignment(None, _reg(17, 8), Const(None, None, 1, 8))]
    assert _run(stmts, _ultra_use(r)) is None      # one byte overwritten


def test_forward_bails_when_register_input_changes():
    # flag computed from rcx, rcx then reassigned before the use
    rcx = _reg(24, 32)
    flag = _rflags(0x13, _conv32to64(BinaryOp(None, "Sub", [rcx, _c(5, 32)], False, **TAGS)))
    stmts = [_store(-456, flag), Assignment(None, _reg(24), _c(9))]
    assert _run(stmts, _ultra_use(_slot(-456))) is None
    stmts = [_store(-456, flag), Assignment(None, _reg(32), _c(9))]   # other register: fine
    out = _run(stmts, _ultra_use(_slot(-456)))
    assert out is not None and "rflags" not in str(out)


def test_forward_bails_on_self_referential_definition():
    t = Tmp(None, None, 78, 32)
    flag = _rflags(0x13, _conv32to64(BinaryOp(None, "Sub", [t, _c(5, 32)], False, **TAGS)))
    t64 = Tmp(None, None, 78, 64)
    stmts = [Assignment(None, t64, flag)]          # t78 = rflags(.., t78 - 5): old value is gone
    assert _run(stmts, _ultra_use(t64)) is None


def test_forward_chain_of_copies():
    stmts = [_store(-456, _ultra_flag()), _store(-464, _slot(-456)), _store(-472, _slot(-464))]
    assert _is_recovered(_run(stmts, _ultra_use(_slot(-472))))


def test_forward_chain_bails_when_origin_input_changes_late():
    # The flag's input changes *after* the copy: the copy still holds the old
    # flag, but a predicate over the input would now be evaluated on new data.
    stmts = [_store(-456, _ultra_flag()), _store(-464, _slot(-456)),
             _store(32, Const(None, None, 7, 32), size=4)]
    assert _run(stmts, _ultra_use(_slot(-464))) is None


def test_forward_chain_bails_when_middle_slot_changes():
    stmts = [_store(-456, _ultra_flag()), _store(-464, _slot(-456)), _store(-456, _reg(64))]
    # -464 still holds the flag and the flag's own input is intact -> fine
    assert _is_recovered(_run(stmts, _ultra_use(_slot(-464))))
    # but reading -456 now yields the register
    assert _run(stmts, _ultra_use(_slot(-456))) is None


def test_forward_non_stack_load_input_bails():
    # flag computed from *rax: an in-between stack store might alias it
    deref = Load(None, _reg(16), 4, "Iend_LE")
    flag = _rflags(0x13, _conv32to64(BinaryOp(None, "Sub", [deref, _c(5, 32)], False, **TAGS)))
    stmts = [_store(-456, flag), _store(-40, _reg(64))]
    assert _run(stmts, _ultra_use(_slot(-456))) is None


def test_forward_signed_compare_through_slot():
    rf = _rflags(0x7, _conv32to64(INPUT_SLOT), 5)   # SUBL(input, 5)
    stmts = [_store(-456, rf), _store(-40, _reg(64))]
    cond = BinaryOp(None, "CmpNE", [_flagbit(_slot(-456), 7), _flagbit(_slot(-456), 11)], False, bits=1)
    out = _run(stmts, cond)
    assert isinstance(out, BinaryOp) and out.op == "CmpLT" and out.signed and "rflags" not in str(out)
    # input changes before the use -> no rewrite
    stmts.append(_store(32, Const(None, None, 7, 32), size=4))
    assert _run(stmts, cond) is None


def test_forward_signed_compare_bails_on_narrowed_of():
    # OF (bit 11) read back through a 1-byte slot read cannot be OF at all
    rf = _rflags(0x7, _conv32to64(INPUT_SLOT), 5)
    stmts = [_store(-456, rf)]
    narrow = Convert(None, 8, 64, False, _slot(-456, 1))
    cond = BinaryOp(None, "CmpNE", [_flagbit(_slot(-456), 7), _flagbit(narrow, 11)], False, bits=1)
    assert _run(stmts, cond) is None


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
