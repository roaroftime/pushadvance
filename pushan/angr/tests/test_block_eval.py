"""Tests for the block-local abstract evaluator (_block_eval) and the
VMConditionEvaluation pass built on it.

Binary-free.  Besides shape tests taken from the VMProtect samples, this file
contains the two checks the soundness of the pass rests on:

* ``concrete_flags`` is compared against angr's own implementation of the VEX
  flag helpers on random inputs, and
* a differential fuzzer builds random blocks (overlapping stack slots, copies,
  flag helpers, calls, stores through pointers, guarded stores), runs them in a
  small concrete interpreter from random initial states, and checks that every
  condition the evaluator recovers has the same truth value as the original.

Run standalone (inside the pushan container):
    /opt/pushan/bin/python pushan/angr/tests/test_block_eval.py
"""
import os
import random

from ailment import Block
from ailment.expression import (
    BinaryOp, UnaryOp, Convert, Const, Tmp, DirtyExpression, VEXCCallExpression,
    Load, Register, StackBaseOffset, ITE,
)
from ailment.statement import Assignment, Store, Call, ConditionalJump, Label
from angr.analyses.decompiler.peephole_optimizations import _block_eval as be
from angr.analyses.decompiler.peephole_optimizations._block_eval import (
    BlockEvaluator, concrete_flags, decode_cc_op, ZERO, ONE, b_and, b_or, b_xor, b_not,
)
from angr.analyses.decompiler.peephole_optimizations import vm_condition_evaluation
from angr.analyses.decompiler.peephole_optimizations.vm_condition_evaluation import (
    VMConditionEvaluation, VMConditionSnapshot,
)

vm_condition_evaluation.RAISE_ERRORS = True   # a crash in the pass must fail the test, not be logged

TAGS = {"ins_addr": 0x1000}
PASS = VMConditionEvaluation(None, None)

ADDL, SUBL, LOGICL, LOGICQ, SUBQ = 3, 7, 0x13, 0x14, 8


def c(v, bits=64):
    return Const(None, None, v & ((1 << bits) - 1), bits)


def slot(off, size=8):
    return Load(None, StackBaseOffset(None, 64, off), size, "Iend_LE")


def store(off, data, size=None, **kw):
    return Store(None, StackBaseOffset(None, 64, off), data, data.bits // 8 if size is None else size, "Iend_LE", **kw)


def reg(off, bits=64):
    return Register(None, None, off, bits)


def tmp(i, bits=64):
    return Tmp(None, None, i, bits)


def binop(op, a, b, signed=False, **kw):
    return BinaryOp(None, op, [a, b], signed, **kw, **TAGS)


def bnot(a):
    return UnaryOp(None, "BitwiseNeg", a, **TAGS)


def conv(a, to, signed=False):
    return Convert(None, a.bits, to, signed, a, **TAGS)


def rflags(cc_op, dep1, dep2=None, ndep=None, name="amd64g_calculate_rflags_all", bits=64):
    ops = [c(cc_op, bits), dep1, c(0, bits) if dep2 is None else dep2, c(0, bits) if ndep is None else ndep]
    return DirtyExpression(None, VEXCCallExpression(None, name, ops, bits=bits), bits=bits)


def cjump(cond):
    return ConditionalJump(None, cond, c(0x2000), c(0x3000), **TAGS)


def recover(stmts, cond, read_ro=None, is_static_addr=None, le=False):
    """Run the evaluator on ``stmts`` followed by a jump on ``cond``; return
    the recovered condition expression (or None)."""
    blk = Block(0x1000, 0, statements=list(stmts) + [cjump(cond)])
    ev = BlockEvaluator(blk, len(stmts), read_ro=read_ro, is_static_addr=is_static_addr, little_endian_registers=le)
    bit = ev.evaluate_bool(cond)
    return ev.to_expr(bit, TAGS)


# ---------------------------------------------------------------------------
# boolean-function algebra
# ---------------------------------------------------------------------------
def test_boolfn_algebra():
    a, b = ((0,), 0b10), ((1,), 0b10)
    assert b_xor(a, a) == ZERO and b_and(a, b_not(a)) == ZERO and b_or(a, b_not(a)) == ONE
    assert b_xor(a, b_xor(a, b)) == b          # x ^ (x ^ y) == y, and x is dropped
    assert b_and(a, None) is None and b_and(ZERO, None) == ZERO and b_or(ONE, None) == ONE
    assert b_xor(a, None) is None and b_not(None) is None
    assert b_or(b_and(a, b), b_and(a, b_not(b))) == a
    many = ZERO
    for i in range(be.MAX_VARS + 1):
        many = b_xor(many, ((i,), 0b10))
    assert many is None                        # too many atoms -> unknown, not wrong


# ---------------------------------------------------------------------------
# flag semantics
# ---------------------------------------------------------------------------
def test_decode_cc_op_per_guest():
    assert decode_cc_op(7, "amd64") == ("SUB", 32) and decode_cc_op(6, "x86") == ("SUB", 32)
    assert decode_cc_op(6, "amd64") == ("SUB", 16) and decode_cc_op(15, "x86") == ("LOGIC", 32)
    assert decode_cc_op(0x14, "amd64") == ("LOGIC", 64) and decode_cc_op(29, "amd64") == ("SHL", 8)
    assert decode_cc_op(22, "x86") == ("SHL", 8) and decode_cc_op(-1, "amd64") is None
    assert decode_cc_op(44, "amd64") == ("ROR", 64) and decode_cc_op(33, "x86") == ("ROR", 32)
    assert decode_cc_op(45, "amd64") is None and decode_cc_op(34, "x86") is None      # multiplies: not modelled


def test_concrete_flags_match_angr_reference():
    import claripy
    from angr.engines.vex.claripy import ccall

    rnd = random.Random(1234)
    interesting = [0, 1, 2, 5, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
                   0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF]
    checked = 0
    for guest, platform, nbits, top in (("amd64", "AMD64", 64, 44), ("x86", "X86", 32, 33)):
        for cc_op in range(0, top + 1):
            family, width = decode_cc_op(cc_op, guest)
            for _ in range(60):
                d1 = rnd.choice(interesting) if rnd.random() < 0.5 else rnd.getrandbits(64)
                d2 = rnd.choice(interesting) if rnd.random() < 0.5 else rnd.getrandbits(64)
                nd = rnd.getrandbits(1) if rnd.random() < 0.7 else rnd.getrandbits(64)
                d1 &= (1 << nbits) - 1
                d2 &= (1 << nbits) - 1
                nd &= (1 << nbits) - 1
                ref = ccall.pc_calculate_rdata_all(
                    None, cc_op, claripy.BVV(d1, nbits), claripy.BVV(d2, nbits), claripy.BVV(nd, nbits),
                    platform=platform)
                assert ref.op == "BVV", ref
                mine = concrete_flags(family, width, d1, d2, nd)
                assert mine == ref.args[0], (guest, cc_op, family, width, hex(d1), hex(d2), hex(nd),
                                             hex(mine), hex(ref.args[0]))
                checked += 1
    assert checked > 2000


def _flag(word, k):
    return (word >> k) & 1


def test_vmp_sub_identities_exhaustive_8bit():
    # a - b computed as ~(~a + b): carry/overflow of the ADD are borrow/overflow
    # of the SUB; and the atom algebra OF == NEG ^ SLT, SLT == SF ^ OF.
    for a in range(256):
        for b in range(256):
            sub = concrete_flags("SUB", 8, a, b, 0)
            add = concrete_flags("ADD", 8, a ^ 0xFF, b, 0)
            assert _flag(add, 0) == _flag(sub, 0) == int(a < b)
            assert _flag(add, 11) == _flag(sub, 11)
            sa, sb = a - 256 if a & 0x80 else a, b - 256 if b & 0x80 else b
            neg = ((a - b) >> 7) & 1
            assert _flag(sub, 7) == neg and _flag(sub, 6) == int(a == b)
            assert _flag(sub, 11) == neg ^ int(sa < sb)
            logic = concrete_flags("LOGIC", 8, (a - b) & 0xFF, 0, 0)
            assert _flag(logic, 6) == int(a == b) and _flag(logic, 7) == neg


def test_feasible_set_covers_reality():
    # The catalog may treat infeasible (EQ, ULT, SLT, NEG) combinations as
    # don't-cares, so every combination that can really occur must be feasible.
    seen = set()
    for a in range(256):
        for b in range(256):
            sa, sb = a - 256 if a & 0x80 else a, b - 256 if b & 0x80 else b
            seen.add((int(a == b), int(a < b), int(sa < sb), ((a - b) >> 7) & 1))
    feasible = {(j & 1, (j >> 1) & 1, (j >> 2) & 1, (j >> 3) & 1) for j in be._FEASIBLE}
    assert seen <= feasible, seen - feasible
    assert seen == feasible  # and the care set is exact, so nothing is left on the table


# ---------------------------------------------------------------------------
# shapes
# ---------------------------------------------------------------------------
I32 = slot(-244, 4)   # the loop counter / input, a live-in 32-bit stack variable


def _bit(word, k):
    """(word >> k) & 1 as a 64-bit value"""
    return binop("And", binop("Shr", word, c(k, 8)), c(1))


def _nz(x):
    return binop("CmpNE", x, c(0, x.bits), bits=1)


def test_direct_flag_bits():
    sub = rflags(SUBL, conv(I32, 64), c(5))
    s = str(recover([], _nz(_bit(sub, 6))))
    assert "==" in s and "0x5<32>" in s and "rflags" not in s
    out = recover([], _nz(_bit(sub, 0)))
    assert out.op == "CmpLT" and not out.signed
    # SF ^ OF  ->  signed less-than
    out = recover([], _nz(binop("Xor", _bit(sub, 7), _bit(sub, 11))))
    assert out.op == "CmpLT" and out.signed and "rflags" not in str(out)
    # ZF | (SF ^ OF)  ->  signed <=
    out = recover([], _nz(binop("Or", _bit(sub, 6), binop("Xor", _bit(sub, 7), _bit(sub, 11)))))
    assert out.op == "CmpLE" and out.signed
    # !ZF & !(SF ^ OF)  ->  signed >
    le = binop("Or", _bit(sub, 6), binop("Xor", _bit(sub, 7), _bit(sub, 11)))
    out = recover([], binop("CmpEQ", le, c(0), bits=1))
    assert out.op == "CmpGT" and out.signed
    # CF | ZF -> unsigned <= ; !(CF | ZF) -> unsigned >
    be_ = binop("Or", _bit(sub, 0), _bit(sub, 6))
    out = recover([], _nz(be_))
    assert out.op == "CmpLE" and not out.signed
    out = recover([], binop("CmpEQ", be_, c(0), bits=1))
    assert out.op == "CmpGT" and not out.signed
    # bits the helper never sets are zero; parity is not modelled
    assert recover([], _nz(_bit(sub, 21))).value == 0
    assert recover([], _nz(_bit(sub, 2))) is None


def test_shift_and_rotate_flags():
    # if (x >> 3) / if ((int)(x << 1) < 0): flags of a shift are flags of its result
    x = I32
    res = binop("Shr", x, c(3, 8))
    last = binop("Shr", x, c(2, 8))
    f = rflags(35, conv(res, 64), conv(last, 64))                  # amd64 SHRL
    out = recover([], _nz(_bit(f, 6)))
    assert out is not None and out.op == "CmpEQ" and ">>" in str(out) and "rflags" not in str(out)
    out = recover([], _nz(_bit(f, 7)))
    assert out is not None and out.op == "CmpLT" and out.signed
    assert recover([], _nz(_bit(f, 4))).value == 0                  # AF is cleared
    # the carry of a rotate is a bit of its result: unknown here, but constant operands evaluate
    k = rflags(39, c(0x80000001), c(0), c(0x40))                   # amd64 ROLL of a constant, ZF carried in ndep
    assert recover([], _nz(_bit(k, 0))).value == 1 and recover([], _nz(_bit(k, 6))).value == 1
    assert recover([], _nz(_bit(k, 11))).value == 0                 # sign == carry -> OF clear
    # the x86 numbering of the same thing
    f86 = DirtyExpression(None, VEXCCallExpression(None, "x86g_calculate_eflags_all",
                                                   [c(27, 32), res, last, c(0, 32)], bits=32), bits=32)   # x86 SHRL
    out = recover([], binop("CmpNE", binop("And", binop("Shr", f86, c(6, 8)), c(1, 32)), c(0, 32), bits=1))
    assert out is not None and out.op == "CmpEQ" and "rflags" not in str(out)


def test_condition_helper():
    def cond(code):
        ops = [c(code), c(SUBL), conv(I32, 64), c(5), c(0)]
        return DirtyExpression(None, VEXCCallExpression(None, "amd64g_calculate_condition", ops, bits=64), bits=64)
    expect = {4: ("CmpEQ", False), 5: ("CmpNE", False), 2: ("CmpLT", False), 3: ("CmpGE", False),
              6: ("CmpLE", False), 7: ("CmpGT", False), 12: ("CmpLT", True), 13: ("CmpGE", True),
              14: ("CmpLE", True), 15: ("CmpGT", True)}
    for code, (op, signed) in expect.items():
        out = recover([], _nz(cond(code)))
        assert out.op == op and bool(out.signed) == signed, (code, out)


def _vmp_sub_flags(stmts_out, x_slot=-244):
    """Emit the VMProtect idiom for flags(x - 5) on the VM stack and return the
    expression reading the merged flags word (slot -320, 8 bytes)."""
    s = stmts_out
    s.append(store(-320, slot(x_slot, 4)))                                   # push x
    s.append(store(-320, bnot(slot(-320, 4))))                               # ~x
    s.append(store(-316, binop("Add", slot(-320, 4), c(5, 32))))             # ~x + 5
    s.append(store(-340, rflags(ADDL, conv(slot(-320, 4), 64), c(5))))       # flags of the add
    s.append(Assignment(None, tmp(587), slot(-340)))
    s.append(Assignment(None, tmp(700), conv(binop("And", bnot(slot(-316, 4)), bnot(slot(-316, 4))), 64)))
    s.append(store(-340, rflags(LOGICL, tmp(700))))                          # flags of ~(~x+5)
    s.append(Assignment(None, tmp(169), slot(-340)))
    # NOR-gate merge: (0x815 & t587) + (~0x815 & t169)
    s.append(store(-320, tmp(587)))
    s.append(store(-328, tmp(587)))
    s.append(store(-320, binop("And", bnot(slot(-328)), bnot(slot(-320)))))  # ~t587
    s.append(store(-320, binop("And", c(0x815), bnot(slot(-320)))))          # 0x815 & t587
    s.append(store(-328, tmp(169)))
    s.append(store(-336, tmp(169)))
    s.append(store(-328, binop("Or", bnot(slot(-336)), bnot(slot(-328)))))   # ~t169
    s.append(store(-328, binop("And", c(~0x815), bnot(slot(-328)))))         # ~0x815 & t169
    s.append(store(-320, binop("Add", slot(-328), slot(-320))))
    return slot(-320)


def test_vmp_sub_idiom_recovers_all_compares():
    stmts = []
    flags = _vmp_sub_flags(stmts)
    out = recover(stmts, _nz(_bit(flags, 6)))
    assert out.op == "CmpEQ" and "0x5<32>" in str(out) and "stack_base-244" in str(out)
    out = recover(stmts, _nz(_bit(flags, 0)))
    assert out.op == "CmpLT" and not out.signed
    out = recover(stmts, _nz(binop("Xor", _bit(flags, 7), _bit(flags, 11))))
    assert out.op == "CmpLT" and out.signed
    out = recover(stmts, binop("CmpEQ", binop("Xor", _bit(flags, 7), _bit(flags, 11)), c(0), bits=1))
    assert out.op == "CmpGE" and out.signed
    out = recover(stmts, _nz(binop("Or", _bit(flags, 6), binop("Xor", _bit(flags, 7), _bit(flags, 11)))))
    assert out.op == "CmpLE" and out.signed
    for o in (out,):
        assert "rflags" not in str(o) and "t587" not in str(o)


def _rol32(v, n):
    v &= 0xFFFFFFFF
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def test_vmp_flags_of_flags_and_handler_select():
    # The rest of the loop_vmp dance: isolate SF and OF, take the flags *of
    # those* ANDs, xor the two ZF bits, build a mask and select between two
    # encrypted handler addresses that are then decrypted from read-only data.
    stmts = []
    flags = _vmp_sub_flags(stmts)
    stmts.append(Assignment(None, tmp(927), flags))
    stmts.append(store(-400, rflags(LOGICQ, binop("And", c(0x80), tmp(927)))))
    stmts.append(Assignment(None, tmp(989), slot(-400)))
    stmts.append(store(-400, rflags(LOGICQ, binop("And", c(0x800), tmp(927)))))
    stmts.append(Assignment(None, tmp(726), slot(-400)))
    # xor via NOR gates: nor(nor(a, b), and(a, b))
    stmts.append(store(-408, binop("And", bnot(tmp(989)), bnot(tmp(726)))))          # nor
    stmts.append(store(-416, binop("And", tmp(989), tmp(726))))                      # and
    stmts.append(store(-424, binop("And", bnot(slot(-408)), bnot(slot(-416)))))      # xor
    stmts.append(store(-424, binop("And", c(0x40), bnot(slot(-424)))))               # ZF of ~xor
    stmts.append(store(-432, binop("Shr", slot(-424), c(6, 8))))
    stmts.append(store(-432, binop("Add", c(-1), slot(-432))))                       # mask
    A, B = 0x14001E57C, 0x14001E496
    stmts.append(store(-440, binop("Add", binop("And", slot(-432), c(A)), binop("And", bnot(slot(-432)), c(B)))))
    stmts.append(Assignment(None, tmp(1537), slot(-440)))
    stmts.append(store(-472, tmp(1537)))
    table = {A: 0x11111111, B: 0x22222222}

    def read_ro(addr, size, endness):
        return table.get(addr) if size == 4 else None

    key = binop("Xor", Load(None, slot(-472), 4, "Iend_LE"), slot(-472, 4))
    decrypted = binop("Add", binop("Rol", UnaryOp(None, "Neg", key, **TAGS), c(1, 8)), c(1, 32))
    want = (_rol32(-(table[A] ^ A), 1) + 1) & 0xFFFFFFFF
    cond = binop("CmpEQ", c(0x140042D6F + want), binop("Add", c(0x140042D6F), conv(decrypted, 64)), bits=1)
    out = recover(stmts, cond, read_ro=read_ro)
    assert out is not None, "condition not recovered"
    s = str(out)
    assert out.op in ("CmpLT", "CmpGE") and out.signed and "stack_base-244" in s and "0x5<32>" in s
    assert "rflags" not in s and "Load(addr=Load" not in s
    # without the read-only table the selector cannot be decided
    assert recover(stmts, cond) is None
    # ... and the pass performs the rewrite on the jump
    blk = Block(0x1000, 0, statements=stmts + [cjump(cond)])

    class _P(VMConditionEvaluation):
        __slots__ = ()

        def _read_ro(self, addr, size, endness):
            return read_ro(addr, size, endness)

    new = _P(object(), None).optimize(blk.statements[-1], stmt_idx=len(stmts), block=blk)
    assert isinstance(new, ConditionalJump) and new.condition.likes(out)
    assert new.true_target is blk.statements[-1].true_target


def _is_x_eq_5(out):
    return out is not None and getattr(out, "op", None) == "CmpEQ" and "0x5<32>" in str(out)         and "stack_base-244" in str(out)


def _no_compare(out):
    """Nothing was recovered, or only a re-statement of the raw bit test that
    does not claim anything about the compared variable."""
    return out is None or ("0x5<32>" not in str(out) and "stack_base-244" not in str(out))


def test_input_overwritten_before_use_blocks_recovery():
    stmts = []
    flags = _vmp_sub_flags(stmts)
    stmts.append(store(-500, flags))
    cond = _nz(_bit(slot(-500), 6))
    assert _is_x_eq_5(recover(stmts, cond))
    # the compared variable changes after the flags were taken
    assert recover(stmts + [store(-244, c(7, 32))], cond) is None
    assert recover(stmts + [store(-242, c(7, 8), size=1)], cond) is None
    # a call, a store through a pointer or a guarded store may change it too --
    # and the flags slot with it
    assert _no_compare(recover(stmts + [Call(None, c(0x140001762))], cond))
    assert _no_compare(recover(stmts + [Store(None, reg(16), c(0), 8, "Iend_LE")], cond))
    assert _no_compare(recover(stmts + [store(-600, c(0), guard=tmp(3, 1))], cond))
    assert _no_compare(recover(stmts + [Assignment(None, reg(24), Call(None, c(0x1400), bits=64))], cond))
    # an unrelated write is fine
    assert _is_x_eq_5(recover(stmts + [store(-600, c(7)), Assignment(None, reg(24), c(1))], cond))


def test_flag_slot_overwritten_or_clobbered():
    stmts = []
    flags = _vmp_sub_flags(stmts)
    stmts.append(store(-500, flags))
    cond = _nz(_bit(slot(-500), 6))
    assert _no_compare(recover(stmts + [store(-500, reg(64))], cond))
    assert recover(stmts + [store(-500, c(0xFF, 8), size=1)], cond).value == 1    # low byte replaced: bit 6 set
    assert recover(stmts + [store(-500, reg(64, 8), size=1)], cond) is None       # ... by something unknown
    assert _is_x_eq_5(recover(stmts + [store(-499, c(0, 8), size=1)], cond))      # another byte: ZF intact
    assert recover(stmts + [store(-499, c(0xFF, 8), size=1)], _nz(_bit(slot(-500), 11))).value == 1


def test_register_and_tmp_operands():
    rcx = reg(24, 32)
    flags = rflags(SUBL, conv(rcx, 64), conv(reg(32, 32), 64))
    stmts = [Assignment(None, tmp(1), flags), store(-100, tmp(1))]
    cond = _nz(_bit(slot(-100), 6))
    out = recover(stmts, cond)
    assert out.op == "CmpEQ" and "rflags" not in str(out)
    assert recover(stmts + [Assignment(None, reg(24), c(9))], cond) is None          # rcx redefined
    assert recover(stmts + [Assignment(None, reg(26, 8), c(9, 8))], cond) is None    # one byte of ecx
    assert recover(stmts + [Assignment(None, reg(40), c(9))], cond) is not None      # unrelated register
    # the flags temporary itself being reassigned
    out = recover([Assignment(None, tmp(1), flags), Assignment(None, tmp(1), reg(64))], _nz(_bit(tmp(1), 6)))
    assert out is None or out.op != "CmpEQ"


def test_global_table_operand():
    # while (table[i] != 0): the compared value is read from static data, then
    # the VM shuffles its stack for a while before branching on the flags.
    G = 0x405000

    def is_static(addr):
        return 0x400000 <= addr < 0x500000

    idx = slot(-0x40c, 4)
    entry = Load(None, binop("Add", c(G), conv(binop("Mul", idx, c(4, 32)), 64)), 4, "Iend_LE")
    stmts = [
        store(-320, entry),
        store(-340, rflags(SUBL, conv(slot(-320, 4), 64), c(0))),
        store(-320, c(0x1234, 32)),                       # VM stack traffic over the copy
        store(-360, slot(-340)),
        Assignment(None, tmp(5), slot(-360)),
    ]
    cond = _nz(_bit(tmp(5), 6))
    out = recover(stmts, cond, is_static_addr=is_static)
    assert out is not None and out.op == "CmpEQ" and "0x405000" in str(out) and "rflags" not in str(out)
    # not known to be static data: any store might have changed it
    assert _no_table(recover(stmts, cond))
    assert _no_table(recover(stmts, cond, is_static_addr=lambda a: False))
    # the index changes, a pointer store, a call: the table entry is no longer the one compared
    assert _no_table(recover(stmts + [store(-0x40c, c(1, 32))], cond, is_static_addr=is_static))
    assert _no_table(recover(stmts + [Store(None, reg(16), c(0), 8, "Iend_LE")], cond, is_static_addr=is_static))
    assert _no_table(recover(stmts + [Call(None, c(0x140001762))], cond, is_static_addr=is_static))
    assert _no_table(recover(stmts + [store(-600, c(0), guard=tmp(3, 1))], cond, is_static_addr=is_static))
    # an address derived from a stack address is not static data, whatever constant is added
    on_stack = Load(None, binop("Add", binop("Add", StackBaseOffset(None, 64, -64), c(G)),
                                 conv(binop("Mul", idx, c(4, 32)), 64)), 4, "Iend_LE")
    stmts2 = [store(-320, on_stack)] + stmts[1:]
    assert _no_table(recover(stmts2, cond, is_static_addr=is_static))


def _no_table(out):
    return out is None or "0x405000" not in str(out)


def _recover_with_snapshots(stmts, cond, **kw):
    blk = Block(0x1000, 0, statements=list(stmts) + [cjump(cond)])
    ev = BlockEvaluator(blk, len(stmts), **kw)
    snaps = []
    out = ev.to_expr(ev.evaluate_bool(cond), TAGS, snapshots=snaps)
    return out, snaps


def test_snapshot_of_pointer_operand():
    # if (*p == 5): the value is read through a pointer, then the VM writes its
    # stack -- any of those stores might (as far as can be proven) change *p.
    p = Load(None, reg(16), 4, "Iend_LE")
    stmts = [
        store(-320, p),
        store(-340, rflags(SUBL, conv(slot(-320, 4), 64), c(5))),
        store(-320, c(0x1234, 32)),
        store(-360, slot(-340)),
    ]
    cond = _nz(_bit(slot(-360), 6))
    assert recover(stmts, cond) is None
    out, snaps = _recover_with_snapshots(stmts, cond)
    assert out is not None and out.op == "CmpEQ" and "rflags" not in str(out)
    assert len(snaps) == 1 and snaps[0][0] == 0
    saved = snaps[0][1]
    assert isinstance(saved, Assignment) and isinstance(saved.dst, Tmp) and saved.src is p
    assert out.operands[0].likes(saved.dst)
    # even the store that files the value away counts: it could be the pointer's target
    out, snaps = _recover_with_snapshots(stmts[:1] + [cjump(c(0, 1))][:0], _nz(_bit(rflags(SUBL, conv(slot(-320, 4), 64), c(5)), 6)))
    assert out is not None and len(snaps) == 1
    # with no store at all since the read, nothing needs saving
    quiet = [Assignment(None, tmp(1, 32), p), Assignment(None, tmp(2), rflags(SUBL, conv(tmp(1, 32), 64), c(5)))]
    out, snaps = _recover_with_snapshots(quiet, _nz(_bit(tmp(2), 6)))
    assert out is not None and not snaps and "Load(addr=" in str(out)


def test_snapshot_of_overwritten_register_and_slot():
    flags = rflags(SUBL, conv(reg(24, 32), 64), conv(slot(-244, 4), 64))
    stmts = [store(-100, flags), Assignment(None, reg(24), c(9)), store(-244, c(7, 32))]
    cond = _nz(binop("Xor", _bit(slot(-100), 7), _bit(slot(-100), 11)))
    assert recover(stmts, cond) is None
    out, snaps = _recover_with_snapshots(stmts, cond)
    assert out.op == "CmpLT" and out.signed and len(snaps) == 2
    assert all(at == 0 for at, _ in snaps)
    assert {str(a.src) for _, a in snaps} == {str(reg(24, 32)), str(slot(-244, 4))}
    assert len({a.dst.tmp_idx for _, a in snaps}) == 2


def test_snapshot_of_table_index_only():
    # table[i] with i overwritten later: the table entry is intact (static
    # data, only stack stores since), so saving the index is enough
    def is_static(addr):
        return 0x400000 <= addr < 0x500000

    idx = slot(-0x40c, 4)
    entry = Load(None, binop("Add", c(0x405000), conv(binop("Mul", idx, c(4, 32)), 64)), 4, "Iend_LE")
    stmts = [store(-320, entry), store(-340, rflags(SUBL, conv(slot(-320, 4), 64), c(0))),
             store(-0x40c, c(1, 32))]
    out, snaps = _recover_with_snapshots(stmts, _nz(_bit(slot(-340), 6)), is_static_addr=is_static)
    assert out is not None and len(snaps) == 1
    assert str(snaps[0][1].src) == str(idx) and "0x405000" in str(out) and "Load(addr=(" in str(out)


def test_snapshots_of_two_pointer_loads_in_one_statement_stay_apart():
    # found by the fuzzer: t = *p & *q read by one statement are two values
    p_, q_ = Load(None, reg(16), 4, "Iend_LE"), Load(None, reg(32), 4, "Iend_LE")
    stmts = [Assignment(None, tmp(7), rflags(SUBL, conv(p_, 64), conv(q_, 64))), store(-100, c(0))]
    out, snaps = _recover_with_snapshots(stmts, _nz(_bit(tmp(7), 6)))
    assert out is not None and out.op == "CmpEQ" and len(snaps) == 2
    assert len({a.dst.tmp_idx for _, a in snaps}) == 2 and not out.operands[0].likes(out.operands[1])
    assert {str(a.src) for _, a in snaps} == {str(p_), str(q_)}
    # the very same load twice is one value
    stmts = [Assignment(None, tmp(7), rflags(SUBL, conv(binop("And", p_, Load(None, reg(16), 4, "Iend_LE")), 64), c(5))),
             store(-100, c(0))]
    out, snaps = _recover_with_snapshots(stmts, _nz(_bit(tmp(7), 6)))
    assert out is not None and len(snaps) == 1


def test_snapshot_limit_and_fresh_tmp():
    # more operands to save than MAX_SNAPSHOTS allows -> no recovery rather than a pile of temporaries
    words = [rflags(SUBL, conv(Load(None, reg(16 + 8 * i), 4, "Iend_LE"), 64), c(5)) for i in range(be.MAX_SNAPSHOTS + 1)]
    stmts = [store(-100 - 16 * i, w) for i, w in enumerate(words)] + [store(-600, c(0))]
    x = _bit(slot(-100), 6)
    for i in range(1, len(words)):
        x = binop("Xor", x, _bit(slot(-100 - 16 * i), 6))
    out, snaps = _recover_with_snapshots(stmts, _nz(x))
    assert out is None
    # the temporary is new to the block
    p = Load(None, reg(16), 4, "Iend_LE")
    stmts = [Assignment(None, tmp(41), c(1)), store(-320, p), store(-340, rflags(SUBL, conv(slot(-320, 4), 64), tmp(41))),
             store(-320, c(0, 32))]
    out, snaps = _recover_with_snapshots(stmts, _nz(_bit(slot(-340), 6)))
    assert out is not None and snaps and all(a.dst.tmp_idx > 41 for _, a in snaps)


def test_block_pass_inserts_snapshot():
    p = Load(None, reg(16), 4, "Iend_LE")
    stmts = [
        store(-320, p),
        store(-340, rflags(SUBL, conv(slot(-320, 4), 64), c(5))),
        store(-320, c(0x1234, 32)),
        store(-360, slot(-340)),
    ]
    cond = _nz(binop("Or", _bit(slot(-360), 6), binop("Xor", _bit(slot(-360), 7), _bit(slot(-360), 11))))
    blk = Block(0x1000, 0, statements=stmts + [cjump(cond)])
    snap_pass = VMConditionSnapshot(None, None)
    assert PASS.optimize(blk.statements[-1], stmt_idx=len(stmts), block=blk) is None   # needs a snapshot
    new = snap_pass.optimize(blk)
    assert new is not None and len(new.statements) == len(blk.statements) + 1
    first, jump = new.statements[0], new.statements[-1]
    assert isinstance(first, Assignment) and first.src is p
    assert jump.condition.op == "CmpLE" and jump.condition.signed and jump.condition.operands[0].likes(first.dst)
    assert new.statements[1:-1] == blk.statements[:-1] and jump.true_target is blk.statements[-1].true_target
    # idempotent, and it leaves alone what needs no snapshot or is not a flag condition
    assert snap_pass.optimize(new) is None
    quiet = [Assignment(None, tmp(1, 32), p), Assignment(None, tmp(2), rflags(SUBL, conv(tmp(1, 32), 64), c(5)))]
    qcond = _nz(binop("Or", _bit(tmp(2), 6), binop("Xor", _bit(tmp(2), 7), _bit(tmp(2), 11))))
    blk3 = Block(0x1000, 0, statements=quiet + [cjump(qcond)])
    assert snap_pass.optimize(blk3) is None                                             # no snapshot needed ...
    assert PASS.optimize(blk3.statements[-1], stmt_idx=2, block=blk3) is not None      # ... the plain pass does it
    assert snap_pass.optimize(Block(0x1000, 0, statements=stmts)) is None               # no jump at the end


def test_register_read_back_whole_after_its_low_byte_was_written():
    """
    samples/cairuh_vmp, ``kaza[strlen(kaza) - 1] == '/'``.  The VM keeps the 16-bit slot in dx, adds to dl and
    stores dx: the read of dx has to see the new low byte under the old (zero) high byte.
    """
    x = Load(None, binop("Add", StackBaseOffset(None, 64, -297), reg(8, 64)), 1, "Iend_LE")
    dx, dl = reg(16, 16), reg(16, 8)
    stmts = [
        store(-384, conv(x, 16), size=2),
        store(-386, conv(slot(-384, 1), 16), size=2),
        Assignment(None, dx, conv(bnot(binop("And", slot(-386, 1), slot(-384, 1), bits=8)), 16)),
        Assignment(None, dl, binop("Add", dl, c(0x2f, 8), bits=8)),
        store(-382, dx, size=2),
        store(-384, conv(slot(-382, 1), 16), size=2),
    ]
    cond = binop("CmpEQ", bnot(binop("And", slot(-384, 1), slot(-382, 1), bits=8)), c(0, 8), bits=1)
    blk = Block(0x1000, 0, statements=stmts + [cjump(cond)])
    ev = BlockEvaluator(blk, len(stmts), little_endian_registers=True)
    bit = ev.evaluate_bool(cond)
    assert bit is not None and bit[0], bit
    (kind, a, b, width, *_), = [ev.atoms[i] for i in bit[0]]
    assert kind == be.K_EQ and width == 8 and isinstance(b, Const) and b.value == 0x2f and a.likes(x), (kind, a, b)
    # without the byte order of the registers nothing is claimed
    assert BlockEvaluator(blk, len(stmts)).evaluate_bool(cond) is None


def test_part_of_a_register_assigned_in_the_block():
    # ax = zext(byte); a later read of al is that byte (x86: al is byte 0 of ax, ah byte 1)
    x = slot(-8, 1)
    stmts = [Assignment(None, reg(16, 16), conv(x, 16))]
    cond = binop("CmpEQ", reg(16, 8), c(0, 8), bits=1)
    out = recover(stmts, cond, le=True)
    assert out is not None and out.op == "CmpEQ" and "stack_base-8" in str(out) and "reg" not in str(out).lower()
    # the high byte of the zero extension is zero, whatever the byte was
    out = recover(stmts, binop("CmpEQ", reg(17, 8), c(0, 8), bits=1), le=True)
    assert isinstance(out, Const) and out.value == 1
    # bytes of a constant
    stmts = [Assignment(None, reg(16, 32), c(0x11223344, 32))]
    for off, bits, want in ((16, 8, 0x44), (17, 8, 0x33), (18, 16, 0x1122), (16, 16, 0x3344), (19, 8, 0x11)):
        blk = Block(0x1000, 0, statements=stmts + [cjump(c(1, 1))])
        ev = BlockEvaluator(blk, 1, little_endian_registers=True)
        assert be._const_of(ev.evaluate(reg(off, bits))) == want, (off, bits)
        ev = BlockEvaluator(blk, 1)   # byte order of the registers not known: nothing is assumed
        assert be._const_of(ev.evaluate(reg(off, bits))) is None
    # once part of the register has been written again, the rest of it is what it was
    stmts = [Assignment(None, reg(16, 32), c(0x11223344, 32)), Assignment(None, reg(16, 8), slot(-8, 1))]
    blk = Block(0x1000, 0, statements=stmts + [cjump(c(1, 1))])

    def value(off, bits, le=True, skip=0):
        # (an evaluator remembers what it evaluated by object, so every read gets a fresh one)
        return be._const_of(BlockEvaluator(blk, 2, little_endian_registers=le).evaluate(reg(off, bits))[skip:])

    assert value(17, 8) == 0x33 and value(18, 16) == 0x1122
    assert value(16, 32) is None and value(16, 16) is None
    assert value(16, 32, skip=8) == 0x112233          # all but the byte written again
    assert value(17, 8, le=False) is None             # byte order not known: the second write leaves nothing
    # a write in the middle leaves both ends
    stmts = [Assignment(None, reg(16, 32), c(0x11223344, 32)), Assignment(None, reg(17, 8), c(0xAB, 8))]
    blk = Block(0x1000, 0, statements=stmts + [cjump(c(1, 1))])
    assert value(16, 32) == 0x1122AB44 and value(16, 8) == 0x44 and value(17, 16) == 0x22AB
    # a read that sticks out of the assigned register is not answered from it
    stmts = [Assignment(None, reg(16, 16), c(0x3344, 16))]
    blk = Block(0x1000, 0, statements=stmts + [cjump(c(1, 1))])
    ev = BlockEvaluator(blk, 1, little_endian_registers=True)
    assert be._const_of(ev.evaluate(reg(17, 16))) is None and be._const_of(ev.evaluate(reg(16, 32))) is None


def test_access_through_a_pointer_to_a_stack_slot():
    # a VM duplicates the top of its stack by pushing the slot's address and loading through it
    a, b = slot(-8, 4), slot(-16, 4)
    stmts = [store(-100, binop("Sub", a, b)),
             store(-108, StackBaseOffset(None, 64, -100)),                       # push &slot
             store(-108, conv(Load(None, slot(-108), 4, "Iend_LE"), 64))]        # load through it
    cond = binop("CmpEQ", slot(-108, 4), c(0, 32), bits=1)
    out = recover(stmts, cond)
    assert out is not None and out.op == "CmpEQ" and "stack_base-8" in str(out) and "stack_base-16" in str(out), out
    # ... and a store through such a pointer is a store to that slot, not to unknown memory
    stmts = [store(-100, binop("Sub", a, b)),
             Assignment(None, tmp(3), StackBaseOffset(None, 64, -200)),
             Store(None, tmp(3), c(7, 32), 4, "Iend_LE")]
    out = recover(stmts, binop("CmpEQ", slot(-100, 4), c(0, 32), bits=1))
    assert out is not None and out.op == "CmpEQ" and "stack_base-8" in str(out)       # -100 survived
    blk = Block(0x1000, 0, statements=stmts + [cjump(c(1, 1))])
    ev = BlockEvaluator(blk, 3)
    assert be._const_of(ev.evaluate(slot(-200, 4))) == 7                               # -200 was written
    # the pointer written over one of the compared values: the comparison is not what the slot holds any more
    stmts = [store(-100, binop("Sub", a, b)),
             Assignment(None, tmp(3), StackBaseOffset(None, 64, -100)),
             Store(None, tmp(3), c(7, 32), 4, "Iend_LE")]
    out = recover(stmts, binop("CmpEQ", slot(-100, 4), c(0, 32), bits=1))
    assert isinstance(out, Const) and out.value == 0
    # a slot nothing stored, read through a pointer, is the same leaf as when read directly
    stmts = [Assignment(None, tmp(3), StackBaseOffset(None, 64, -8))]
    out = recover(stmts, binop("CmpEQ", Load(None, tmp(3), 4, "Iend_LE"), slot(-16, 4), bits=1))
    assert out is not None and out.op == "CmpEQ" and "t3" not in str(out) and "stack_base-8" in str(out)
    # an address that is not known to be one slot still clobbers
    stmts = [store(-100, binop("Sub", a, b)), Store(None, reg(16), c(7, 32), 4, "Iend_LE")]
    out = recover(stmts, binop("CmpEQ", slot(-100, 4), c(0, 32), bits=1))
    assert out is None or "stack_base-8" not in str(out)


def test_byte_compare_selecting_a_handler():
    # cairuh_vmp: an 8-bit NOR whose operands go through ax/al, selecting one of two handler table entries
    # whose (read-only) contents are decrypted and compared with the address of the handler taken.
    k = slot(-296, 1)
    stmts = [store(-384, conv(k, 16)),
             Assignment(None, reg(16, 16), conv(slot(-384, 1), 16)),
             Assignment(None, tmp(235, 32), conv(bnot(binop("Or", reg(16, 8), slot(-384, 1))), 32))]
    A, B = 0x575881, 0x5757EF
    taken = binop("CmpNE", conv(tmp(235, 32), 8), c(0, 8), bits=1)
    stmts.append(Assignment(None, tmp(459, 32), ITE(None, taken, c(B, 32), c(A, 32), **TAGS)))
    table = {A - 4: 0x0BADF00D, B - 4: 0x12345678}

    def read_ro(addr, size, endness):
        return table.get(addr) if size == 4 else None

    loaded = Load(None, binop("Sub", tmp(459, 32), c(4, 32)), 4, "Iend_LE")
    decrypted = binop("Add", binop("Ror", binop("Xor", loaded, c(0x1EF660ED, 32)), c(1, 8)), c(0x17942F71, 32))
    v = table[A - 4] ^ 0x1EF660ED
    want = (((v >> 1) | (v << 31)) + 0x17942F71) & 0xFFFFFFFF
    cond = binop("CmpEQ", decrypted, c(want, 32), bits=1)
    out = recover(stmts, cond, read_ro=read_ro, le=True)
    assert out is not None, "condition not recovered"
    s = str(out)
    assert "stack_base-296" in s and "0x575881" not in s and "ROR" not in s and "Load(addr=(t" not in s, s
    m = Machine(7)
    for byte in (0, 1, 0x95, 0xFF):
        m.havoc()
        m.write((STACK_BASE - 296) & ((1 << 64) - 1), 1, byte)
        assert bool(m.ev(out)) == (byte != 0xFF), (byte, s)      # ~(k | k) != 0  <=>  k != 0xff
    # without knowing how the registers are laid out, al is not connected to ax
    assert recover(stmts, cond, read_ro=read_ro) is None


def test_plain_comparisons_become_atoms():
    a, b = slot(-8, 4), slot(-16, 4)
    stmts = [Assignment(None, tmp(1, 1), binop("CmpLT", a, b, True, bits=1)),
             Assignment(None, tmp(2, 1), binop("CmpEQ", a, b, bits=1))]
    out = recover(stmts, binop("Or", tmp(1, 1), tmp(2, 1)))
    assert out.op == "CmpLE" and out.signed
    out = recover(stmts, binop("And", tmp(1, 1), tmp(2, 1)))
    assert isinstance(out, Const) and out.value == 0      # a < b and a == b cannot both hold


def test_pass_only_rewrites_when_better():
    # already-minimal conditions are left alone
    blk = Block(0x1000, 0, statements=[cjump(binop("CmpLT", slot(-8, 4), c(5, 32), True, bits=1))])
    assert PASS.optimize(blk.statements[0], stmt_idx=0, block=blk) is None
    # no block context -> nothing
    assert PASS.optimize(blk.statements[0]) is None
    # a real improvement
    sub = rflags(SUBL, conv(I32, 64), c(5))
    blk = Block(0x1000, 0, statements=[cjump(_nz(binop("Xor", _bit(sub, 7), _bit(sub, 11))))])
    new = PASS.optimize(blk.statements[0], stmt_idx=0, block=blk)
    assert new is not None and new.condition.op == "CmpLT" and new.condition.signed
    # idempotent
    blk2 = Block(0x1000, 0, statements=[new])
    assert PASS.optimize(new, stmt_idx=0, block=blk2) is None


# ---------------------------------------------------------------------------
# differential fuzzing against a concrete interpreter
# ---------------------------------------------------------------------------
STACK_BASE = 0x7FFF0000
SLOT_LO, SLOT_HI = -96, 0          # the byte range random programs touch
GLOBAL_BASE = 0x405000             # "static data" the random programs read


def _fuzz_is_static(addr):
    return GLOBAL_BASE <= addr < GLOBAL_BASE + 0x1000


class _FuzzPass(VMConditionEvaluation):
    """The pass as it runs with a project: it knows which constants are static addresses."""

    __slots__ = ()

    def _read_ro(self, addr, size, endness):
        return None

    def _is_static_addr(self, addr):
        return _fuzz_is_static(addr)


class _LittleEndianProject:
    """All the passes ask of a project here: how the registers are laid out (the Machine's are little-endian)."""

    class arch:  # pylint:disable=invalid-name
        register_endness = "Iend_LE"


FUZZ_PASS = _FuzzPass(_LittleEndianProject(), None)


class _FuzzSnapshotPass(VMConditionSnapshot):
    __slots__ = ()

    def _read_ro(self, addr, size, endness):
        return None

    def _is_static_addr(self, addr):
        return _fuzz_is_static(addr)


class Machine:
    """A tiny concrete AIL interpreter.

    Everything not explicitly written has a value that is a fixed function of
    (seed, location), independent of the order in which locations are first
    read -- so the same program with extra statements inserted starts from the
    same state."""

    def __init__(self, seed):
        self.seed = seed
        self.gen = 0          # bumped by every call: all unwritten state changes
        self.mem = {}
        self.regs = {}
        self.tmps = {}

    def _h(self, kind, key):
        m = (1 << 64) - 1
        x = (self.seed * 1000003 + self.gen * 8191 + kind * 131071 + (key & m) * 2654435761) & m
        x ^= x >> 29
        x = (x * 0xBF58476D1CE4E5B9) & m
        x ^= x >> 32
        x = (x * 0x94D049BB133111EB) & m
        return x ^ (x >> 31)

    def byte(self, addr):
        v = self.mem.get(addr)
        return self._h(1, addr) & 0xFF if v is None else v

    def read(self, addr, size):
        return sum(self.byte(addr + i) << (8 * i) for i in range(size))

    def write(self, addr, size, value):
        for i in range(size):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def regbyte(self, off):
        v = self.regs.get(off)
        return self._h(2, off) & 0xFF if v is None else v

    def havoc(self):
        self.gen += 1
        self.mem.clear()
        self.regs.clear()
        self.tmps.clear()

    def ev(self, e):
        if isinstance(e, Const):
            return e.value
        if isinstance(e, StackBaseOffset):
            return (STACK_BASE + e.offset) & ((1 << 64) - 1)
        if isinstance(e, Register):
            return sum(self.regbyte(e.reg_offset + i) << (8 * i) for i in range(e.bits // 8))
        if isinstance(e, Tmp):
            v = self.tmps.get(e.tmp_idx)
            if v is None:
                v = self._h(3, e.tmp_idx)
            return v & ((1 << e.bits) - 1)
        if isinstance(e, Load):
            return self.read(self.ev(e.addr), e.size)
        if isinstance(e, Convert):
            v = self.ev(e.operand) & ((1 << e.from_bits) - 1)
            if e.to_bits > e.from_bits and e.is_signed and (v >> (e.from_bits - 1)) & 1:
                v |= ((1 << e.to_bits) - 1) ^ ((1 << e.from_bits) - 1)
            return v & ((1 << e.to_bits) - 1)
        if isinstance(e, UnaryOp):
            v = self.ev(e.operand)
            m = (1 << e.bits) - 1
            if e.op == "BitwiseNeg":
                return ~v & m
            if e.op == "Neg":
                return -v & m
            if e.op == "Not":
                assert e.bits == 1
                return v ^ 1
            raise NotImplementedError(e.op)
        if isinstance(e, ITE):
            return self.ev(e.iftrue) if self.ev(e.cond) else self.ev(e.iffalse)
        if isinstance(e, DirtyExpression):
            return self.ev(e.dirty_expr)
        if isinstance(e, VEXCCallExpression):
            ops = [self.ev(o) for o in e.operands]
            family, width = decode_cc_op(ops[0], "amd64")
            return concrete_flags(family, width, ops[1], ops[2], ops[3])
        if isinstance(e, BinaryOp):
            a, b = self.ev(e.operands[0]), self.ev(e.operands[1])
            wa = e.operands[0].bits
            m = (1 << e.bits) - 1
            op = e.op
            if op.startswith("Cmp"):
                if e.signed:
                    a = a - (1 << wa) if (a >> (wa - 1)) & 1 else a
                    b = b - (1 << wa) if (b >> (wa - 1)) & 1 else b
                return int({"CmpEQ": a == b, "CmpNE": a != b, "CmpLT": a < b, "CmpLE": a <= b,
                            "CmpGT": a > b, "CmpGE": a >= b}[op])
            if op == "Add":
                return (a + b) & m
            if op == "Sub":
                return (a - b) & m
            if op == "Mul":
                return (a * b) & m
            if op == "And":
                return a & b
            if op == "Or":
                return a | b
            if op == "Xor":
                return a ^ b
            if op == "Shl":
                return (a << b) & m
            if op == "Shr":
                return a >> b
            if op == "Rol":
                b %= wa
                return ((a << b) | (a >> (wa - b))) & m if b else a
            if op == "LogicalAnd":
                return int(bool(a) and bool(b))
            if op == "LogicalOr":
                return int(bool(a) or bool(b))
            raise NotImplementedError(op)
        raise NotImplementedError(type(e))

    def step(self, s):
        if isinstance(s, Label):
            return
        if isinstance(s, Assignment):
            if isinstance(s.src, Call):
                self.havoc()
                return
            v = self.ev(s.src)
            if isinstance(s.dst, Tmp):
                self.tmps[s.dst.tmp_idx] = v
            else:
                for i in range(s.dst.bits // 8):
                    self.regs[s.dst.reg_offset + i] = (v >> (8 * i)) & 0xFF
            return
        if isinstance(s, Store):
            if s.guard is not None and not self.ev(s.guard):
                return
            self.write(self.ev(s.addr), s.size, self.ev(s.data))
            return
        if isinstance(s, Call):
            self.havoc()
            return
        raise NotImplementedError(type(s))


class Gen:
    """Random VM-flavoured blocks."""

    SLOTS = [(-8, 4), (-16, 4), (-24, 8), (-32, 8), (-40, 8), (-44, 4), (-46, 8), (-56, 8), (-60, 4), (-72, 8),
             (-70, 8), (-80, 8), (-88, 8), (-90, 4), (-96, 8)]
    REGS = [(16, 64), (24, 64), (24, 32), (28, 32), (32, 64), (40, 64), (24, 8), (25, 8), (24, 16), (26, 16)]

    def __init__(self, rnd):
        self.rnd = rnd
        self.tmps = []
        self.flag_slots = []
        self.ptrs = []      # (tmp index, (offset, size)): temporaries that hold the address of a stack slot

    def leaf(self, bits):
        if self.ptrs and self.rnd.random() < 0.08:
            idx, (off, size) = self.rnd.choice(self.ptrs)
            if size * 8 >= bits:
                e = Load(None, tmp(idx), size, "Iend_LE")       # the slot, read through the pointer
                return e if e.bits == bits else conv(e, bits)
        r = self.rnd.random()
        if r < 0.25:
            return c(self.rnd.choice([0, 1, 5, 6, 0x40, 0x80, 0x800, 0x815, ~0x815, -1, self.rnd.getrandbits(64)]), bits)
        if r < 0.65:
            off, size = self.rnd.choice([s for s in self.SLOTS if s[1] * 8 >= bits])
            e = slot(off, size)
            return e if e.bits == bits else conv(e, bits)
        if r < 0.8 and self.tmps:
            t = tmp(self.rnd.choice(self.tmps))
            return t if bits == 64 else conv(t, bits)
        if r < 0.88:
            # a global, or a table entry indexed by something on the stack
            addr = c(GLOBAL_BASE + 8 * self.rnd.randrange(4))
            if self.rnd.random() < 0.5:
                off, size = self.rnd.choice([s for s in self.SLOTS if s[1] == 8])
                addr = binop("Add", addr, binop("And", slot(off, size), c(0x38)))
            e = Load(None, addr, self.rnd.choice([4, 8]) if bits == 32 else 8, "Iend_LE")
            return e if e.bits == bits else conv(e, bits)
        ro, rb = self.rnd.choice(self.REGS)
        e = reg(ro, rb)
        if e.bits == bits:
            return e
        return conv(e, bits, self.rnd.random() < 0.3)

    def expr(self, bits, depth):
        if depth <= 0 or self.rnd.random() < 0.25:
            return self.leaf(bits)
        r = self.rnd.random()
        if r < 0.35:
            return binop(self.rnd.choice(["And", "Or", "Xor"]), self.expr(bits, depth - 1), self.expr(bits, depth - 1))
        if r < 0.5:
            return bnot(self.expr(bits, depth - 1))
        if r < 0.62:
            return binop(self.rnd.choice(["Add", "Sub"]), self.expr(bits, depth - 1), self.expr(bits, depth - 1))
        if r < 0.72:
            return binop(self.rnd.choice(["Shr", "Shl"]), self.expr(bits, depth - 1),
                         c(self.rnd.choice([1, 6, 7, 8, 11, 31]), 8))
        if r < 0.8 and bits == 64:
            return conv(self.expr(32, depth - 1), 64, self.rnd.random() < 0.3)
        if r < 0.86 and bits == 32:
            return conv(self.expr(64, depth - 1), 32)
        if bits == 64:
            return self.flags(depth - 1)
        return conv(self.flags(depth - 1), 32)

    def flags(self, depth):
        op = self.rnd.choice([ADDL, SUBL, SUBL, SUBL, LOGICL, LOGICL, LOGICQ, SUBQ, 0, 23, 27, 11, 15, 5, 17,
                              31, 35, 39, 43, 32, 36, 40, 44, 29, 33])
        d1 = self.expr(64, depth)
        if self.rnd.random() < 0.3 and op == ADDL:
            d1 = conv(bnot(self.expr(32, depth)), 64)
        d2 = c(self.rnd.choice([0, 5, 1, -1])) if self.rnd.random() < 0.6 else self.expr(64, depth)
        nd = c(self.rnd.choice([0, 0, 1])) if self.rnd.random() < 0.8 else self.expr(64, 0)
        return rflags(op, d1, d2, nd)

    def stmt(self):
        q = self.rnd.random()
        if q < 0.05:
            idx = 8 + self.rnd.randrange(2)
            target = self.rnd.choice(self.SLOTS)
            self.ptrs = [x for x in self.ptrs if x[0] != idx] + [(idx, target)]
            return Assignment(None, tmp(idx), StackBaseOffset(None, 64, target[0]))
        if q < 0.09 and self.ptrs:
            idx, (off, size) = self.rnd.choice(self.ptrs)
            return Store(None, tmp(idx), self.expr(size * 8, 1), size, "Iend_LE")   # the slot, written through it
        r = self.rnd.random()
        if r < 0.55:
            off, size = self.rnd.choice(self.SLOTS)
            if self.rnd.random() < 0.3:
                e = self.flags(1)
                self.flag_slots.append((off, 8))
                return store(off, e)
            data = self.expr(size * 8, 2)
            return store(off, data)
        if r < 0.75:
            idx = self.rnd.randrange(8)
            self.tmps.append(idx)
            return Assignment(None, tmp(idx), self.expr(64, 2))
        if r < 0.85:
            ro, rb = self.rnd.choice(self.REGS)
            return Assignment(None, reg(ro, rb), self.expr(rb, 2))
        if r < 0.89:
            return Call(None, c(0x140001762))
        if r < 0.92:
            return Store(None, reg(*self.rnd.choice([(16, 64), (32, 64)])), self.expr(64, 1), 8, "Iend_LE")
        if r < 0.95:
            off, size = self.rnd.choice(self.SLOTS)
            return store(off, self.expr(size * 8, 1), guard=binop("CmpNE", self.leaf(64), c(0), bits=1))
        if r < 0.97:
            return Assignment(None, reg(24), Call(None, c(0x1400), bits=64))
        off, size = self.rnd.choice(self.SLOTS)
        return store(off, c(self.rnd.getrandbits(8), 8), size=1)

    def cond(self):
        def word():
            if self.flag_slots and self.rnd.random() < 0.7:
                off, size = self.rnd.choice(self.flag_slots)
                return slot(off, size)
            return self.expr(64, 2)

        def fbit(w):
            return _bit(w, self.rnd.choice([0, 6, 7, 11, 6, 7, 11, 2, 4, 21]))

        r = self.rnd.random()
        w = word()
        if r < 0.3:
            x = fbit(w)
        elif r < 0.5:
            x = binop("Xor", _bit(w, 7), _bit(w, 11))
        elif r < 0.65:
            x = binop("Or", _bit(w, 6), binop("Xor", _bit(w, 7), _bit(w, 11)))
        elif r < 0.75:
            x = binop("Or", _bit(w, 0), _bit(w, 6))
        elif r < 0.85:
            x = binop(self.rnd.choice(["And", "Or", "Xor"]), fbit(w), fbit(word()))
        else:
            mask = binop("Add", c(-1), fbit(w))
            x = binop("Add", binop("And", mask, c(0x1111)), binop("And", bnot(mask), c(0x2222)))
            return binop(self.rnd.choice(["CmpEQ", "CmpNE"]), x, c(self.rnd.choice([0x1111, 0x2222, 0x3333])), bits=1)
        return binop(self.rnd.choice(["CmpEQ", "CmpNE"]), x, c(0), bits=1)


def _apply_snapshots(stmts, snapshots):
    out = list(stmts)
    for at, assignment in sorted(snapshots, key=lambda item: -item[0]):
        out.insert(at, assignment)
    return out


def _initial_state(rnd):
    """Explicit initial bytes: pointer registers that alias the slots or the
    globals, and values biased towards the constants the programs compare with."""
    regs, mem = {}, {}
    for ro in (16, 32):
        if rnd.random() < 0.3:
            ptr = GLOBAL_BASE + rnd.randrange(0, 0x50)     # pointer stores can hit the globals too
        else:
            ptr = STACK_BASE + rnd.randrange(SLOT_LO, SLOT_HI - 8)
        for i in range(8):
            regs[ro + i] = (ptr >> (8 * i)) & 0xFF
    for off in range(SLOT_LO, SLOT_HI):
        mem[STACK_BASE + off] = rnd.choice([0, 0, 5, 4, 6, 0xFF, 0x80, 0x7F, rnd.getrandbits(8)])
    for off in range(0, 0x60):
        mem[GLOBAL_BASE + off] = rnd.choice([0, 0, 0, 5, 0xFF, rnd.getrandbits(8)])
    return regs, mem


def _run(seed, regs, mem, stmts, cond):
    m = Machine(seed)
    m.regs.update(regs)
    m.mem.update(mem)
    for s in stmts:
        m.step(s)
    return m.ev(cond)


FUZZ_SNAP = _FuzzSnapshotPass(_LittleEndianProject(), None)


def _run_fuzz(seed, programs, states):
    rnd = random.Random(seed)
    stats = {"recovered": 0, "rewritten": 0, "with_snapshots": 0, "snap_rewritten": 0, "checked": 0}
    for pi in range(programs):
        gen = Gen(rnd)
        stmts = [gen.stmt() for _ in range(rnd.randrange(1, 14))]
        cond = gen.cond()
        # the use can be anywhere: later statements must not matter
        tail = [gen.stmt() for _ in range(rnd.randrange(0, 3))]
        blk = Block(0x1000, 0, statements=stmts + [cjump(cond)] + tail)
        use = len(stmts)
        ev = BlockEvaluator(blk, use, is_static_addr=_fuzz_is_static)
        bit = ev.evaluate_bool(cond)
        new_cond = ev.to_expr(bit, TAGS)
        new_stmt = FUZZ_PASS.optimize(blk.statements[use], stmt_idx=use, block=blk)
        # the same function, with overwritten operands saved in temporaries
        snaps = []
        snap_cond = ev.to_expr(bit, TAGS, snapshots=snaps)
        if new_cond is not None:
            assert snap_cond is not None and not snaps, "snapshots taken although nothing was overwritten"
        snap_stmts = _apply_snapshots(stmts, snaps)
        # ... and the block-level pass, which does the insertion itself
        blk2 = Block(0x1000, 0, statements=stmts + [cjump(cond)])
        new_blk = FUZZ_SNAP.optimize(blk2)
        if new_cond is None and new_stmt is None and snap_cond is None and new_blk is None:
            continue
        stats["recovered"] += new_cond is not None
        stats["rewritten"] += new_stmt is not None
        stats["with_snapshots"] += bool(snaps)
        stats["snap_rewritten"] += new_blk is not None
        variants = [("to_expr", stmts, new_cond),
                    ("pass", stmts, None if new_stmt is None else new_stmt.condition),
                    ("to_expr+snapshots", snap_stmts, snap_cond),
                    ("block pass", None if new_blk is None else new_blk.statements[:-1],
                     None if new_blk is None else new_blk.statements[-1].condition)]
        for si in range(states):
            mseed = seed * 1000003 + pi * 131 + si
            regs, mem = _initial_state(rnd)
            want = _run(mseed, regs, mem, stmts, cond)
            for label, prog, got_expr in variants:
                if got_expr is None:
                    continue
                got = _run(mseed, regs, mem, prog, got_expr)
                assert bool(got) == bool(want), "MISMATCH seed=%d program=%d state=%d via %s\n%s\n--- cond: %s\n--- new:  %s\n--- snapshots: %s" % (
                    seed, pi, si, label, "\n".join(str(s) for s in stmts), cond, got_expr,
                    [(at, str(a)) for at, a in snaps])
                stats["checked"] += 1
    return stats


def test_differential_fuzz():
    programs = int(os.environ.get("BLOCK_EVAL_FUZZ_PROGRAMS", "1500"))
    seed = int(os.environ.get("BLOCK_EVAL_FUZZ_SEED", "20261222"))
    stats = _run_fuzz(seed, programs, 6)
    print("    fuzz: %d programs: %s" % (programs, ", ".join("%s=%d" % kv for kv in stats.items())))
    # the fuzzer must actually exercise the recovery, or it proves nothing
    assert stats["recovered"] >= programs // 20, stats
    assert stats["rewritten"] >= programs // 60, stats
    assert stats["with_snapshots"] >= programs // 60, stats
    assert stats["snap_rewritten"] >= programs // 200, stats


if __name__ == "__main__":
    import sys
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS " + fn.__name__)
        except Exception:  # pylint:disable=broad-except
            failed += 1
            print("FAIL " + fn.__name__)
            traceback.print_exc()
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
