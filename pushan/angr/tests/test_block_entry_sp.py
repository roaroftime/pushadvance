"""Blocks the stack pointer tracker cannot resolve must not be simplified as if they
started at stack_base+0.

Shape taken from samples/just_if_ultra_vmp: the function allocates 0x38 bytes, calls
scanf("%d", &x) with x at stack_base-0x18, and the block after the call reads x through
rsp+0x20.  The VM computes the native stack pointer as ~((~sp | ~sp) + 0x38), which the
tracker does not follow, so the read used to come out as stack_base+0x20.
"""
import networkx
from ailment import Block
from ailment.expression import BinaryOp, UnaryOp, Convert, Const, Tmp, Load, Register, StackBaseOffset
from ailment.statement import Assignment, Label
from angr.analyses.decompiler.block_entry_sp import (
    fold_stack_offset, entry_offsets_from_exits, tracker_is_blind, entry_sp_init_values,
)

RSP_OFFSET = 48  # amd64


def c(v, bits=64):
    return Const(None, None, v, bits)


def sb(off=0, bits=64):
    return StackBaseOffset(None, bits, off)


def op(name, a, b):
    return BinaryOp(None, name, [a, b], False)


def neg(a):
    return UnaryOp(None, "BitwiseNeg", a)


def vmp_sub(x, k):
    """x - k the way VMProtect computes it: NOR(t, t) with t = NOR(x, x) + k."""
    t = op("Add", op("Or", neg(x), neg(x)), c(k))
    return op("And", neg(t), neg(t))


# --- folding -----------------------------------------------------------------------------------

def test_plain_stack_base_offset():
    assert fold_stack_offset(sb(-64), 64) == -64
    assert fold_stack_offset(sb(0), 64) == 0


def test_add_sub_chain():
    e = op("Add", op("Sub", op("Add", op("Sub", sb(-56), c(8)), c(8)), c(0x98)), c(0x90))
    assert fold_stack_offset(e, 64) == -56 - 0x98 + 0x90


def test_vmprotect_nor_subtraction():
    assert fold_stack_offset(vmp_sub(sb(0), 0x38), 64) == -0x38
    # the exact shape of the stack pointer after the call in just_if_ultra_vmp
    e = op("Add", op("Sub", vmp_sub(sb(0), 0x38), c(8)), c(8))
    assert fold_stack_offset(e, 64) == -0x38


def test_double_negation_and_xor_pair():
    assert fold_stack_offset(neg(neg(sb(-8))), 64) == -8
    assert fold_stack_offset(op("Xor", op("Xor", sb(-8), c(0x1234)), c(0x1234)), 64) == -8
    assert fold_stack_offset(UnaryOp(None, "Neg", UnaryOp(None, "Neg", sb(16))), 64) == 16


def test_alignment_is_the_identity_like_in_the_propagator():
    assert fold_stack_offset(op("And", op("Sub", sb(-56), c(0x218)), c(0xFFFFFFFFFFFFFFF0)), 64) == -56 - 0x218
    assert fold_stack_offset(op("And", c(0xFFFFFFFFFFFFFFF0), sb(-0x1c)), 64) == -0x1c
    # 0xF0 is an alignment mask for the propagator too, but not for a 64-bit stack pointer
    assert fold_stack_offset(op("And", sb(-56), c(0xF0)), 64) is None


def test_not_an_offset():
    assert fold_stack_offset(op("And", sb(-56), c(0xFFFF)), 64) is None
    assert fold_stack_offset(op("Xor", sb(-56), c(0x1234)), 64) is None
    assert fold_stack_offset(op("Or", sb(-56), c(0x10)), 64) is None
    assert fold_stack_offset(op("Add", sb(-56), sb(-8)), 64) is None
    assert fold_stack_offset(c(0x7FFF0000), 64) is None
    assert fold_stack_offset(neg(sb(0)), 64) is None
    assert fold_stack_offset(op("Mul", sb(0), c(1)), 64) is None
    assert fold_stack_offset(None, 64) is None


def test_unknown_leaves_are_rejected():
    reg = Register(None, None, 16, 64)
    assert fold_stack_offset(op("Add", sb(-56), reg), 64) is None
    assert fold_stack_offset(op("Sub", Tmp(None, None, 5, 64), c(8)), 64) is None
    assert fold_stack_offset(Load(None, sb(-336), 8, "Iend_LE"), 64) is None
    assert fold_stack_offset(reg, 64) is None


def test_width_must_match():
    assert fold_stack_offset(sb(-8, bits=32), 64) is None
    assert fold_stack_offset(Convert(None, 64, 32, False, sb(-8)), 32) is None
    assert fold_stack_offset(Convert(None, 64, 64, False, sb(-8)), 64) == -8


def test_32_bit():
    e = op("Add", op("Sub", vmp_sub(sb(0, 32), 0x38), c(4, 32)), c(4, 32))
    assert all(x.bits == 32 for x in (e,))
    assert fold_stack_offset(e, 32) == -0x38
    assert fold_stack_offset(op("And", sb(-0x2c, 32), c(0xFFFFFFF0, 32)), 32) == -0x2c
    assert fold_stack_offset(op("And", sb(-0x2c, 32), c(0xFF, 32)), 32) is None


def test_huge_offsets_are_rejected():
    assert fold_stack_offset(op("Add", sb(0), c(1 << 40)), 64) is None


# --- predecessors must agree ---------------------------------------------------------------------

def _graph(edges):
    g = networkx.DiGraph()
    g.add_edges_from(edges)
    return g


def test_entry_is_what_every_predecessor_leaves_with():
    g = _graph([("entry", "a"), ("entry", "b"), ("a", "join"), ("b", "join")])
    exits = {"entry": -56, "a": -56, "b": -56}
    assert entry_offsets_from_exits(g, exits.get, ["a", "b", "join"]) == {"a": -56, "b": -56, "join": -56}


def test_disagreeing_or_unknown_predecessors_leave_the_block_alone():
    g = _graph([("entry", "a"), ("entry", "b"), ("a", "join"), ("b", "join"), ("join", "tail")])
    assert entry_offsets_from_exits(g, {"entry": -56, "a": -56, "b": -64}.get, ["join"]) == {}
    assert entry_offsets_from_exits(g, {"entry": -56, "a": -56}.get, ["join"]) == {}
    assert entry_offsets_from_exits(g, {"entry": -56, "a": -56, "b": -56}.get, ["tail"]) == {}


def test_loops():
    g = _graph([("entry", "head"), ("head", "body"), ("body", "head"), ("head", "exit")])
    exits = {"entry": -40, "head": -40, "body": -40}
    assert entry_offsets_from_exits(g, exits.get, ["head", "body", "exit"]) == {"head": -40, "body": -40, "exit": -40}
    exits["body"] = -48  # a loop that leaks stack: the head has no single entry offset
    assert entry_offsets_from_exits(g, exits.get, ["head", "body"]) == {"body": -40}


# --- when the tracker is consulted ---------------------------------------------------------------

class _Tracker:
    def __init__(self, known):
        self.known = known

    def offset_before(self, ins_addr, reg):
        assert reg == RSP_OFFSET
        return self.known.get(ins_addr)


def _blk(addr, stmts):
    return Block(addr, 1, statements=stmts)


def test_tracker_is_blind():
    rsp = Register(None, None, RSP_OFFSET, 64)
    blk = _blk(0x1000, [Label(None, "L", ins_addr=0x1000),
                        Assignment(None, Tmp(None, None, 5, 64), rsp, ins_addr=0x1004)])
    assert tracker_is_blind(blk, None, RSP_OFFSET)
    assert tracker_is_blind(blk, _Tracker({}), RSP_OFFSET)
    # the label's address has no tracker state; the first real statement decides
    assert tracker_is_blind(blk, _Tracker({0x1000: -8}), RSP_OFFSET)
    assert not tracker_is_blind(blk, _Tracker({0x1004: -56}), RSP_OFFSET)
    assert not tracker_is_blind(blk, _Tracker({0x1004: 0}), RSP_OFFSET)
    assert tracker_is_blind(_blk(0x2000, []), _Tracker({0x2000: 0}), RSP_OFFSET)


# --- the block-level propagation really starts from the recovered offset -----------------------

def _project():
    import angr
    return angr.load_shellcode(b"\xc3", arch="amd64", start_offset=0, load_address=0x400000)


def _read_through_rsp():
    """t5 = rsp; rax = Load(t5 + 0x20)"""
    rsp = Register(None, None, RSP_OFFSET, 64, reg_name="rsp")
    rax = Register(None, None, 16, 32, reg_name="eax")
    t5 = Tmp(None, None, 5, 64)
    return _blk(0x400010, [
        Assignment(0, t5, rsp, ins_addr=0x400010),
        Assignment(1, rax, Load(2, op("Add", t5, c(0x20)), 4, "Iend_LE"), ins_addr=0x400014),
    ])


def _stack_loads(block):
    out = []
    for stmt in block.statements:
        src = getattr(stmt, "src", None)
        if isinstance(src, Load) and isinstance(src.addr, StackBaseOffset):
            out.append(src.addr.offset)
    return out


def test_init_values_shape():
    proj = _project()
    blk = _read_through_rsp()
    iv = entry_sp_init_values(proj.arch, blk, -56)
    assert iv["stack"] == [] and len(iv["reg"]) == 1
    off, value = iv["reg"][0]
    assert off == proj.arch.sp_offset
    assert isinstance(value.one_expr, StackBaseOffset) and value.one_expr.offset == -56
    marker = (99, object())
    iv2 = entry_sp_init_values(proj.arch, blk, -56, {"reg": [marker], "stack": ["s"]})
    assert iv2["reg"][0] is marker and iv2["reg"][-1][0] == proj.arch.sp_offset and iv2["stack"] == ["s"]


def test_block_simplifier_uses_the_recovered_entry_sp():
    proj = _project()
    # without the recovered offset the block is taken to start at stack_base+0 ...
    plain = proj.analyses.AILBlockSimplifier(_read_through_rsp(), 0x400000).result_block
    assert _stack_loads(plain) == [0x20]
    # ... with it, the read lands on the local the caller passed to scanf
    blk = _read_through_rsp()
    fixed = proj.analyses.AILBlockSimplifier(
        blk, 0x400000, ail_propagator_init_values=entry_sp_init_values(proj.arch, blk, -56)).result_block
    assert _stack_loads(fixed) == [-0x18]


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
            print("FAIL " + fn.__name__ + "  " + str(e)[:300])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
