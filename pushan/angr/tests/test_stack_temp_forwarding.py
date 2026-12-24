"""Single-use stack temporaries are forwarded and unread private stack stores dropped,
but only where that provably keeps the meaning.

Shapes taken from samples/loop_vmp (``v0 = v2 + 1; v2 = v0``) and samples/loop_ultra_vmp
(``v0 = v5; v1 = 0; v2 = *(long long *)&v0; v4 = (int)v2 + 1; v5 = v4``).
"""
import itertools

import networkx
from ailment import Block
from ailment.expression import BinaryOp, UnaryOp, Convert, Const, Tmp, Load, Register, StackBaseOffset
from ailment.statement import Assignment, Store, Call, ConditionalJump, Jump, Return  # pylint:disable=unused-import
from angr.analyses.decompiler.stack_temp_forwarding import forward_stack_temps, simplify_merged_logic

_ids = itertools.count(1)
CC = object()  # any calling convention: the pass only cares that the call site is resolved


def c(v, bits=32):
    return Const(next(_ids), None, v, bits)


def sb(off):
    return StackBaseOffset(next(_ids), 64, off)


def ld(off, size=4):
    return Load(next(_ids), sb(off), size, "Iend_LE")


def st(off, data, size=4, guard=None):
    return Store(next(_ids), sb(off), data, size, "Iend_LE", guard=guard)


def add64(a, b):
    return BinaryOp(next(_ids), "Add", [a, b], False, bits=64)


def add(a, b):
    return BinaryOp(next(_ids), "Add", [a, b], False, bits=a.bits)


def call(*args, cc=CC, target=0x401000, resolved=True):
    return Call(next(_ids), Const(next(_ids), None, target, 64), calling_convention=cc if resolved else None,
                args=list(args) if resolved else None)


class _ProtoOnlyCC:
    """A calling convention for call sites that have a prototype but no argument expressions."""

    def __init__(self, locs):
        self._locs = locs

    def arg_locs(self, prototype):
        assert prototype is not None
        return list(self._locs)


def proto_call(locs):
    return Call(next(_ids), Const(next(_ids), None, 0x401000, 64), calling_convention=_ProtoOnlyCC(locs),
                prototype=object(), args=None)


def reg(off=16, size=8):
    return Register(next(_ids), None, off, size * 8)


def graph(*blocks, edges=()):
    g = networkx.DiGraph()
    bs = [Block(0x1000 + 0x100 * i, 1, statements=list(stmts)) for i, stmts in enumerate(blocks)]
    g.add_nodes_from(bs)
    for a, b in edges:
        g.add_edge(bs[a], bs[b])
    return g, bs


def text(block):
    return [str(s) for s in block.statements]


# --- forwarding ----------------------------------------------------------------------------------

def test_loop_vmp_shape():
    """v0 = v2 + 1; v2 = v0; v1 = v3 + 1; v3 = v1   ->   v2 = v2 + 1; v3 = v3 + 1"""
    g, (b, _) = graph([
        st(-0x14c, add(ld(-0x114), c(1))),
        st(-0x114, ld(-0x14c)),
        st(-0x13c, add(ld(-0xf4), c(1))),
        st(-0xf4, ld(-0x13c)),
        ConditionalJump(next(_ids), BinaryOp(next(_ids), "CmpLT", [ld(-0xf4), c(5)], True, bits=1),
                        Const(next(_ids), None, 0x1000, 64), Const(next(_ids), None, 0x1100, 64)),
    ], [call(ld(-0x114))], edges=[(0, 0), (0, 1)])
    assert forward_stack_temps(g) == 2
    assert len(b.statements) == 3
    s0, s1 = b.statements[0], b.statements[1]
    assert isinstance(s0, Store) and s0.addr.offset == -0x114 and s0.data.op == "Add"
    assert s0.data.operands[0].addr.offset == -0x114 and s0.data.operands[1].value == 1
    assert isinstance(s1, Store) and s1.addr.offset == -0xf4 and s1.data.operands[0].addr.offset == -0xf4


def _only_increment(b):
    assert len(b.statements) == 2 and isinstance(b.statements[1], Return)
    s = b.statements[0]
    assert s.addr.offset == -0x114 and s.data.op == "Add"
    assert s.data.operands[0].addr.offset == -0x114 and s.data.operands[0].size == 4


def test_loop_ultra_vmp_shape():
    """v0 = v5; v1 = 0; v2 = *(long long *)&v0; v4 = (int)v2 + 1; v5 = v4   ->   v5 = v5 + 1

    The low half of the 8-byte v2 is read back with a 4-byte load."""
    g, (b,) = graph([
        st(-0x2d8, ld(-0x114)),
        st(-0x2d4, c(0)),
        st(-0x198, ld(-0x2d8, 8), size=8),
        st(-0x13c, add(ld(-0x198, 4), c(1))),
        st(-0x114, ld(-0x13c)),
        Return(next(_ids), [ld(-0x114)]),
    ])
    assert forward_stack_temps(g) == 4
    _only_increment(b)


def test_wide_read_truncated_explicitly():
    """The same with the 8-byte v2 read whole and truncated by a conversion."""
    g, (b,) = graph([
        st(-0x2d8, ld(-0x114)),
        st(-0x2d4, c(0)),
        st(-0x198, ld(-0x2d8, 8), size=8),
        st(-0x13c, add(Convert(next(_ids), 64, 32, False, ld(-0x198, 8)), c(1))),
        st(-0x114, ld(-0x13c)),
        Return(next(_ids), [ld(-0x114)]),
    ])
    assert forward_stack_temps(g) == 4
    # v0:v1 is read whole, as a zero extension, and the conversion in front of it cuts that back again;
    # the decompiler runs the conversion rules over the result, as here
    simplify_merged_logic(g)
    _only_increment(b)


def test_low_part_of_a_computed_value():
    """t (8 bytes) = a + b; return (int)t   ->   return (int)(a + b)"""
    wide = BinaryOp(next(_ids), "Add", [ld(-0x18, 8), ld(-0x20, 8)], False, bits=64)
    g, (b,) = graph([st(-0x100, wide, size=8), Return(next(_ids), [ld(-0x100, 4)])])
    assert forward_stack_temps(g) == 1
    r = b.statements[0].ret_exprs[0]
    assert isinstance(r, Convert) and (r.from_bits, r.to_bits) == (64, 32) and r.operand.op == "Add"


def test_low_part_of_an_extension():
    """Reading back the width that was extended undoes the extension; reading any other width does not."""
    narrow = ld(-0x18)
    g, (b,) = graph([st(-0x200, Convert(next(_ids), 32, 64, True, narrow), size=8), Return(next(_ids), [ld(-0x200)])])
    assert forward_stack_temps(g) == 1
    assert b.statements[0].ret_exprs[0] is narrow
    # sign-extended from 16 bits and read as 32: the upper 16 of those are copies of the sign, not gone
    short = Convert(next(_ids), 64, 16, False, ld(-0x18, 8))
    wide = Convert(next(_ids), 16, 64, True, short)
    g, (b,) = graph([st(-0x200, wide, size=8), Return(next(_ids), [ld(-0x200)])])
    assert forward_stack_temps(g) == 1
    e = b.statements[0].ret_exprs[0]
    assert isinstance(e, Convert) and (e.from_bits, e.to_bits) == (64, 32) and e.operand is wide


def test_forward_into_a_condition():
    g, (b,) = graph([
        st(-0x40, BinaryOp(next(_ids), "Sub", [ld(-0x18), c(5)], False, bits=32)),
        ConditionalJump(next(_ids), BinaryOp(next(_ids), "CmpNE", [ld(-0x40), c(0)], False, bits=1),
                        Const(next(_ids), None, 0x2000, 64), Const(next(_ids), None, 0x3000, 64)),
    ])
    assert forward_stack_temps(g) == 1
    assert len(b.statements) == 1
    cond = b.statements[0].condition
    assert cond.op == "CmpNE" and cond.operands[0].op == "Sub" and cond.operands[0].operands[0].addr.offset == -0x18


# --- what must stay ------------------------------------------------------------------------------

def _unchanged(g, blocks):
    before = [text(b) for b in blocks]
    n = forward_stack_temps(g)
    assert n == 0, n
    assert [text(b) for b in blocks] == before


def test_second_read_elsewhere_blocks_forwarding():
    g, bs = graph(
        [st(-0x40, add(ld(-0x18), c(1))), st(-0x18, ld(-0x40))],
        [Return(next(_ids), [ld(-0x40)])],
        edges=[(0, 1)],
    )
    _unchanged(g, bs)


def test_read_in_another_block_is_not_forwarded_and_not_dead():
    g, bs = graph(
        [st(-0x40, add(ld(-0x18), c(1)))],
        [st(-0x18, ld(-0x40)), Return(next(_ids), [ld(-0x18)])],
        edges=[(0, 1)],
    )
    _unchanged(g, bs)


def test_source_overwritten_before_the_use():
    """t = x; x = 5; y = t; return y + x   may become   t = x; x = 5; return t + x   but never   ...; return x + x"""
    g, (b,) = graph([
        st(-0x40, ld(-0x18)),
        st(-0x18, c(5)),
        st(-0x20, ld(-0x40)),
        Return(next(_ids), [add(ld(-0x20), ld(-0x18))]),
    ])
    forward_stack_temps(g)
    s0, s1 = b.statements[0], b.statements[1]
    assert isinstance(s0, Store) and s0.addr.offset == -0x40 and s0.data.addr.offset == -0x18
    assert isinstance(s1, Store) and s1.addr.offset == -0x18 and s1.data.value == 5
    ret = b.statements[-1].ret_exprs[0]
    assert ret.operands[0].addr.offset in (-0x40, -0x20) and ret.operands[1].addr.offset == -0x18


def test_slot_overwritten_before_the_use():
    """t = a; t = b; y = t; return y + ...: only the second store reaches the read."""
    g, (b,) = graph([
        st(-0x40, ld(-0x18)),
        st(-0x40, ld(-0x1c)),
        st(-0x20, ld(-0x40)),
        Return(next(_ids), [add(ld(-0x20), add(ld(-0x18), ld(-0x1c)))]),
    ])
    assert forward_stack_temps(g) == 3
    assert len(b.statements) == 1
    first = b.statements[0].ret_exprs[0].operands[0]
    assert isinstance(first, Load) and first.addr.offset == -0x1c


def test_register_source_and_a_call_in_between():
    stmts = lambda with_call: [
        st(-0x40, reg(), size=8),
        *( [call()] if with_call else [] ),
        st(-0x20, ld(-0x40, 8), size=8),
        Return(next(_ids), [ld(-0x20, 8)]),
    ]
    g, bs = graph(stmts(True))
    before = text(bs[0])
    forward_stack_temps(g)
    assert text(bs[0])[:2] == before[:2], "a register value must not be moved across a call"
    g, (b,) = graph(stmts(False))
    forward_stack_temps(g)
    assert isinstance(b.statements[0], Return) and isinstance(b.statements[0].ret_exprs[0], Register)


def test_memory_source_and_a_store_in_between():
    ptr = lambda: Load(next(_ids), reg(24), 4, "Iend_LE")
    g, bs = graph([
        st(-0x40, ptr()),
        Store(next(_ids), reg(32), c(7), 4, "Iend_LE"),
        st(-0x20, ld(-0x40)),
        Return(next(_ids), [ld(-0x20)]),
    ])
    before = text(bs[0])
    forward_stack_temps(g)
    assert text(bs[0])[:2] == before[:2], "a load through a pointer must not be moved across a store through a pointer"


def test_pointer_load_and_a_store_to_an_escaped_slot_in_between():
    """t = *p; x = 7; return t   with p possibly &x: found by the fuzzer (seed 32, program 757)."""
    rbx = lambda: Register(next(_ids), None, 40, 64)
    t = lambda: Tmp(next(_ids), None, 2, 64)
    g, bs = graph([
        Assignment(next(_ids), rbx(), sb(-0x40)),
        Assignment(next(_ids), t(), Load(next(_ids), rbx(), 8, "Iend_LE")),
        st(-0x40, c(7, 64), size=8),
        Return(next(_ids), [add(t(), ld(-0x40, 8))]),
    ])
    before = text(bs[0])
    forward_stack_temps(g)
    assert text(bs[0]) == before
    # the same through a private scratch slot instead of a temporary
    g, bs = graph([
        Assignment(next(_ids), rbx(), sb(-0x40)),
        st(-0x100, Load(next(_ids), rbx(), 8, "Iend_LE"), size=8),
        st(-0x40, c(7, 64), size=8),
        Return(next(_ids), [add(ld(-0x100, 8), ld(-0x40, 8))]),
    ])
    before = text(bs[0])
    forward_stack_temps(g)
    assert text(bs[0]) == before
    # a store to a private slot in between is no obstacle
    g, (b,) = graph([
        Assignment(next(_ids), rbx(), sb(-0x40)),
        Assignment(next(_ids), t(), Load(next(_ids), rbx(), 8, "Iend_LE")),
        st(-0x100, c(7, 64), size=8),
        Return(next(_ids), [add(t(), ld(-0x100, 8))]),
    ])
    forward_stack_temps(g)
    assert isinstance(b.statements[-1].ret_exprs[0].operands[0], Load)


def test_one_load_object_in_two_statements_is_two_reads():
    """The propagator re-uses expression objects.  samples/smt_no_solve_vmp:

        t = h >> 3;  a = ~t;  b = ~(h | t);  ...        with both reads of t the *same* Load object

    Counting reads by object identity saw one reader, forwarded into it and dropped the store."""
    shared = ld(-0x60, 8)
    g, (b,) = graph([
        st(-0x60, BinaryOp(next(_ids), "Shr", [ld(-0x28, 8), c(3, 8)], False, bits=64), size=8),
        st(-0x50, UnaryOp(next(_ids), "BitwiseNeg", shared), size=8),
        st(-0x58, UnaryOp(next(_ids), "BitwiseNeg", BinaryOp(next(_ids), "Or", [ld(-0x28, 8), shared], False, bits=64)),
           size=8),
        Return(next(_ids), [add(ld(-0x50, 8), ld(-0x58, 8))]),
    ])
    forward_stack_temps(g)
    stores = [x.addr.offset for x in b.statements if isinstance(x, Store)]
    assert -0x60 in stores, "the value still has two readers"
    # twice in one statement is two reads as well
    shared = ld(-0x60, 8)
    g, (b,) = graph([st(-0x60, add(ld(-0x28, 8), c(1, 64)), size=8), Return(next(_ids), [add(shared, shared)])])
    forward_stack_temps(g)
    assert len(b.statements) == 2 and isinstance(b.statements[0], Store)
    # and a shared temporary node
    t = Tmp(next(_ids), None, 5, 64)
    g, (b,) = graph([Assignment(next(_ids), Tmp(next(_ids), None, 5, 64), ld(-0x28, 8)),
                     Store(next(_ids), Register(next(_ids), None, 24, 64), t, 8, "Iend_LE"),
                     Return(next(_ids), [t])])
    forward_stack_temps(g)
    assert isinstance(b.statements[0], Assignment)


def test_wider_read_of_a_value_and_a_zero_is_a_zero_extension():
    """samples/netsky1_vmp: ``v5 = i; v6 = 0; OpenProcess(.., pids[*(long long *)&v5])``."""
    src = ld(-0x18)
    g, (b,) = graph([
        st(-0x40, src),
        st(-0x3c, c(0)),
        Return(next(_ids), [ld(-0x40, 8)]),
    ])
    assert forward_stack_temps(g) == 2
    (ret,) = b.statements
    e = ret.ret_exprs[0]
    assert isinstance(e, Convert) and (e.from_bits, e.to_bits, e.is_signed) == (32, 64, False) and e.operand is src
    # the zero may be stored first
    g, (b,) = graph([
        st(-0x3c, c(0)),
        st(-0x40, ld(-0x18)),
        Return(next(_ids), [ld(-0x40, 8)]),
    ])
    assert forward_stack_temps(g) == 2 and isinstance(b.statements[0].ret_exprs[0], Convert)


def test_wider_read_that_is_not_a_zero_extension():
    for upper in (
        [st(-0x3c, c(1))],                                   # not zero
        [st(-0x3c, ld(-0x10))],                              # not a constant
        [],                                                  # nothing known about the upper half
        [st(-0x3c, c(0, 16), size=2)],                       # only part of it
        [st(-0x3c, c(0)), st(-0x3a, c(7, 16), size=2)],      # zero, then partly overwritten
    ):
        g, bs = graph([st(-0x40, ld(-0x18))] + upper + [Return(next(_ids), [ld(-0x40, 8)])])
        before = [str(x) for x in bs[0].statements]
        forward_stack_temps(g)
        after = [str(x) for x in bs[0].statements]
        assert any("Load(addr=stack_base-64, size=8" in x for x in after), (before, after)
    # the zero is stored in another block: on some other path it might not be
    g, bs = graph([st(-0x3c, c(0))], [st(-0x40, ld(-0x18)), Return(next(_ids), [ld(-0x40, 8)])], edges=[(0, 1)])
    forward_stack_temps(g)
    assert any("size=8" in str(x) for x in bs[1].statements)
    # the upper half is read on its own somewhere else: its store is not dead
    g, bs = graph([
        st(-0x40, ld(-0x18)),
        st(-0x3c, c(0)),
        st(-0x60, ld(-0x40, 8), size=8),
        Return(next(_ids), [ld(-0x3c), ld(-0x60, 8)]),
    ])
    forward_stack_temps(g)
    assert any(isinstance(x, Store) and x.addr.offset == -0x3c for x in bs[0].statements)


def test_guarded_store_disables_the_pass():
    g, bs = graph([
        st(-0x40, c(1), guard=Tmp(next(_ids), None, 3, 1)),
        st(-0x50, c(2)),
    ])
    _unchanged(g, bs)


# --- dead storage ----------------------------------------------------------------------------

def _amd64():
    import archinfo
    return archinfo.ArchAMD64()


def test_values_that_only_feed_each_other_are_dead():
    """The flag words a VM re-assembles around each native call keep each other alive in a loop."""
    g, (b, tail) = graph([
        st(-0x200, BinaryOp(next(_ids), "Or", [ld(-0x208), c(0x202)], False, bits=32)),
        call(),
        st(-0x208, BinaryOp(next(_ids), "And", [ld(-0x200), c(0x400)], False, bits=32)),
        ConditionalJump(next(_ids), BinaryOp(next(_ids), "CmpLT", [ld(-0x18), c(5)], True, bits=1),
                        Const(next(_ids), None, 0x1000, 64), Const(next(_ids), None, 0x1100, 64)),
    ], [Return(next(_ids), [c(0)])], edges=[(0, 0), (0, 1)])
    assert forward_stack_temps(g) == 2
    assert [type(x) for x in b.statements] == [Call, ConditionalJump]


def test_a_value_that_reaches_an_effect_keeps_its_whole_chain():
    g, bs = graph([
        st(-0x200, BinaryOp(next(_ids), "Or", [ld(-0x208), c(0x202)], False, bits=32)),
        call(),
        st(-0x208, BinaryOp(next(_ids), "And", [ld(-0x200), c(0x400)], False, bits=32)),
        ConditionalJump(next(_ids), BinaryOp(next(_ids), "CmpNE", [ld(-0x208), c(0)], False, bits=1),
                        Const(next(_ids), None, 0x1000, 64), Const(next(_ids), None, 0x1100, 64)),
    ], [Return(next(_ids), [c(0)])], edges=[(0, 0), (0, 1)])
    # the first word is folded into the second, which the branch reads: nothing is dropped
    assert forward_stack_temps(g) == 1
    assert [type(x) for x in bs[0].statements] == [Call, Store, ConditionalJump]
    kept = bs[0].statements[1]
    assert kept.addr.offset == -0x208 and kept.data.op == "And" and kept.data.operands[0].op == "Or"
    assert kept.data.operands[0].operands[0].addr.offset == -0x208


def test_flag_registers_and_temporaries():
    arch = _amd64()
    d = lambda: Register(next(_ids), None, arch.registers["d"][0], 64)
    rax = lambda: Register(next(_ids), None, arch.registers["rax"][0], 64)
    tmp = lambda n: Tmp(next(_ids), None, n, 64)
    stmts = lambda: [
        Assignment(next(_ids), d(), c(1, 64)),                      # nothing reads the direction flag
        Assignment(next(_ids), tmp(7), add(d(), c(2, 64))),         # ... except this, which is dead too
        Assignment(next(_ids), tmp(8), c(3, 64)),                   # read by the call below
        Assignment(next(_ids), rax(), c(4, 64)),                    # a general purpose register is never touched
        call(tmp(8)),
        Return(next(_ids), [c(0)]),
    ]
    g, (b,) = graph(stmts())
    assert forward_stack_temps(g, arch=arch) == 3
    kept = [x.dst for x in b.statements if isinstance(x, Assignment)]
    assert len(kept) == 1 and isinstance(kept[0], Register)
    # the live temporary had a single reader and went into it
    assert isinstance(b.statements[1], Call) and b.statements[1].args[0].value == 3
    # without an architecture the pass does not know which registers are flags
    g, (b,) = graph(stmts())
    assert forward_stack_temps(g) == 2 and len(b.statements) == 4
    assert isinstance(b.statements[0], Assignment) and isinstance(b.statements[0].dst, Register)


def test_flag_register_read_by_something_live_is_kept():
    arch = _amd64()
    dep = lambda: Register(next(_ids), None, arch.registers["cc_dep1"][0], 64)
    g, bs = graph([
        Assignment(next(_ids), dep(), ld(-0x18, 8)),
        ConditionalJump(next(_ids), BinaryOp(next(_ids), "CmpNE", [dep(), c(0, 64)], False, bits=1),
                        Const(next(_ids), None, 0x1000, 64), Const(next(_ids), None, 0x1100, 64)),
    ])
    assert forward_stack_temps(g, arch=arch) == 0 and len(bs[0].statements) == 2


# --- a slot the block reuses, and temporaries ----------------------------------------------------

def test_reused_scratch_slot():
    """v5 = ~p; v5 = ~(c & v5); v5 = ~((c | ~p) & v5); t = v5; f(t): one slot, three values, each read once.

    The stack-cookie epilogue of samples/newstar_infect_vmp.  The slot is read three times in the function, but
    the block overwrites it after each read, so every value has exactly one reader."""
    P, C, S = -0x360, -0x8, -0x364
    neg = lambda e: UnaryOp(next(_ids), "BitwiseNeg", e)
    band = lambda x, y: BinaryOp(next(_ids), "And", [x, y], False, bits=32)
    bor = lambda x, y: BinaryOp(next(_ids), "Or", [x, y], False, bits=32)
    p = lambda: Convert(next(_ids), 64, 32, False, sb(P))
    t = lambda: Tmp(next(_ids), None, 467, 32)
    g, (b, _) = graph([
        st(S, neg(p())),
        st(S, neg(band(ld(C), ld(S)))),
        st(S, neg(band(bor(ld(C), neg(p())), ld(S)))),
        Assignment(next(_ids), t(), ld(S)),
        call(t()),
        Jump(next(_ids), Const(next(_ids), None, 0x1100, 64)),
    ], [st(S, c(0)), Return(next(_ids), [ld(S)])], edges=[(0, 1)])
    assert forward_stack_temps(g) == 5
    # the last value goes straight into the call as well: the only other read of the slot, in the next block,
    # comes after that block's own store to it and cannot see this one (and that store has one reader too)
    assert [type(x) for x in b.statements] == [Call, Jump]
    assert [type(x) for x in _.statements] == [Return] and _.statements[0].ret_exprs[0].value == 0
    final = b.statements[0].args[0]
    assert final.op == "BitwiseNeg" and "Load" not in str(final).replace("Load(addr=stack_base-8", "")


def test_reused_scratch_slot_whose_last_value_is_read_later():
    """The same, but the next block reads the slot before storing to it: the last value has two readers."""
    P, C, S = -0x360, -0x8, -0x364
    neg = lambda e: UnaryOp(next(_ids), "BitwiseNeg", e)
    t = lambda: Tmp(next(_ids), None, 467, 32)
    g, (b, _) = graph([
        st(S, neg(ld(C))),
        Assignment(next(_ids), t(), ld(S)),
        call(t()),
        Jump(next(_ids), Const(next(_ids), None, 0x1100, 64)),
    ], [st(-0x400, ld(S)), st(S, c(0)), Return(next(_ids), [ld(S), ld(-0x400)])], edges=[(0, 1)])
    forward_stack_temps(g)
    assert isinstance(b.statements[0], Store) and b.statements[0].addr.offset == S
    # ... and only part of it supplied by the next block is not enough either
    g, (b, _) = graph([
        st(S, neg(ld(C))),
        Assignment(next(_ids), t(), ld(S)),
        call(t()),
        Jump(next(_ids), Const(next(_ids), None, 0x1100, 64)),
    ], [st(S, c(0, 16), size=2), Return(next(_ids), [ld(S)])], edges=[(0, 1)])
    forward_stack_temps(g)
    assert isinstance(b.statements[0], Store) and b.statements[0].addr.offset == S


def test_scratch_slot_reused_by_another_block_is_forwarded_in_each():
    """samples/sample_vm_x-mas-ctf: ``v1 = n - 35; if (v1) ...`` in one block, ``v1 = c - t; if (v1) ...`` in another."""
    V = -0x2a
    sub = lambda x, y: BinaryOp(next(_ids), "Sub", [x, y], False, bits=32)
    cond = lambda: BinaryOp(next(_ids), "CmpNE", [ld(V), c(0)], False, bits=1)
    jump = lambda: ConditionalJump(next(_ids), cond(), Const(next(_ids), None, 0x1100, 64),
                                   Const(next(_ids), None, 0x1200, 64))
    g, (b0, b1, b2) = graph(
        [st(V, sub(ld(-0x10), c(35))), jump()],
        [st(V, sub(ld(-0x14), ld(-0x18))), jump()],
        [Return(next(_ids), [c(0)])],
        edges=[(0, 1), (0, 2), (1, 1), (1, 2)])
    assert forward_stack_temps(g) == 2
    for blk in (b0, b1):
        (only,) = blk.statements
        assert isinstance(only, ConditionalJump) and only.condition.operands[0].op == "Sub"


def test_value_that_leaves_the_block_is_not_local():
    """The same slot without the overwrite: the first value may be read by the other block."""
    g, bs = graph([st(-0x100, ld(-0x18)), st(-0x20, ld(-0x100))],
                  [Return(next(_ids), [add(ld(-0x100), ld(-0x20))])], edges=[(0, 1)])
    _unchanged(g, bs)


def test_overwritten_before_any_read_is_dead():
    g, (b, _) = graph([st(-0x100, ld(-0x18)), st(-0x100, ld(-0x1c))],
                      [Return(next(_ids), [ld(-0x100)])], edges=[(0, 1)])
    assert forward_stack_temps(g) == 1
    assert len(b.statements) == 1 and b.statements[0].data.addr.offset == -0x1c


def test_temporary_with_one_reader():
    t = lambda n: Tmp(next(_ids), None, n, 32)
    # assigned once, read once
    g, (b,) = graph([Assignment(next(_ids), t(1), add(ld(-0x18), c(1))), Return(next(_ids), [t(1)])])
    assert forward_stack_temps(g) == 1 and b.statements[0].ret_exprs[0].op == "Add"
    # reassigned further down: each value has its own single reader
    through_pointer = lambda data: Store(next(_ids), Register(next(_ids), None, 24, 64), data, 4, "Iend_LE")
    g, (b,) = graph([Assignment(next(_ids), t(1), ld(-0x18)), through_pointer(t(1)),
                     Assignment(next(_ids), t(1), ld(-0x1c)), Return(next(_ids), [t(1)])])
    assert forward_stack_temps(g) == 2
    assert [type(x) for x in b.statements] == [Store, Return]
    assert b.statements[0].data.addr.offset == -0x18 and b.statements[1].ret_exprs[0].addr.offset == -0x1c
    # reassigned before anything read it: the first assignment goes
    g, (b,) = graph([Assignment(next(_ids), t(1), ld(-0x18)), Assignment(next(_ids), t(1), ld(-0x1c)),
                     through_pointer(t(1)), through_pointer(t(1))])
    assert forward_stack_temps(g) == 1
    assert b.statements[0].src.addr.offset == -0x1c and len(b.statements) == 3
    # two readers: stays
    g, bs = graph([Assignment(next(_ids), t(1), ld(-0x18)), Return(next(_ids), [add(t(1), t(1))])])
    _unchanged(g, bs)
    # its source is overwritten before the reader: stays
    g, bs = graph([Assignment(next(_ids), t(1), ld(-0x18)), st(-0x18, c(9)), Return(next(_ids), [add(t(1), ld(-0x18))])])
    _unchanged(g, bs)
    # t = t + 1 read once: the reader sees the old value plus one
    g, (b,) = graph([Assignment(next(_ids), t(1), ld(-0x18)), call(),
                     Assignment(next(_ids), t(1), add(t(1), c(1))), Return(next(_ids), [t(1)])])
    forward_stack_temps(g)
    assert isinstance(b.statements[-1], Return)


# --- copies that put a value back where it already is ---------------------------------------------

ESI, EAX, ECX = (40, 8), (16, 8), (24, 8)   # stand-ins: one callee-saved register, two caller-saved ones


def _r(reg):
    return Register(next(_ids), None, reg[0], reg[1] * 8)


def _copy_loop(clobber_between=None):
    """v0 = h;  while (...) { esi = v0; f(); eax = g(esi); v2 = esi; if (!eax) break; f(); v0 = v2; }  return v0"""
    V0, V2 = -0x390, -0x380
    entry = [st(V0, _r(EAX), size=8)]
    head = [
        Assignment(next(_ids), _r(ESI), ld(V0, 8)),
        call(),
        Call(next(_ids), Const(next(_ids), None, 0x402000, 64), calling_convention=CC, args=[_r(ESI)], ret_expr=_r(EAX)),
        st(V2, _r(ESI), size=8),
        ConditionalJump(next(_ids), BinaryOp(next(_ids), "CmpNE", [_r(EAX), c(0, 64)], False, bits=1),
                        Const(next(_ids), None, 0x1200, 64), Const(next(_ids), None, 0x1300, 64)),
    ]
    tail = [call()] + ([clobber_between] if clobber_between is not None else []) + [
        st(V0, ld(V2, 8), size=8),
        Jump(next(_ids), Const(next(_ids), None, 0x1100, 64)),
    ]
    exit_ = [Return(next(_ids), [ld(V0, 8)])]
    return graph(entry, head, tail, exit_, edges=[(0, 1), (1, 2), (2, 1), (1, 3)])


def test_copy_chain_that_closes_in_a_loop():
    """samples/newstar_infect_vmp: the handle goes v0 -> esi -> v2 -> v0 once per iteration."""
    g, (entry, head, tail, exit_) = _copy_loop()
    n = forward_stack_temps(g, callee_saved=[ESI])
    assert n >= 2
    # v0 = v2 was a copy of v0 onto itself, and with it gone nothing reads v2
    assert [type(x) for x in tail.statements] == [Call, Jump]
    assert not any(isinstance(x, Store) for x in head.statements)
    assert isinstance(entry.statements[0], Store), "the initialisation stays"


def _rv(reg, variable):
    r = _r(reg)
    r.variable = variable
    return r


def _register_copy_blocks(first_variable, second_variable, extra_pred=False, first_def=True):
    """
    samples/blaster_vmp, the loop counter kept in a callee-saved register across two calls:

        head:  esi = v4;  f(esi);  v8 = esi;              (esi is variable A here)
        next:  esi = v8;  v4 = esi + 1;  return v4        (and variable B here)
    """
    V4, V8 = -0x1c0, -0x1c8
    head = ([Assignment(next(_ids), _rv(ESI, first_variable), ld(V4, 8))] if first_def else []) + [
        Call(next(_ids), Const(next(_ids), None, 0x402000, 64), calling_convention=CC, args=[_rv(ESI, first_variable)]),
        st(V8, _rv(ESI, first_variable), size=8),
        Jump(next(_ids), Const(next(_ids), None, 0x1100, 64)),
    ]
    use = _rv(ESI, second_variable)
    nxt = [
        Assignment(next(_ids), _rv(ESI, second_variable), ld(V8, 8)),
        st(V4, BinaryOp(next(_ids), "Add", [use, c(1, 64)], False, bits=64), size=8),
        Return(next(_ids), [ld(V4, 8)]),
    ]
    if extra_pred:
        other = [Assignment(next(_ids), _rv(ESI, "C"), ld(V4, 8)), st(V8, _rv(ESI, "C"), size=8),
                 Jump(next(_ids), Const(next(_ids), None, 0x1100, 64))]
        entry = [ConditionalJump(next(_ids), BinaryOp(next(_ids), "CmpNE", [_r(EAX), c(0, 64)], False, bits=1),
                                 Const(next(_ids), None, 0x1000, 64), Const(next(_ids), None, 0x1200, 64))]
        g, blocks = graph(entry, head, nxt, other, edges=[(0, 1), (0, 3), (1, 2), (3, 2)])
        return g, blocks[1], blocks[2], use
    g, blocks = graph(head, nxt, edges=[(0, 1)])
    return g, blocks[0], blocks[1], use


def _assigns_esi(block):
    return [x for x in block.statements if isinstance(x, Assignment) and isinstance(x.dst, Register)
            and x.dst.reg_offset == ESI[0]]


def test_removed_register_copy_hands_its_reads_to_the_earlier_definition():
    callee_saved = [ESI]
    g, head, nxt, use = _register_copy_blocks("A", "B")
    forward_stack_temps(g, arch=_amd64(), callee_saved=callee_saved)
    # the second assignment of esi is gone, and what read it now reads the first one's variable
    assert not _assigns_esi(nxt) and len(_assigns_esi(head)) == 1
    assert use.variable == "A"
    # without variables on the expressions there is nothing to relink
    g, head, nxt, use = _register_copy_blocks(None, None)
    forward_stack_temps(g, arch=_amd64(), callee_saved=callee_saved)
    assert not _assigns_esi(nxt)


def test_register_copy_stays_when_no_single_definition_can_take_its_reads():
    callee_saved = [ESI]
    # two paths with two different definitions (variables A and C) arrive at the copy
    g, head, nxt, use = _register_copy_blocks("A", "B", extra_pred=True)
    forward_stack_temps(g, arch=_amd64(), callee_saved=callee_saved)
    assert len(_assigns_esi(nxt)) == 1 and use.variable == "B"
    # the register still holds what it held when the function was entered
    g, head, nxt, use = _register_copy_blocks("A", "B", first_def=False)
    forward_stack_temps(g, arch=_amd64(), callee_saved=callee_saved)
    assert len(_assigns_esi(nxt)) == 1 and use.variable == "B"


def test_copy_chain_broken_by_a_write():
    # esi is not callee-saved here: the calls in between may change it
    g, bs = _copy_loop()
    forward_stack_temps(g, callee_saved=[])
    assert any(isinstance(x, Store) and x.addr.offset == -0x390 for x in bs[2].statements)
    # v0 is assigned something else on the way round
    g, bs = _copy_loop(clobber_between=st(-0x380, c(7, 64), size=8))
    forward_stack_temps(g, callee_saved=[ESI])
    assert any(isinstance(x, Store) and x.addr.offset == -0x390 for x in bs[2].statements)
    g, bs = _copy_loop(clobber_between=Assignment(next(_ids), _r(ESI), c(7, 64)))
    forward_stack_temps(g, callee_saved=[ESI])
    # esi changed after v2 was taken from it: v2 still equals v0, so the copy back is still redundant
    assert not any(isinstance(x, Store) and x.addr.offset == -0x390 for x in bs[2].statements)


def test_copies_must_agree_on_every_path():
    """x = a on one path, x = b on the other; y = a afterwards is not a copy of x."""
    A, B, X, Y = -0x100, -0x108, -0x110, -0x118
    g, bs = graph(
        [ConditionalJump(next(_ids), BinaryOp(next(_ids), "CmpNE", [ld(-0x18), c(0)], False, bits=1),
                         Const(next(_ids), None, 0x1100, 64), Const(next(_ids), None, 0x1200, 64))],
        [st(X, ld(A, 8), size=8)],
        [st(X, ld(B, 8), size=8)],
        [st(Y, ld(X, 8), size=8), st(A, ld(X, 8), size=8), Return(next(_ids), [add(ld(Y, 8), add(ld(A, 8), ld(B, 8)))])],
        edges=[(0, 1), (0, 2), (1, 3), (2, 3)],
    )
    forward_stack_temps(g)
    # a = x in the join block is a real assignment: on one path x is b
    assert "stack_base-256" in " ".join(str(x) for x in bs[3].statements if isinstance(x, Store)) \
        or any(isinstance(x, Store) and x.addr.offset == A for x in bs[3].statements)


def test_same_block_copy_back():
    """t = x; x = t  -> nothing (and t unread)."""
    g, (b,) = graph([st(-0x100, ld(-0x108, 8), size=8), st(-0x108, ld(-0x100, 8), size=8),
                     Return(next(_ids), [ld(-0x108, 8)])])
    assert forward_stack_temps(g) == 2
    assert len(b.statements) == 1


# --- dead stores and privacy -------------------------------------------------------------------

def test_dead_private_store_is_removed():
    g, (b,) = graph([st(-0x40, c(1)), st(-0x50, add(ld(-0x18), c(2))), Return(next(_ids), [ld(-0x18)])])
    assert forward_stack_temps(g) == 2
    assert len(b.statements) == 1 and isinstance(b.statements[0], Return)


def test_store_with_a_call_in_it_is_kept():
    g, (b,) = graph([st(-0x40, call(), size=8), Return(next(_ids), [c(0)])])
    assert forward_stack_temps(g) == 0 and len(b.statements) == 2


def test_escaped_address_protects_everything_at_or_above_it():
    g, (b,) = graph([
        st(-0x18, c(7)),      # the object whose address escapes
        st(-0x10, c(8)),      # above it: may be part of the same object
        st(-0x100, c(9)),     # below every escaped address: private, unread, dead
        call(sb(-0x18)),
        Return(next(_ids), [c(0)]),
    ])
    assert forward_stack_temps(g) == 1
    offs = [s.addr.offset for s in b.statements if isinstance(s, Store)]
    assert offs == [-0x18, -0x10]


def test_address_arithmetic_counts_as_escape():
    g, bs = graph([
        st(-0x18, c(7)),
        st(-0x10, c(8)),
        Return(next(_ids), [Load(next(_ids), BinaryOp(next(_ids), "Add", [sb(-0x20), reg()], False, bits=64), 4,
                                 "Iend_LE")]),
    ])
    _unchanged(g, bs)


def test_unresolved_call_site_disables_the_pass():
    g, bs = graph([st(-0x100, c(9)), st(-0x40, ld(-0x18)), st(-0x18, ld(-0x40)), call(resolved=False),
                   Return(next(_ids), [c(0)])])
    _unchanged(g, bs)
    # an argument list without any calling convention or prototype is not trusted either
    g, bs = graph([st(-0x100, c(9)), call(cc=None), Return(next(_ids), [c(0)])])
    _unchanged(g, bs)


def test_call_with_a_prototype_but_no_argument_expressions():
    from angr.calling_conventions import SimRegArg, SimStackArg
    # everything in registers: nothing hidden on the stack
    for locs in ([], [SimRegArg("rcx", 8), SimRegArg("rdx", 8)]):
        g, (b,) = graph([st(-0x100, c(9)), proto_call(locs), Return(next(_ids), [c(0)])])
        assert forward_stack_temps(g) == 1 and len(b.statements) == 2
    # a stack argument the call does not spell out: the "dead" store may be it
    g, bs = graph([st(-0x100, c(9)), proto_call([SimRegArg("rcx", 8), SimStackArg(0x28, 8)]),
                   Return(next(_ids), [c(0)])])
    _unchanged(g, bs)


def test_arguments_and_return_address_are_not_locals():
    g, bs = graph([st(0x8, c(1)), st(0, c(2), size=8), st(-4, c(3), size=8), Return(next(_ids), [c(0)])])
    _unchanged(g, bs)


def test_statements_are_not_mutated():
    use = st(-0x18, ld(-0x40))
    g, (b,) = graph([st(-0x40, add(ld(-0x18), c(1))), use, Return(next(_ids), [ld(-0x18)])])
    assert forward_stack_temps(g) == 1
    assert isinstance(use.data, Load) and use.data.addr.offset == -0x40
    assert b.statements[0] is not use


# --- differential fuzzing ------------------------------------------------------------------------
#
# Random three-block functions (entry -> loop body, run twice -> exit) are executed before and after
# the pass by a small concrete interpreter.  Everything the outside world can see must be identical:
# the arguments of every call and the memory behind the pointers passed to it, every store through
# a pointer, every branch condition, the returned values and the general purpose registers at the
# return.

import os
import random

BASE = 0x7FFF_0000_0000
ESCAPED = (-0x40, -0x3c, -0x38)
PRIVATE = (-0x200, -0x1fc, -0x1f8, -0x1f4, -0x1f0, -0x1e8)
M64 = (1 << 64) - 1


def _noise(seed, addr):
    return (addr * 0x9E3779B97F4A7C15 + seed * 0xC2B2AE3D27D4EB4F + 0x165667B19E3779F9) >> 23 & 0xFF


class _Machine:
    def __init__(self, seed, abi_regs, clobbered=()):
        self.seed, self.abi_regs, self.clobbered = seed, abi_regs, clobbered
        self.mem, self.regs, self.tmps, self.trace, self.ncalls = {}, {}, {}, [], 0

    def reg_value(self, offset):
        """A register that was never assigned still has the value it had on entry."""
        return self.regs.get(offset, _noise(self.seed, offset) * 0x0101010101010101)

    def rd(self, addr, size):
        return sum(self.mem.get(addr + i, _noise(self.seed, addr + i)) << (8 * i) for i in range(size))

    def wr(self, addr, size, value):
        for i in range(size):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def ev(self, e):
        mask = (1 << e.bits) - 1
        if isinstance(e, Const):
            return e.value & mask
        if isinstance(e, StackBaseOffset):
            return (BASE + e.offset) & mask
        if isinstance(e, Register):
            return self.reg_value(e.reg_offset) & mask
        if isinstance(e, Tmp):
            return self.tmps.get(e.tmp_idx, 0) & mask
        if isinstance(e, Load):
            return self.rd(self.ev(e.addr), e.size)
        if isinstance(e, Convert):
            v = self.ev(e.operand)
            if e.is_signed and e.to_bits > e.from_bits and v >> (e.from_bits - 1) & 1:
                v |= ~((1 << e.from_bits) - 1)
            return v & mask
        if isinstance(e, BinaryOp):
            x, y = self.ev(e.operands[0]), self.ev(e.operands[1])
            if e.op == "Add":
                return (x + y) & mask
            if e.op == "Sub":
                return (x - y) & mask
            if e.op == "And":
                return x & y
            if e.op == "Or":
                return x | y
            if e.op == "Xor":
                return x ^ y
            if e.op == "CmpNE":
                return int(x != y)
        raise AssertionError("interpreter: " + type(e).__name__)

    def run(self, stmt):
        if isinstance(stmt, Store):
            value = self.ev(stmt.data)
            addr = self.ev(stmt.addr)
            if not isinstance(stmt.addr, StackBaseOffset):
                self.trace.append(("store", addr, stmt.size, value))
            self.wr(addr, stmt.size, value)
        elif isinstance(stmt, Assignment):
            value = self.ev(stmt.src)
            if isinstance(stmt.dst, Tmp):
                self.tmps[stmt.dst.tmp_idx] = value
            else:
                self.regs[stmt.dst.reg_offset] = value
        elif isinstance(stmt, Call):
            self.ncalls += 1
            args = [self.ev(a) for a in stmt.args]
            seen = []
            for n, a in enumerate(args):
                if BASE - 0x1000 <= a < BASE:  # a pointer into the frame: the callee reads and writes behind it
                    seen.append(self.rd(a, 16))
                    self.wr(a, 8, (self.ncalls * 0x1234567 + n * 0x89ABCDEF + self.seed) & M64)
            self.trace.append(("call", tuple(args), tuple(seen)))
            for r in self.clobbered:   # the registers a callee does not have to preserve
                self.regs[r] = (self.ncalls * 0x2545F491 + r * 0x9E3779B1 + self.seed) & M64
            if stmt.ret_expr is not None:
                self.regs[stmt.ret_expr.reg_offset] = (self.ncalls * 0x51ED270B + self.seed) & M64
        elif isinstance(stmt, ConditionalJump):
            self.trace.append(("branch", self.ev(stmt.condition)))
        elif isinstance(stmt, Return):
            self.trace.append(("return", tuple(self.ev(e) for e in stmt.ret_exprs)))
            # what the caller can see besides: the general purpose registers
            self.trace.append(("abi", tuple(self.reg_value(r) for r in self.abi_regs)))
        else:
            raise AssertionError("interpreter: " + type(stmt).__name__)


class _Gen:
    def __init__(self, rng, arch):
        self.r = rng
        self.rax, self.rbx, self.d, self.rcx = (arch.registers[n][0] for n in ("rax", "rbx", "d", "rcx"))
        self.pool = {32: [], 64: []}  # expression objects already used somewhere in the function

    def reg(self, off):
        return Register(next(_ids), None, off, 64)

    def slot(self, pool, size):
        return self.r.choice([o for o in pool if o % size == 0])

    def expr(self, bits, depth=0):
        r = self.r
        # the propagator re-uses expression objects: now and then hand out one that is already in use
        if self.pool[bits] and r.randrange(6) == 0:
            return r.choice(self.pool[bits])
        e = self._expr(bits, depth)
        if isinstance(e, (Load, Tmp)) and len(self.pool[bits]) < 12:
            self.pool[bits].append(e)
        return e

    def _expr(self, bits, depth=0):
        r = self.r
        k = r.randrange(12 if depth < 3 else 6)
        if k == 0:
            return c(r.choice([0, 1, 5, 0x400, 0xFFFFFFFF]) & ((1 << bits) - 1), bits)
        if k in (1, 2, 3):
            return ld(self.slot(PRIVATE, bits // 8), bits // 8)
        if k == 4:
            return ld(self.slot(ESCAPED, bits // 8) if bits == 32 else -0x40, bits // 8)
        if k == 5:
            src = r.choice([self.reg(self.rax), self.reg(self.rbx), self.reg(self.d), Tmp(next(_ids), None, r.randrange(3), 64),
                            Load(next(_ids), self.reg(self.rbx), 8, "Iend_LE")])
            return src if bits == 64 else Convert(next(_ids), 64, 32, False, src)
        if k == 6:
            if bits == 32:
                return Convert(next(_ids), 64, 32, False, self.expr(64, depth + 1))
            kind = r.randrange(4)
            if kind == 0:
                # a sign extension from a width that nothing reads back
                return Convert(next(_ids), 16, 64, True, Convert(next(_ids), 64, 16, False, self.expr(64, depth + 1)))
            return Convert(next(_ids), 32, 64, kind == 1, self.expr(32, depth + 1))
        op = r.choice(["Add", "Sub", "And", "Or", "Xor"])
        return BinaryOp(next(_ids), op, [self.expr(bits, depth + 1), self.expr(bits, depth + 1)], False, bits=bits)

    def plain(self):
        """A plain 64-bit read of a location: the raw material of copy chains."""
        r = self.r
        k = r.randrange(5)
        if k < 3:
            return ld(self.slot(PRIVATE, 8), 8)
        return self.reg(r.choice([self.rbx, self.rcx, self.rax]))

    def stmt(self):
        r = self.r
        k = r.randrange(26)
        size = r.choice([4, 4, 8])
        if k >= 20:
            # copies between private slots and registers
            if k < 23:
                return st(self.slot(PRIVATE, 8), self.plain(), size=8)
            return Assignment(next(_ids), self.reg(r.choice([self.rbx, self.rcx])), self.plain())
        if k < 10:
            return st(self.slot(PRIVATE, size), self.expr(size * 8), size=size)
        if k < 12:
            return st(self.slot(ESCAPED, size) if size == 4 else -0x40, self.expr(size * 8), size=size)
        if k == 12:
            return Assignment(next(_ids), self.reg(r.choice([self.rax, self.rbx])), self.expr(64))
        if k == 13:
            return Assignment(next(_ids), self.reg(self.rbx), sb(-0x40))
        if k == 14:
            return Assignment(next(_ids), self.reg(self.d), self.expr(64))
        if k in (15, 16):
            return Assignment(next(_ids), Tmp(next(_ids), None, r.randrange(3), 64), self.expr(64))
        if k == 17:
            return Store(next(_ids), self.reg(self.rbx), self.expr(size * 8), size, "Iend_LE")
        args = [r.choice([self.expr(64), self.expr(32), sb(-0x40)]) for _ in range(r.randrange(3))]
        return Call(next(_ids), Const(next(_ids), None, 0x401000, 64), calling_convention=CC, args=args,
                    ret_expr=self.reg(self.rax) if r.randrange(2) else None)

    def widened(self):
        """A 32-bit value and a zero stored side by side and read as one 64-bit value -- or nearly that."""
        r = self.r
        off = r.choice([-0x200, -0x1f8, -0x1f0])
        kind = r.randrange(8)
        if kind == 0:
            upper = st(off + 4, c(r.choice([1, 0x400])))             # not zero
        elif kind == 1:
            upper = st(off + 4, c(0, 16), size=2)                    # only part of the upper half
        else:
            upper = st(off + 4, c(0))
        out = [st(off, self.expr(32)), upper]
        if r.randrange(2):
            out.reverse()
        if r.randrange(4) == 0:
            out.insert(r.randrange(3), self.stmt())
        if r.randrange(8) == 0:
            # the zero is overwritten, wholly or partly, before the read
            out.append(st(off + 4, c(5)) if r.randrange(2) else st(off + 6, c(7, 16), size=2))
        reader = r.randrange(3)
        if reader == 0:
            out.append(Assignment(next(_ids), self.reg(self.rax), ld(off, 8)))
        elif reader == 1:
            out.append(st(self.slot(PRIVATE, 8), add64(ld(off, 8), c(4, 64)), size=8))
        else:
            out.append(Store(next(_ids), self.reg(self.rbx), ld(off, 8), 8, "Iend_LE"))
        return out

    def function(self):
        r = self.r
        self.pool = {32: [], 64: []}

        def body():
            out = []
            for _ in range(r.randrange(2, 9)):
                if r.randrange(14) == 0:
                    out += self.widened()
                else:
                    out.append(self.stmt())
            return out
        cond = BinaryOp(next(_ids), "CmpNE", [self.expr(32), c(0)], False, bits=1)
        return graph(
            body(),
            body() + [ConditionalJump(next(_ids), cond, Const(next(_ids), None, 0x1100, 64),
                                      Const(next(_ids), None, 0x1200, 64))],
            body() + [Return(next(_ids), [self.expr(32), self.expr(64)])],
            edges=[(0, 1), (1, 1), (1, 2)],
        )


def _execute(blocks, seed, abi_regs, clobbered=()):
    m = _Machine(seed, abi_regs, clobbered)
    for b in (blocks[0], blocks[1], blocks[1], blocks[2]):
        for stmt in b.statements:
            m.run(stmt)
    return m.trace


def _run_fuzz(seed, programs):
    arch = _amd64()
    rng = random.Random(seed)
    gen = _Gen(rng, arch)
    rewritten = removed = 0
    for n in range(programs):
        g, blocks = gen.function()
        before = [list(b.statements) for b in blocks]
        # rbx is callee-saved, rcx is not: calls scramble it
        abi, clobbered = (gen.rax, gen.rbx), (gen.rcx,)
        expected = [_execute(blocks, s, abi, clobbered) for s in (1, 2, 3)]
        k = forward_stack_temps(g, arch=arch, callee_saved=[tuple(arch.registers["rbx"])])
        if k:
            rewritten += 1
            removed += k
        for s, want in zip((1, 2, 3), expected):
            got = _execute(blocks, s, abi, clobbered)
            if got != want:
                lines = ["program %d of seed %d, machine seed %d" % (n, seed, s)]
                for i, (old, b) in enumerate(zip(before, blocks)):
                    lines.append("--- block %d before" % i)
                    lines += ["    " + str(x) for x in old]
                    lines.append("--- block %d after" % i)
                    lines += ["    " + str(x) for x in b.statements]
                first = next((i for i, (x, y) in enumerate(zip(want, got)) if x != y), min(len(want), len(got)))
                lines.append("first difference at event %d: expected %r, got %r" % (
                    first, want[first] if first < len(want) else None, got[first] if first < len(got) else None))
                raise AssertionError("\n".join(lines))
    return rewritten, removed


def test_differential_fuzz():
    programs = int(os.environ.get("STACK_FWD_FUZZ_PROGRAMS", "1500"))
    seed = int(os.environ.get("STACK_FWD_FUZZ_SEED", "7"))
    rewritten, removed = _run_fuzz(seed, programs)
    print("    fuzz: %d programs, %d rewritten, %d statements removed" % (programs, rewritten, removed))
    assert rewritten > programs // 4, "the fuzzer no longer exercises the pass"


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
            print("FAIL " + fn.__name__ + "  " + str(e)[:6000])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
