"""Single-use stack temporaries are forwarded and unread private stack stores dropped,
but only where that provably keeps the meaning.

Shapes taken from samples/loop_vmp (``v0 = v2 + 1; v2 = v0``) and samples/loop_ultra_vmp
(``v0 = v5; v1 = 0; v2 = *(long long *)&v0; v4 = (int)v2 + 1; v5 = v4``).
"""
import itertools

import networkx
from ailment import Block
from ailment.expression import BinaryOp, Convert, Const, Tmp, Load, Register, StackBaseOffset
from ailment.statement import Assignment, Store, Call, ConditionalJump, Jump, Return  # pylint:disable=unused-import
from angr.analyses.decompiler.stack_temp_forwarding import forward_stack_temps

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
    _only_increment(b)


def test_low_part_of_a_computed_value():
    """t (8 bytes) = a + b; return (int)t   ->   return (int)(a + b)"""
    wide = BinaryOp(next(_ids), "Add", [ld(-0x18, 8), ld(-0x20, 8)], False, bits=64)
    g, (b,) = graph([st(-0x100, wide, size=8), Return(next(_ids), [ld(-0x100, 4)])])
    assert forward_stack_temps(g) == 1
    r = b.statements[0].ret_exprs[0]
    assert isinstance(r, Convert) and (r.from_bits, r.to_bits) == (64, 32) and r.operand.op == "Add"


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


def test_wider_read_that_is_not_truncated():
    g, bs = graph([
        st(-0x40, ld(-0x18)),
        st(-0x3c, c(0)),
        Return(next(_ids), [ld(-0x40, 8)]),
    ])
    _unchanged(g, bs)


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
    assert forward_stack_temps(g, arch=arch) == 2
    kept = [x.dst for x in b.statements if isinstance(x, Assignment)]
    assert len(kept) == 2 and isinstance(kept[0], Tmp) and kept[0].tmp_idx == 8 and isinstance(kept[1], Register)
    # without an architecture the pass does not know which registers are flags: only the dead temporary goes
    g, (b,) = graph(stmts())
    assert forward_stack_temps(g) == 1 and len(b.statements) == 5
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
