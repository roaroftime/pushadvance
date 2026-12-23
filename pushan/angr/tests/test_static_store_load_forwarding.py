"""A constant stored at a static address reaches loads of that address later in the block.

Shape taken from samples/just_if_themida, where the VM context lives in the data section:

    STORE(0x7ff75452ef16) = 0x7d67
    printf(Load(0x7ff75452ef16) + 0x7ff7544f42a9)
"""
from ailment import Block
from ailment.expression import BinaryOp, Const, Tmp, Load, Register, StackBaseOffset
from ailment.statement import Assignment, Store, Call, Return, DirtyStatement
from angr.analyses.decompiler.peephole_optimizations import static_store_load_forwarding as mod
from angr.analyses.decompiler.peephole_optimizations import BLOCK_OPTS
from angr.analyses.decompiler.peephole_optimizations.static_store_load_forwarding import (
    forward_static_stores, StaticStoreLoadForwarding,
)

mod.RAISE_ERRORS = True
G = 0x7ff75452ef16
_n = [0]


def i():
    _n[0] += 1
    return _n[0]


def c(v, bits=64):
    return Const(i(), None, v, bits)


def ld(addr, size=8, endness="Iend_LE"):
    return Load(i(), c(addr), size, endness)


def st(addr, value, size=8, endness="Iend_LE", guard=None):
    data = value if not isinstance(value, int) else c(value, size * 8)
    return Store(i(), c(addr), data, size, endness, guard=guard)


def use(expr):
    return Assignment(i(), Tmp(i(), None, 9, expr.bits), expr)


def add(a, b):
    return BinaryOp(i(), "Add", [a, b], False, bits=a.bits)


def call(*args):
    return Call(i(), c(0x401000), calling_convention=object(), args=list(args))


def src(stmts, idx):
    return stmts[idx].src


def test_registered():
    assert StaticStoreLoadForwarding in BLOCK_OPTS


def test_themida_shape():
    stmts = [st(G, 0x7d67), call(add(ld(G), c(0x7ff7544f42a9)))]
    out = forward_static_stores(stmts)
    arg = out[1].args[0]
    assert arg.op == "Add" and isinstance(arg.operands[0], Const) and arg.operands[0].value == 0x7d67
    assert out[0] is stmts[0], "the store stays"
    # the block-level wrapper returns a new block and leaves the old one alone
    blk = Block(0x1000, 1, statements=stmts)
    new = StaticStoreLoadForwarding(None, None).optimize(blk)
    assert new is not blk and isinstance(new.statements[1].args[0].operands[0], Const)
    assert isinstance(blk.statements[1].args[0].operands[0], Load)


def test_nothing_to_do_returns_none():
    assert forward_static_stores([use(ld(G)), st(G, 5)]) is None
    assert forward_static_stores([st(G, 5), use(ld(G + 0x100))]) is None
    assert StaticStoreLoadForwarding(None, None).optimize(Block(0x1000, 1, statements=[use(ld(G))])) is None


def test_several_loads_and_statements():
    out = forward_static_stores([st(G, 7), use(add(ld(G), ld(G))), use(ld(G)), Return(i(), [ld(G)])])
    assert all(isinstance(o, Const) and o.value == 7 for o in src(out, 1).operands)
    assert src(out, 2).value == 7 and out[3].ret_exprs[0].value == 7


def test_partial_and_combined_reads():
    # low and high half of one store
    out = forward_static_stores([st(G, 0x1122334455667788), use(ld(G, 4)), use(ld(G + 4, 4)), use(ld(G + 1, 2))])
    assert (src(out, 1).value, src(out, 2).value, src(out, 3).value) == (0x55667788, 0x11223344, 0x6677)
    assert src(out, 1).bits == 32 and src(out, 3).bits == 16
    # one load covered by two stores
    out = forward_static_stores([st(G, 0xAABBCCDD, 4), st(G + 4, 0x11223344, 4), use(ld(G))])
    assert src(out, 2).value == 0x11223344AABBCCDD
    # a byte that was never written: no forwarding
    assert forward_static_stores([st(G, 0xAABBCCDD, 4), use(ld(G))]) is None


def test_big_endian():
    out = forward_static_stores([st(G, 0x11223344, 4, endness="Iend_BE"), use(ld(G, 4, endness="Iend_BE")),
                                 use(ld(G, 2)), use(ld(G + 2, 2, endness="Iend_BE"))])
    assert (src(out, 1).value, src(out, 2).value, src(out, 3).value) == (0x11223344, 0x2211, 0x3344)


def test_later_store_wins_and_non_constant_store_kills():
    out = forward_static_stores([st(G, 1), st(G, 2), use(ld(G))])
    assert src(out, 2).value == 2
    reg = Register(i(), None, 16, 64)
    assert forward_static_stores([st(G, 1), st(G, reg), use(ld(G))]) is None
    # only the overwritten bytes are forgotten
    out = forward_static_stores([st(G, 0x1122334455667788), st(G + 4, Register(i(), None, 16, 32), 4),
                                 use(ld(G, 4)), use(ld(G))])
    assert src(out, 2).value == 0x55667788 and isinstance(src(out, 3), Load)


def test_calls_and_pointer_stores_kill_everything():
    assert forward_static_stores([st(G, 1), call(), use(ld(G))]) is None
    ptr_store = Store(i(), Register(i(), None, 24, 64), c(9), 8, "Iend_LE")
    assert forward_static_stores([st(G, 1), ptr_store, use(ld(G))]) is None
    # a call's own arguments are read before it runs
    out = forward_static_stores([st(G, 1), call(ld(G)), use(ld(G))])
    assert out[1].args[0].value == 1 and isinstance(src(out, 2), Load)
    # a call nested in an expression counts too
    nested = Assignment(i(), Register(i(), None, 16, 64), call())
    assert forward_static_stores([st(G, 1), nested, use(ld(G))]) is None


def test_stack_stores_do_not_alias():
    stack_store = Store(i(), StackBaseOffset(i(), 64, -0x20), c(9), 8, "Iend_LE")
    out = forward_static_stores([st(G, 1), stack_store, use(ld(G))])
    assert src(out, 2).value == 1


def test_guarded_and_unknown_statements():
    guard = Tmp(i(), None, 3, 1)
    assert forward_static_stores([st(G, 1), st(G, 2, guard=guard), use(ld(G))]) is None
    out = forward_static_stores([st(G, 1), st(G + 0x40, 2, guard=guard), use(ld(G))])
    assert src(out, 2).value == 1, "a guarded store only clouds the bytes it may write"
    dirty = DirtyStatement(i(), object())
    assert forward_static_stores([st(G, 1), dirty, use(ld(G))]) is None
    guarded_load = Load(i(), c(G), 8, "Iend_LE", guard=guard, alt=c(0))
    assert forward_static_stores([st(G, 1), use(guarded_load)]) is None


def test_load_before_the_store_in_the_same_statement():
    """STORE(G) = Load(G) + 1 after STORE(G) = 5 reads 5, and the new value is not a constant."""
    out = forward_static_stores([st(G, 5), st(G, add(ld(G), c(1))), use(ld(G))])
    assert out[1].data.operands[0].value == 5 and isinstance(src(out, 2), Load)


def test_tags_survive():
    load = Load(i(), c(G), 8, "Iend_LE", ins_addr=0x4010)
    out = forward_static_stores([st(G, 3), use(load)])
    assert src(out, 1).tags.get("ins_addr") == 0x4010 and src(out, 1).idx == load.idx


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
