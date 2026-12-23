"""A constant stored at a static address reaches loads of that address later in the block.

Shape taken from samples/just_if_themida, where the VM context lives in the data section:

    STORE(0x7ff75452ef16) = 0x7d67
    printf(Load(0x7ff75452ef16) + 0x7ff7544f42a9)
"""
from ailment import Block
from ailment.expression import BinaryOp, Convert, Const, Tmp, Load, Register, StackBaseOffset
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


def test_later_store_wins():
    out = forward_static_stores([st(G, 1), st(G, 2), use(ld(G))])
    assert len(out) == 2 and out[0].data.value == 2 and src(out, 1).value == 2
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
    """STORE(G) = Load(G) + 1 after STORE(G) = 5 reads 5; the first store is then overwritten unread."""
    out = forward_static_stores([st(G, 5), st(G, add(ld(G), c(1))), use(ld(G))])
    assert len(out) == 2
    assert out[0].data.op == "Add" and out[0].data.operands[0].value == 5
    assert src(out, 1).op == "Add" and src(out, 1).operands[0].value == 5


# --- stored expressions -------------------------------------------------------------------------

def sld(off, size=8):
    return Load(i(), StackBaseOffset(i(), 64, off), size, "Iend_LE")


def sst(off, value, size=8):
    return Store(i(), StackBaseOffset(i(), 64, off), value, size, "Iend_LE")


def reg(off=16, bits=64):
    return Register(i(), None, off, bits)


def test_themida_loop_body():
    """g = k; g = g + 1; k = g; g = i; g = g + 1; i = g   ->   k = k + 1; g = i + 1; i = i + 1"""
    K, I = -0x14, -0x18
    out = forward_static_stores([
        st(G, sld(K)), st(G, add(ld(G), c(1))), sst(K, ld(G)),
        st(G, sld(I)), st(G, add(ld(G), c(1))), sst(I, ld(G)),
    ])
    assert len(out) == 3
    k, g, i_ = out
    assert isinstance(k.addr, StackBaseOffset) and k.addr.offset == K and k.data.operands[0].addr.offset == K
    assert isinstance(g.addr, Const) and g.addr.value == G and g.data.operands[0].addr.offset == I
    assert i_.addr.offset == I and i_.data.op == "Add" and i_.data.operands[0].addr.offset == I


def test_stored_expression_is_forwarded_only_while_its_inputs_are_unchanged():
    H = G + 0x100
    r = lambda: reg(16)
    assert isinstance(src(forward_static_stores([st(G, r()), use(ld(G))]), 1), Register)
    for clobber in (Assignment(i(), r(), c(5)),                       # the register it read
                    Assignment(i(), reg(16, 32), c(5, 32)),            # ... or part of it
                    call()):                                           # anything may have changed
        assert forward_static_stores([st(G, r()), clobber, use(ld(G))]) is None
    assert forward_static_stores([st(G, sld(-0x20)), sst(-0x20, c(7)), use(ld(G))]) is None
    assert forward_static_stores([st(G, sld(-0x20)), sst(-0x1c, c(7, 32), 4), use(ld(G))]) is None
    assert forward_static_stores([st(G, Tmp(i(), None, 3, 64)), Assignment(i(), Tmp(i(), None, 3, 64), c(1)),
                                  use(ld(G))]) is None
    assert forward_static_stores([st(G, ld(H)), st(H, 5), use(ld(G))]) is None
    ptr_store = Store(i(), reg(24), c(9), 8, "Iend_LE")
    assert forward_static_stores([st(G, sld(-0x20)), ptr_store, use(ld(G))]) is None
    # unrelated assignments do not matter
    out = forward_static_stores([st(G, sld(-0x20)), sst(-0x40, c(7)), Assignment(i(), reg(24), c(1)), use(ld(G))])
    assert isinstance(src(out, 3), Load) and isinstance(src(out, 3).addr, StackBaseOffset)


def test_what_is_not_forwarded():
    # only a load of exactly what was stored
    assert forward_static_stores([st(G, reg()), use(ld(G, 4))]) is None
    # an expression that reads through a pointer or reads the address it is stored at
    assert forward_static_stores([st(G, Load(i(), reg(24), 8, "Iend_LE")), use(ld(G))]) is None
    assert forward_static_stores([st(G, add(ld(G), c(1))), use(ld(G))]) is None
    # a big expression is not copied into its readers
    big = reg()
    for _ in range(mod.MAX_FORWARDED_NODES):
        big = add(big, c(1))
    assert forward_static_stores([st(G, big), use(ld(G))]) is None


# --- overwritten stores -------------------------------------------------------------------------

def test_overwritten_store_is_dropped():
    a, b = st(G, reg()), st(G, reg(24))
    assert forward_static_stores([a, b]) == [b]
    # a wider store covers a narrower one; a narrower one does not cover a wider one
    wide = st(G, reg())
    assert forward_static_stores([st(G + 4, c(1, 32), 4), wide]) == [wide]
    assert forward_static_stores([st(G, reg()), st(G, c(1, 32), 4)]) is None
    # the last store always stays
    assert forward_static_stores([st(G, 1)]) is None


def test_store_that_may_have_been_read_stays():
    for reader in (use(ld(G, 4)),                                  # part of it, directly
                   use(Load(i(), reg(24), 8, "Iend_LE")),           # anything, through a pointer
                   call(),
                   DirtyStatement(i(), object())):
        stmts = [st(G, reg()), reader, st(G, reg(32))]
        out = forward_static_stores(stmts)
        assert out is None or len(out) == 3, reader
    # a guarded store does not overwrite for sure
    assert forward_static_stores([st(G, reg()), st(G, reg(32), guard=Tmp(i(), None, 3, 1))]) is None
    # a store through a pointer in between does not read anything
    ptr_store = Store(i(), reg(24), c(9), 8, "Iend_LE")
    b = st(G, reg(32))
    assert forward_static_stores([st(G, reg()), ptr_store, b]) == [ptr_store, b]


def test_tags_survive():
    load = Load(i(), c(G), 8, "Iend_LE", ins_addr=0x4010)
    out = forward_static_stores([st(G, 3), use(load)])
    assert src(out, 1).tags.get("ins_addr") == 0x4010 and src(out, 1).idx == load.idx


# --- differential fuzzing ------------------------------------------------------------------------
#
# Random straight-line blocks over static addresses, stack slots, registers and temporaries are run
# by a concrete interpreter before and after the pass.  A call sees (and then scrambles) all static
# memory; pointers may point at static addresses.  The events and the complete final state must match.

import os
import random

STATICS = (G, G + 4, G + 8)
SLOTS = (-0x20, -0x1c, -0x18)
BASE = 0x7FFF_0000_0000
M64 = (1 << 64) - 1
RAX, RBX = 16, 40


def _noise(seed, addr):
    return (addr * 0x9E3779B97F4A7C15 + seed * 0xC2B2AE3D27D4EB4F + 0x165667B19E3779F9) >> 23 & 0xFF


class _Machine:
    def __init__(self, seed):
        self.seed, self.mem, self.regs, self.tmps, self.trace, self.ncalls = seed, {}, {}, {}, [], 0

    def rd(self, addr, size):
        return sum(self.mem.get(addr + k, _noise(self.seed, addr + k)) << (8 * k) for k in range(size))

    def wr(self, addr, size, value):
        for k in range(size):
            self.mem[addr + k] = (value >> (8 * k)) & 0xFF

    def ev(self, e):
        mask = (1 << e.bits) - 1
        if isinstance(e, Const):
            return e.value & mask
        if isinstance(e, StackBaseOffset):
            return (BASE + e.offset) & mask
        if isinstance(e, Register):
            return self.regs.get(e.reg_offset, 0x1000 + e.reg_offset) & mask
        if isinstance(e, Tmp):
            return self.tmps.get(e.tmp_idx, 0) & mask
        if isinstance(e, Load):
            return self.rd(self.ev(e.addr), e.size)
        if isinstance(e, Convert):
            return self.ev(e.operand) & mask
        if isinstance(e, BinaryOp):
            x, y = self.ev(e.operands[0]), self.ev(e.operands[1])
            return {"Add": x + y, "Sub": x - y, "And": x & y, "Or": x | y, "Xor": x ^ y}[e.op] & mask
        raise AssertionError("interpreter: " + type(e).__name__)

    def static_bytes(self):
        return tuple(self.rd(a, 16) for a in (G,))

    def run(self, stmt):
        if isinstance(stmt, Store):
            value = self.ev(stmt.data)
            if stmt.guard is None or self.ev(stmt.guard) & 1:
                self.wr(self.ev(stmt.addr), stmt.size, value)
        elif isinstance(stmt, Assignment):
            value = self.ev(stmt.src)
            if isinstance(stmt.dst, Tmp):
                self.tmps[stmt.dst.tmp_idx] = value
            else:
                self.regs[stmt.dst.reg_offset] = value
        elif isinstance(stmt, Call):
            self.ncalls += 1
            self.trace.append(("call", tuple(self.ev(a) for a in stmt.args), self.static_bytes()))
            self.wr(G, 8, (self.ncalls * 0x1234567 + self.seed) & M64)       # the callee writes globals
            self.wr(G + 8, 8, (self.ncalls * 0x89ABCDEF + self.seed) & M64)
        elif isinstance(stmt, Return):
            self.trace.append(("return", tuple(self.ev(e) for e in stmt.ret_exprs)))
        else:
            raise AssertionError("interpreter: " + type(stmt).__name__)

    def final(self):
        return (self.static_bytes(), tuple(self.rd(BASE + o, 4) for o in SLOTS),
                tuple(sorted(self.regs.items())), tuple(sorted(self.tmps.items())))


class _Gen:
    def __init__(self, rng):
        self.r = rng

    def expr(self, bits, depth=0):
        r = self.r
        k = r.randrange(11 if depth < 2 else 6)
        size = bits // 8
        if k == 0:
            return c(r.choice([0, 1, 5, 0xFFFFFFFF]) & ((1 << bits) - 1), bits)
        if k in (1, 2):
            return ld(r.choice([a for a in STATICS if size == 4 or a != G + 8] if size == 4 else [G, G + 8]), size)
        if k == 3:
            return sld(r.choice(SLOTS) if size == 4 else -0x20, size)
        if k == 4:
            e = r.choice([reg(RAX), reg(RBX), Tmp(i(), None, r.randrange(2), 64)])
            return e if bits == 64 else Convert(i(), 64, 32, False, e)
        if k == 5:
            return Load(i(), reg(RBX), size, "Iend_LE")
        op = r.choice(["Add", "Sub", "And", "Or", "Xor"])
        return BinaryOp(i(), op, [self.expr(bits, depth + 1), self.expr(bits, depth + 1)], False, bits=bits)

    def stmt(self):
        r = self.r
        k = r.randrange(20)
        size = r.choice([4, 8])
        if k < 9:
            return st(r.choice(STATICS) if size == 4 else r.choice([G, G + 8]), self.expr(size * 8), size)
        if k < 12:
            return sst(r.choice(SLOTS) if size == 4 else -0x20, self.expr(size * 8), size)
        if k == 12:
            return Assignment(i(), reg(r.choice([RAX, RBX])), self.expr(64))
        if k == 13:
            return Assignment(i(), reg(RBX), c(r.choice(STATICS)))     # a pointer to static memory
        if k in (14, 15):
            return Assignment(i(), Tmp(i(), None, r.randrange(2), 64), self.expr(64))
        if k == 16:
            return Store(i(), reg(RBX), self.expr(size * 8), size, "Iend_LE")
        if k == 17:
            return call(*[self.expr(64) for _ in range(r.randrange(3))])
        if k == 18:
            return st(r.choice([G, G + 8]), self.expr(64), 8, guard=Tmp(i(), None, r.randrange(2), 1))
        return st(r.choice([G, G + 8]), self.expr(64), 8)

    def block(self):
        return [self.stmt() for _ in range(self.r.randrange(3, 14))] + [Return(i(), [self.expr(64)])]


def _execute(stmts, seed):
    m = _Machine(seed)
    for stmt in stmts:
        m.run(stmt)
    return m.trace, m.final()


def _run_fuzz(seed, programs):
    gen = _Gen(random.Random(seed))
    rewritten = dropped = 0
    for n in range(programs):
        stmts = gen.block()
        out = forward_static_stores(stmts)
        if out is None:
            continue
        rewritten += 1
        dropped += len(stmts) - len(out)
        for s in (1, 2, 3):
            want, got = _execute(stmts, s), _execute(out, s)
            if want != got:
                raise AssertionError("\n".join(
                    ["program %d of seed %d, machine seed %d" % (n, seed, s), "--- before"]
                    + ["    " + str(x) for x in stmts] + ["--- after"] + ["    " + str(x) for x in out]
                    + ["expected %r" % (want,), "got      %r" % (got,)]))
    return rewritten, dropped


def test_differential_fuzz():
    programs = int(os.environ.get("STATIC_FWD_FUZZ_PROGRAMS", "3000"))
    seed = int(os.environ.get("STATIC_FWD_FUZZ_SEED", "5"))
    rewritten, dropped = _run_fuzz(seed, programs)
    print("    fuzz: %d programs, %d rewritten, %d stores dropped" % (programs, rewritten, dropped))
    assert rewritten > programs // 5, "the fuzzer no longer exercises the pass"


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
