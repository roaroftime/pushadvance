"""
Static slots a function uses as its own variables are moved to the stack (static_slot_promotion.py).

samples/newstar_infect_themida: Themida's VM registers live at fixed addresses, and the handle the program keeps in
a register across its loop came out as ``g_5851ea = v4; ... FindNextFileW(g_5851ea, &v0)``.

Besides the cases below there is a differential check: random functions are run before and after the pass with
random contents in static memory and on the stack, and every call must be given the same arguments.
"""
import random
import sys

import networkx

from ailment import Block
from ailment.expression import BinaryOp, Const, Convert, DirtyExpression, ITE, Load, Register, StackBaseOffset, \
    VEXCCallExpression
from ailment.statement import Assignment, Call, ConditionalJump, Jump, Return, Store
from angr.analyses.decompiler import static_slot_promotion as mod
from angr.analyses.decompiler.static_slot_promotion import promote_static_slots

G = 0x5851ea
H = 0x5851f2


def c(v, bits=32):
    return Const(None, None, v, bits)


def reg(off, bits=32):
    return Register(None, None, off, bits)


def ld(addr, size=4):
    return Load(None, c(addr) if isinstance(addr, int) else addr, size, "Iend_LE")


def st(addr, data, size=4, guard=None):
    return Store(None, c(addr) if isinstance(addr, int) else addr, data, size, "Iend_LE", guard=guard)


def sb(off):
    return StackBaseOffset(None, 32, off)


def call(*args):
    return Call(None, c(0x401000), calling_convention=object(), args=list(args))


def graph(blocks, edges):
    g = networkx.DiGraph()
    nodes = {name: Block(0x1000 + 0x10 * n, 1, statements=list(stmts)) for n, (name, stmts) in enumerate(blocks)}
    for node in nodes.values():
        g.add_node(node)
    for a, b in edges:
        g.add_edge(nodes[a], nodes[b])
    return g, nodes


def test_a_value_carried_from_one_block_to_another():
    g, n = graph([("a", [st(sb(-0x10), reg(8)), st(G, reg(8))]),
                  ("b", [call(ld(G), sb(-0x35c))]),
                  ("c", [Return(None, [])])],
                 [("a", "b"), ("b", "b"), ("b", "c")])
    moved = promote_static_slots(g)
    assert set(moved) == {G} and moved[G][0] == 4
    off = moved[G][1]
    assert off < -0x35c - 0x800 and off % 16 == 0
    store = n["a"].statements[1]
    assert isinstance(store.addr, StackBaseOffset) and store.addr.offset == off and store.data.likes(reg(8))
    arg = n["b"].statements[0].args[0]
    assert isinstance(arg, Load) and isinstance(arg.addr, StackBaseOffset) and arg.addr.offset == off and arg.size == 4
    # nothing left to do the second time
    assert promote_static_slots(g) == {}


def test_read_before_it_is_written_stays():
    """Whatever is there when the function starts is not the function's: a real global, or context set up before."""
    g, n = graph([("a", [call(ld(G)), st(G, reg(8)), st(H, reg(8))]),
                  ("b", [call(ld(G), ld(H))])],
                 [("a", "b")])
    moved = promote_static_slots(g)
    assert set(moved) == {H}
    assert isinstance(n["a"].statements[1].addr, Const)
    assert isinstance(n["b"].statements[0].args[0].addr, Const)
    assert isinstance(n["b"].statements[0].args[1].addr, StackBaseOffset)


def test_written_on_one_path_only_stays():
    g, _ = graph([("a", [ConditionalJump(None, reg(8), c(1), c(2))]),
                  ("b", [st(G, c(7)), st(H, c(5))]),
                  ("c", [st(H, c(2))]),
                  ("d", [call(ld(G), ld(H))])],
                 [("a", "b"), ("a", "c"), ("b", "d"), ("c", "d")])
    assert set(promote_static_slots(g)) == {H}


def test_a_statement_reads_before_it_writes():
    g, _ = graph([("a", [st(G, BinaryOp(None, "Add", [ld(G), c(1)], False, bits=32)), call(ld(G))])], [])
    assert promote_static_slots(g) == {}
    g, _ = graph([("a", [st(G, c(6))]),
                  ("b", [st(G, BinaryOp(None, "Add", [ld(G), c(1)], False, bits=32)), call(ld(G))])],
                 [("a", "b"), ("b", "b")])
    assert set(promote_static_slots(g)) == {G}


def test_an_address_that_is_a_value_stays():
    g, _ = graph([("a", [st(G, c(7)), st(H, c(2)), call(c(G)), call(ld(G), ld(H))])], [])
    assert set(promote_static_slots(g)) == {H}
    # also an address inside the slot
    g, _ = graph([("a", [st(G, c(7)), Assignment(None, reg(8), c(G + 2)), call(ld(G))])], [])
    assert promote_static_slots(g) == {}


def test_only_slots_that_are_always_accessed_whole():
    g, _ = graph([("a", [st(G, c(7)), st(H, c(2)), call(ld(G), ld(G, 2), ld(H))])], [])
    assert set(promote_static_slots(g)) == {H}
    g, _ = graph([("a", [st(G, c(7)), st(G + 2, c(2)), st(H, c(2)), call(ld(G), ld(G + 2), ld(H))])], [])
    assert set(promote_static_slots(g)) == {H}
    # a store that happens or not is not a write that can be counted on, and is left alone
    g, _ = graph([("a", [st(G, c(7), guard=reg(8, 1)), st(G, c(7)), st(H, c(2)), call(ld(G), ld(H))])], [])
    assert set(promote_static_slots(g)) == {H}
    # too large to be a register
    g, _ = graph([("a", [st(G, c(7), size=64), call(ld(G, 64))])], [])
    assert promote_static_slots(g) == {}


def test_a_flag_the_front_end_made_stays():
    """
    ``g = 0; if (c) g = 1; if (g == 0)`` is folded back into one condition by a pass that looks for the flag at its
    static address (Clinic.remove_redundant_conditional_check).
    """
    g, n = graph([("a", [st(G, c(0, 8), size=1), st(H, reg(8)), ConditionalJump(None, reg(12), c(1), c(2))]),
                  ("b", [st(G, c(1, 8), size=1)]),
                  ("c", [ConditionalJump(None, BinaryOp(None, "CmpEQ", [ld(G, 1), c(0, 8)], False, bits=1), c(3), c(4))]),
                  ("d", [call(ld(H))])],
                 [("a", "b"), ("a", "c"), ("b", "c"), ("c", "d")])
    report = {}
    assert set(promote_static_slots(g, report)) == {H}
    assert report == {(G, 1): "only ever set to 0 or 1"}
    assert isinstance(n["b"].statements[0].addr, Const)
    # a slot that also gets something else is a variable
    g, _ = graph([("a", [st(G, c(0)), st(G, reg(8)), call(ld(G))])], [])
    assert set(promote_static_slots(g)) == {G}


def test_every_place_a_load_can_hide():
    flags = DirtyExpression(None, VEXCCallExpression(None, "x86g_calculate_eflags_all",
                                                     (c(3), ld(G), c(8), c(0)), bits=32), bits=32)
    stmts = [
        st(G, c(7)),
        st(H, c(9)),
        st(sb(-0x20), BinaryOp(None, "Or", [flags, c(0x202)], False, bits=32)),
        Assignment(None, reg(8), ITE(None, ld(G), Convert(None, 32, 32, False, ld(H)), c(0), bits=32)),
        Assignment(None, reg(12), call(ld(G))),
        st(ld(H), ld(G)),                                   # a store through a pointer kept in a slot
        st(H, ld(G)),
        ConditionalJump(None, BinaryOp(None, "CmpEQ", [ld(G), c(0)], False, bits=1), c(1), c(2)),
    ]
    g, n = graph([("a", stmts), ("b", [Return(None, [ld(H)])])], [("a", "b")])
    moved = promote_static_slots(g)
    assert set(moved) == {G, H}
    text = "\n".join(str(s) for b in n.values() for s in b.statements)
    assert "%#x" % G not in text and "%#x" % H not in text, text
    assert text.count("stack_base%d" % moved[G][1]) == 7 and text.count("stack_base%d" % moved[H][1]) == 5, text


def test_slots_lie_below_the_frame_and_apart():
    g, _ = graph([("a", [st(sb(-0x2f0), c(0)), st(G, c(7)), st(H, c(2), size=8), st(0x585210, c(3), size=1),
                         call(ld(G), ld(H, 8), ld(0x585210, 1))])], [])
    moved = promote_static_slots(g)
    offs = sorted(off for _, off in moved.values())
    assert len(offs) == 3 and offs[-1] <= -0x2f0 - 0x1000
    assert all(b - a >= 16 for a, b in zip(offs, offs[1:]))
    # the same function gives the same slots
    g2, _ = graph([("a", [st(sb(-0x2f0), c(0)), st(G, c(7)), st(H, c(2), size=8), st(0x585210, c(3), size=1),
                          call(ld(G), ld(H, 8), ld(0x585210, 1))])], [])
    assert promote_static_slots(g2) == moved


#
# differential check
#

STATICS = [0x585100 + 4 * i for i in range(6)]
REGS = [8, 12, 16]


def _rand_expr(rng, depth=0):
    k = rng.randrange(7 if depth < 2 else 4)
    if k == 0:
        return c(rng.randrange(1 << 16))
    if k == 1:
        return reg(rng.choice(REGS))
    if k == 2:
        return ld(rng.choice(STATICS))
    if k == 3:
        return ld(sb(-4 * rng.randrange(1, 5)))
    if k == 4:
        return BinaryOp(None, rng.choice(["Add", "Xor", "Sub"]), [_rand_expr(rng, depth + 1), _rand_expr(rng, depth + 1)],
                        False, bits=32)
    if k == 5:
        return ITE(None, _rand_expr(rng, depth + 1), _rand_expr(rng, depth + 1), _rand_expr(rng, depth + 1), bits=32)
    # the address of a static slot as a value, or a partial read: things that must keep a slot where it is
    if rng.randrange(6) == 0:
        return c(rng.choice(STATICS))
    if rng.randrange(6) == 0:
        return ld(rng.choice(STATICS), 2)
    return ld(rng.choice(STATICS))


def _rand_stmt(rng):
    k = rng.randrange(10)
    if k < 4:
        guard = reg(rng.choice(REGS)) if rng.randrange(12) == 0 else None
        return st(rng.choice(STATICS), _rand_expr(rng), guard=guard)
    if k < 5:
        return st(sb(-4 * rng.randrange(1, 5)), _rand_expr(rng))
    if k < 7:
        return Assignment(None, reg(rng.choice(REGS)), _rand_expr(rng))
    if k < 9:
        return call(_rand_expr(rng), _rand_expr(rng))
    return st(ld(rng.choice(STATICS)), _rand_expr(rng))  # through a pointer: lands somewhere else


def _rand_function(rng):
    nblocks = rng.randrange(2, 7)
    blocks = []
    edges = []
    for n in range(nblocks):
        stmts = [_rand_stmt(rng) for _ in range(rng.randrange(1, 6))]
        if n == 0 and rng.randrange(3):
            # most functions set a few slots up first, as a VM entry does
            stmts = [st(a, _rand_expr(rng, 2)) for a in rng.sample(STATICS, rng.randrange(1, 5))] + stmts
        succs = [m for m in range(n + 1, nblocks)]
        if not succs:
            stmts.append(Return(None, [_rand_expr(rng)]))
        elif len(succs) > 1 and rng.randrange(2):
            a, b = rng.sample(succs, 2)
            stmts.append(ConditionalJump(None, _rand_expr(rng), c(a), c(b)))
            edges += [(n, a), (n, b)]
        else:
            a = rng.choice(succs)
            stmts.append(Jump(None, c(a)))
            edges.append((n, a))
        blocks.append((n, stmts))
    return blocks, edges


class _Machine:
    def __init__(self, rng):
        self.regs = {r: rng.randrange(1 << 32) for r in REGS}
        self.mem = {}
        self.rng_seed = rng.randrange(1 << 30)
        self.calls = []

    def _byte(self, kind, addr):
        key = (kind, addr)
        if key not in self.mem:
            # what was there before: differs between the stack and static memory
            self.mem[key] = random.Random(hash((self.rng_seed, kind, addr))).randrange(256)
        return self.mem[key]

    def _where(self, addr):
        if isinstance(addr, StackBaseOffset):
            return "stack", addr.offset
        return "mem", self.ev(addr)

    def load(self, addr, size):
        kind, base = self._where(addr)
        return sum(self._byte(kind, base + i) << (8 * i) for i in range(size))

    def store(self, addr, value, size):
        kind, base = self._where(addr)
        for i in range(size):
            self.mem[(kind, base + i)] = (value >> (8 * i)) & 0xff

    def ev(self, e):
        if isinstance(e, Const):
            return e.value
        if isinstance(e, Register):
            return self.regs[e.reg_offset]
        if isinstance(e, StackBaseOffset):
            return (0x7ff00000 + e.offset) & 0xffffffff
        if isinstance(e, Load):
            return self.load(e.addr, e.size)
        if isinstance(e, BinaryOp):
            a, b = self.ev(e.operands[0]), self.ev(e.operands[1])
            return {"Add": a + b, "Sub": a - b, "Xor": a ^ b}[e.op] & 0xffffffff
        if isinstance(e, ITE):
            return self.ev(e.iftrue) if self.ev(e.cond) & 1 else self.ev(e.iffalse)
        raise NotImplementedError(type(e))

    def run(self, blocks):
        n = 0
        for _ in range(100):
            for stmt in blocks[n].statements:
                if isinstance(stmt, Store):
                    if stmt.guard is None or self.ev(stmt.guard) & 1:
                        self.store(stmt.addr, self.ev(stmt.data), stmt.size)
                elif isinstance(stmt, Assignment):
                    self.regs[stmt.dst.reg_offset] = self.ev(stmt.src)
                elif isinstance(stmt, Call):
                    self.calls.append(tuple(self.ev(a) for a in stmt.args))
                elif isinstance(stmt, ConditionalJump):
                    n = stmt.true_target.value if self.ev(stmt.condition) & 1 else stmt.false_target.value
                    break
                elif isinstance(stmt, Jump):
                    n = stmt.target.value
                    break
                elif isinstance(stmt, Return):
                    self.calls.append(("return", self.ev(stmt.ret_exprs[0])))
                    return self.calls
        raise AssertionError("did not return")


def _differential(seed, programs, runs=4):
    rng = random.Random(seed)
    moved_total = 0
    for _ in range(programs):
        blocks, edges = _rand_function(rng)
        before, nodes_before = graph(blocks, edges)
        after, nodes_after = graph(blocks, edges)
        moved = promote_static_slots(after)
        moved_total += len(moved)
        for _ in range(runs):
            state = rng.getstate()
            want = _Machine(rng).run(nodes_before)
            rng.setstate(state)
            got = _Machine(rng).run(nodes_after)
            if want != got:
                text = "\n".join("block %s:\n  " % n + "\n  ".join(str(s) for s in b.statements)
                                 for n, b in nodes_before.items())
                raise AssertionError("moved %s\n%s\nwant %s\ngot  %s" % (
                    {hex(a): v for a, v in moved.items()}, text, want, got))
    return moved_total


def test_differential():
    moved = _differential(20261225, 1500)
    assert moved > 300, moved


def test_the_differential_check_finds_planted_bugs():
    """Each rule of the pass removed in turn: the check has to notice."""
    def without_order(graph_, uses, slots):  # pylint:disable=unused-argument
        return set(slots)

    def no_values(uses):
        for u in uses.values():
            u.values = set()
        return real_candidates(uses)

    def partial_ok(uses):
        for u in uses.values():
            u.loads = [(a, 4, p) for a, s, p in u.loads]
        return real_candidates(uses)

    def guards_count(uses):
        for u in uses.values():
            if u.store is not None:
                u.store = (u.store[0], u.store[1], True)
        return real_candidates(uses)

    real_candidates = mod._candidates
    real_order = mod._written_before_read
    planted = [("_written_before_read", without_order), ("_candidates", no_values), ("_candidates", partial_ok),
               ("_candidates", guards_count)]
    try:
        for name, bug in planted:
            setattr(mod, name, bug)
            try:
                _differential(7, 1500)
            except AssertionError:
                pass
            else:
                raise AssertionError("planted bug in %s (%s) was not noticed" % (name, bug.__name__))
            finally:
                mod._candidates = real_candidates
                mod._written_before_read = real_order
    finally:
        mod._candidates = real_candidates
        mod._written_before_read = real_order


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS " + fn.__name__)
        except AssertionError as e:
            failed += 1
            print("FAIL " + fn.__name__ + "  " + str(e)[:1500])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
