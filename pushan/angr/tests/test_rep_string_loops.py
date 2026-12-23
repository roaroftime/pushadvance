"""rep movs / rep stos loops become memcpy / memset calls.

Every conversion is checked by running the loop and the replacement on a small machine and comparing
memory and registers afterwards.
"""
import random

import networkx

from ailment import Block
from ailment.expression import BinaryOp, Const, Load, Register, StackBaseOffset, Tmp
from ailment.statement import Assignment, Call, ConditionalJump, Jump, Label, Store
from angr.analyses.decompiler.rep_string_loops import convert_rep_loops, absorb_peeled_iterations, INLINED_TAG

RCX, RDI, RSI, RAX, RBX = 24, 72, 64, 16, 40
M64 = (1 << 64) - 1
LOOP, EXIT = 0x1000, 0x2000


def reg(off, bits=64):
    return Register(None, None, off, bits)


def c(v, bits=64):
    return Const(None, None, v & ((1 << bits) - 1), bits)


def add(off, n):
    return Assignment(None, reg(off), BinaryOp(None, "Add", [reg(off), c(n)], False, bits=64))


def sub(off, n):
    return Assignment(None, reg(off), BinaryOp(None, "Sub", [reg(off), c(n)], False, bits=64))


def head(op="CmpEQ", true=EXIT, false=LOOP):
    return ConditionalJump(None, BinaryOp(None, op, [reg(RCX), c(0)], False, bits=1), c(true), c(false),
                           ins_addr=0x140001040)


def store(data, size=1):
    return Store(None, reg(RDI), data, size, "Iend_LE")


def movs(size=1):
    return [head(), sub(RCX, 1), store(Load(None, reg(RSI), size, "Iend_LE"), size), add(RDI, size), add(RSI, size)]


def stos(value, size=1):
    return [head(), sub(RCX, 1), store(value, size), add(RDI, size)]


def graph_of(stmts, self_loop=True):
    loop = Block(LOOP, 1, statements=list(stmts))
    exit_ = Block(EXIT, 1, statements=[Jump(None, c(0x3000))])
    g = networkx.DiGraph()
    if self_loop:
        g.add_edge(loop, loop)
    g.add_edge(loop, exit_)
    return g, loop, exit_


# ---------------------------------------------------------------------------------------------------------
# a machine for the handful of statements involved
# ---------------------------------------------------------------------------------------------------------

class Machine:
    def __init__(self, regs, mem):
        self.regs = dict(regs)
        self.mem = dict(mem)

    def ev(self, e):
        if isinstance(e, Const):
            return e.value
        if isinstance(e, Register):
            return self.regs.get(e.reg_offset, 0) & ((1 << e.bits) - 1)
        if isinstance(e, Load):
            a = self.ev(e.addr)
            return sum(self.mem.get((a + k) & M64, 0xEE) << (8 * k) for k in range(e.size))
        if isinstance(e, BinaryOp):
            x, y = self.ev(e.operands[0]), self.ev(e.operands[1])
            m = (1 << e.bits) - 1
            return {"Add": (x + y) & m, "Sub": (x - y) & m, "Mul": (x * y) & m,
                    "CmpEQ": int(x == y), "CmpNE": int(x != y)}[e.op]
        raise AssertionError(type(e).__name__)

    def run(self, block, limit=10000):
        """Run from the top of `block` until control leaves it; a jump back to it starts it again."""
        for _ in range(limit):
            for stmt in block.statements:
                if isinstance(stmt, Label):
                    continue
                if isinstance(stmt, ConditionalJump):
                    target = stmt.true_target if self.ev(stmt.condition) else stmt.false_target
                    if target.value != block.addr:
                        return target.value
                    continue  # the lifted rep block: the jump "to itself" in front means "go on"
                if isinstance(stmt, Jump):
                    return stmt.target.value
                if isinstance(stmt, Assignment):
                    self.regs[stmt.dst.reg_offset] = self.ev(stmt.src)
                elif isinstance(stmt, Store):
                    a, v = self.ev(stmt.addr), self.ev(stmt.data)
                    for k in range(stmt.size):
                        self.mem[(a + k) & M64] = (v >> (8 * k)) & 0xFF
                elif isinstance(stmt, Call):
                    d, x, n = (self.ev(arg) for arg in stmt.args)
                    assert n < 100000
                    if stmt.target == "memset":
                        for k in range(n):
                            self.mem[(d + k) & M64] = x & 0xFF
                    elif stmt.target == "memcpy":
                        data = [self.mem.get((x + k) & M64, 0xEE) for k in range(n)]
                        for k in range(n):
                            self.mem[(d + k) & M64] = data[k]
                    else:
                        raise AssertionError(stmt.target)
                else:
                    raise AssertionError(type(stmt).__name__)
            # fell off the end: the lifted block goes round again
        raise AssertionError("did not terminate")


def check_equivalent(stmts, regs, mem):
    g, loop, _ = graph_of(stmts)
    before = Machine(regs, mem)
    left = before.run(loop)
    assert convert_rep_loops(g) == 1
    after = Machine(regs, mem)
    assert after.run(loop) == left == EXIT
    assert before.mem == after.mem, (regs, before.mem, after.mem)
    for r in (RCX, RDI, RSI, RAX):
        assert before.regs.get(r, 0) == after.regs.get(r, 0), (r, regs)


# ---------------------------------------------------------------------------------------------------------

def test_rep_movsb_becomes_memcpy():
    g, loop, exit_ = graph_of([Label(None, "LABEL_1000", ins_addr=LOOP)] + movs())
    assert convert_rep_loops(g) == 1
    s = loop.statements
    assert isinstance(s[0], Label)
    call = s[1]
    assert isinstance(call, Call) and call.target == "memcpy" and call.ret_expr is None
    assert call.tags.get(INLINED_TAG) is True and call.ins_addr == 0x140001040
    assert [a.reg_offset for a in call.args] == [RDI, RSI, RCX]
    assert isinstance(s[-1], Jump) and s[-1].target.value == EXIT
    assert s[-2].dst.reg_offset == RCX and s[-2].src.value == 0
    assert not g.has_edge(loop, loop) and g.has_edge(loop, exit_)
    assert convert_rep_loops(g) == 0


def test_rep_stosb_becomes_memset():
    g, loop, _ = graph_of(stos(c(0, 8)))
    assert convert_rep_loops(g) == 1
    call = loop.statements[0]
    assert call.target == "memset" and call.args[0].reg_offset == RDI
    assert isinstance(call.args[1], Const) and call.args[1].value == 0 and call.args[2].reg_offset == RCX
    # fill value in a byte register
    g, loop, _ = graph_of(stos(reg(RAX, 8)))
    assert convert_rep_loops(g) == 1
    assert loop.statements[0].args[1].reg_offset == RAX and loop.statements[0].args[1].bits == 8


def test_wide_elements_scale_the_count():
    g, loop, _ = graph_of(movs(8))
    assert convert_rep_loops(g) == 1
    n = loop.statements[0].args[2]
    assert n.op == "Mul" and n.operands[0].reg_offset == RCX and n.operands[1].value == 8
    g, loop, _ = graph_of(stos(c(0, 64), 8))
    assert convert_rep_loops(g) == 1 and loop.statements[0].target == "memset"
    g, loop, _ = graph_of(stos(c(0xCCCCCCCC, 32), 4))
    assert convert_rep_loops(g) == 1 and loop.statements[0].args[1].value == 0xCC


def test_same_behaviour_as_the_loop():
    rng = random.Random(7)
    for _ in range(300):
        size = rng.choice([1, 1, 2, 4, 8])
        n = rng.randrange(0, 7)
        d, s = 0x7000 + rng.randrange(64), 0x9000 + rng.randrange(64)
        mem = {0x9000 + k: rng.randrange(256) for k in range(140)}
        mem.update({0x7000 + k: rng.randrange(256) for k in range(140)})
        regs = {RCX: n, RDI: d, RSI: s, RAX: rng.getrandbits(64)}
        kind = rng.randrange(3)
        if kind == 0:
            stmts = movs(size)
        elif kind == 1:
            stmts = stos(c(rng.randrange(256) * int("01" * size, 16), size * 8), size)
        else:
            stmts = stos(reg(RAX, 8), 1)
        if rng.random() < 0.5:
            # the other spelling of the test, and the statements in another legal order
            stmts[0] = head("CmpNE", true=LOOP, false=EXIT)
            body = stmts[1:]
            dec, rest = body[0], body[1:]
            rest.insert(rng.randrange(len(rest) + 1), dec)
            stmts = [stmts[0]] + rest
        check_equivalent(stmts, regs, mem)


def test_left_alone():
    def untouched(stmts, **kw):
        g, loop, _ = graph_of(stmts, **kw)
        before = list(loop.statements)
        assert convert_rep_loops(g) == 0
        assert loop.statements == before

    untouched(movs(), self_loop=False)                                            # not a loop
    untouched([head(), sub(RCX, 1), store(Load(None, reg(RSI), 1, "Iend_LE")), sub(RDI, 1), sub(RSI, 1)])  # backwards
    untouched([head(), sub(RCX, 1), store(c(0, 8)), sub(RDI, 1)])                 # backwards fill
    untouched([head(), sub(RCX, 1), store(c(0x12345678, 32), 4), add(RDI, 4)])    # not one byte repeated
    untouched([head(), sub(RCX, 1), store(reg(RAX, 32), 4), add(RDI, 4)])         # wide register value
    untouched([head(), sub(RCX, 2), store(c(0, 8)), add(RDI, 1)])                 # not a count
    untouched([head(), sub(RCX, 1), store(c(0, 8)), add(RDI, 2)])                 # stride is not the size
    untouched([head(), sub(RCX, 1), add(RDI, 1), store(c(0, 8))])                 # pointer moves before the store
    untouched([head(), sub(RCX, 1), store(c(0, 8)), add(RDI, 1), add(RBX, 1)])    # something else changes
    untouched([head(), sub(RCX, 1), store(c(0, 8)), store(c(0, 8)), add(RDI, 1)])
    untouched([head(), sub(RCX, 1), store(reg(RCX, 8)), add(RDI, 1)])             # stores the counter
    untouched([head(), sub(RCX, 1), Store(None, reg(RCX), c(0, 8), 1, "Iend_LE"), add(RDI, 1)])
    untouched([head(), sub(RCX, 1), store(Load(None, reg(RDI), 1, "Iend_LE")), add(RDI, 1)])  # reads what it writes
    untouched([head(), sub(RCX, 1), store(Load(None, reg(RSI), 1, "Iend_LE")), add(RDI, 1)])  # source does not move
    untouched([head(true=LOOP, false=EXIT), sub(RCX, 1), store(c(0, 8)), add(RDI, 1)])       # runs while zero
    untouched([head(true=0x7777, false=0x8888), sub(RCX, 1), store(c(0, 8)), add(RDI, 1)])   # targets say nothing
    untouched([sub(RCX, 1), store(c(0, 8)), add(RDI, 1), head("CmpNE", true=LOOP, false=EXIT)])  # test at the end
    tmp = Tmp(None, None, 3, 64)
    untouched([head(), Assignment(None, tmp, reg(RCX)), sub(RCX, 1), store(c(0, 8)), add(RDI, 1)])
    guarded = Store(None, reg(RDI), c(0, 8), 1, "Iend_LE", guard=reg(RAX, 1))
    untouched([head(), sub(RCX, 1), guarded, add(RDI, 1)])
    cond32 = ConditionalJump(None, BinaryOp(None, "CmpEQ", [reg(RCX, 32), c(0, 32)], False, bits=1), c(EXIT), c(LOOP))
    untouched([cond32, sub(RCX, 1), store(c(0, 8)), add(RDI, 1)])                 # counter of another width


# ---------------------------------------------------------------------------------------------------------
# the first iteration, executed by the front end, goes back into the call
# ---------------------------------------------------------------------------------------------------------

class _Loader:
    """Stands in for project.loader: read-only bytes at 0x14000e310."""

    DATA = b"NOTEPAD.EXE\x00"
    BASE = 0x14000E310

    class _Sec:
        is_writable = False

    class _WSec:
        is_writable = True

    def __init__(self, writable=False):
        self.memory = self
        self._writable = writable

    def find_section_containing(self, addr):
        if self.BASE <= addr < self.BASE + len(self.DATA):
            return self._WSec() if self._writable else self._Sec()
        return None

    def find_segment_containing(self, addr):
        return None

    def load(self, addr, size):
        off = addr - self.BASE
        if off < 0 or off + size > len(self.DATA):
            raise KeyError(addr)
        return self.DATA[off:off + size]


class _Project:
    def __init__(self, writable=False):
        self.loader = _Loader(writable)


def sb(off):
    return StackBaseOffset(None, 64, off)


def inlined(name, *args):
    return Call(None, name, args=list(args), **{INLINED_TAG: True})


def sstore(off, value, size=1):
    return Store(None, sb(off), c(value, size * 8), size, "Iend_LE")


def one_block(*stmts):
    b = Block(0x1000, 1, statements=list(stmts))
    g = networkx.DiGraph()
    g.add_node(b)
    return g, b


def test_peeled_first_iteration_of_a_copy():
    g, b = one_block(sstore(-312, 0x4E), inlined("memcpy", sb(-311), c(0x14000E311), c(11)),
                     sstore(-300, 0), inlined("memset", sb(-299), c(0, 32), c(247)), Jump(None, c(0x2000)))
    assert absorb_peeled_iterations(g, _Project()) == 2
    cpy, mset, jmp = b.statements
    assert cpy.target == "memcpy" and cpy.args[0].offset == -312 and cpy.args[1].value == 0x14000E310
    assert cpy.args[2].value == 12 and cpy.tags.get(INLINED_TAG)
    assert mset.target == "memset" and mset.args[0].offset == -300 and mset.args[2].value == 248
    assert isinstance(jmp, Jump)
    assert absorb_peeled_iterations(g, _Project()) == 0


def test_peeled_iteration_across_blocks_and_register_setup():
    a = Block(0x1000, 1, statements=[sstore(-312, 0x4E), Assignment(None, reg(RCX), c(11)),
                                     Assignment(None, reg(RDI), sb(-311)), Jump(None, c(0x2000))])
    b = Block(0x2000, 1, statements=[Label(None, "L", ins_addr=0x2000),
                                     inlined("memcpy", sb(-311), c(0x14000E311), c(11)), Jump(None, c(0x3000))])
    g = networkx.DiGraph()
    g.add_edge(a, b)
    assert absorb_peeled_iterations(g, _Project()) == 1
    assert [type(s).__name__ for s in a.statements] == ["Assignment", "Assignment", "Jump"]
    assert b.statements[1].args[0].offset == -312 and b.statements[1].args[2].value == 12
    # a wider element: four bytes below the destination, same four bytes below the source
    g, b = one_block(sstore(-316, int.from_bytes(b"NOTE", "little"), 4),
                     inlined("memcpy", sb(-312), c(0x14000E314), c(8)))
    assert absorb_peeled_iterations(g, _Project()) == 1 and b.statements[0].args[2].value == 12


def test_stores_that_are_not_an_iteration_stay():
    def stays(*stmts, project=None, graph=None):
        g, b = graph or one_block(*stmts)
        before = [list(n.statements) for n in g.nodes()]
        assert absorb_peeled_iterations(g, project or _Project()) == 0
        assert before == [list(n.statements) for n in g.nodes()]

    cpy = lambda: inlined("memcpy", sb(-311), c(0x14000E311), c(11))
    stays(sstore(-312, 0x4F), cpy())                                   # not the byte in front of the source
    stays(sstore(-313, 0x4E), cpy())                                   # not the slot in front of the destination
    stays(sstore(-310, 0x4E), cpy())
    stays(sstore(-312, 0x4E), cpy(), project=_Project(writable=True))  # the source can change at run time
    stays(sstore(-312, 0x4E), inlined("memcpy", sb(-311), reg(RSI), c(11)))        # source not a constant
    stays(sstore(-312, 0x4E), inlined("memcpy", sb(-311), c(0x14000E311), reg(RCX)))
    stays(sstore(-312, 0x4E), Call(None, "memcpy", args=[sb(-311), c(0x14000E311), c(11)]))  # a real call
    stays(sstore(-300, 1), inlined("memset", sb(-299), c(0, 32), c(247)))            # another value
    stays(Store(None, sb(-300), reg(RAX, 8), 1, "Iend_LE"), inlined("memset", sb(-299), c(0, 32), c(247)))
    # something that may read the slot stands between the store and the call
    load = Assignment(None, reg(RAX), Load(None, sb(-312), 8, "Iend_LE"))
    stays(sstore(-312, 0x4E), load, cpy())
    stays(sstore(-312, 0x4E), Call(None, c(0x401000), args=[]), cpy())
    # the block with the call can be entered from somewhere else, or the store's block leaves elsewhere too
    for extra_in, extra_out in ((True, False), (False, True)):
        a = Block(0x1000, 1, statements=[sstore(-312, 0x4E), Jump(None, c(0x2000))])
        b = Block(0x2000, 1, statements=[cpy(), Jump(None, c(0x3000))])
        o = Block(0x5000, 1, statements=[Jump(None, c(0x2000))])
        g = networkx.DiGraph()
        g.add_edge(a, b)
        if extra_in:
            g.add_edge(o, b)
        if extra_out:
            g.add_edge(a, o)
        stays(graph=(g, b))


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
            print("FAIL " + fn.__name__ + "  " + str(e)[:1500])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
