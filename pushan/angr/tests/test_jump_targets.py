"""Jump targets are made to agree with the edges of the graph, so that the structurer can find loop exits."""
import networkx

from ailment import Block
from ailment.expression import Const, Register, BinaryOp
from ailment.statement import Jump, ConditionalJump, Assignment, Return
from angr.analyses.decompiler.jump_targets import retarget_jumps_to_successors


def c(v, bits=64):
    return Const(None, None, v, bits)


def reg(off=16, bits=64):
    return Register(None, None, off, bits)


def block(addr, *stmts, idx=None):
    return Block(addr, 1, statements=list(stmts), idx=idx)


def cond():
    return BinaryOp(None, "CmpEQ", [reg(), c(0)], False, bits=1)


def test_stale_goto_is_pointed_at_the_only_successor():
    a = block(0x1000, Assignment(None, reg(), c(1)), Jump(7, c(0x140001274), ins_addr=0x1234))
    b = block(0x9000, Return(None, []))
    g = networkx.DiGraph()
    g.add_edge(a, b)
    old = a.statements[-1]
    assert retarget_jumps_to_successors(g) == 1
    new = a.statements[-1]
    assert isinstance(new, Jump) and new.target.value == 0x9000 and new.target.bits == 64
    assert new.idx == 7 and new.ins_addr == 0x1234
    assert old.target.value == 0x140001274, "the old statement object must not be mutated"
    assert len(a.statements) == 2
    assert retarget_jumps_to_successors(g) == 0


def test_idx_of_the_successor_is_recorded():
    a = block(0x1000, Jump(None, c(0x9000)))
    b = block(0x9000, Return(None, []), idx=3)
    g = networkx.DiGraph()
    g.add_edge(a, b)
    assert retarget_jumps_to_successors(g) == 1
    assert a.statements[-1].target.value == 0x9000 and a.statements[-1].target_idx == 3


def test_correct_jumps_and_other_endings_are_left_alone():
    a = block(0x1000, Jump(None, c(0x2000)))
    b = block(0x2000, Assignment(None, reg(), c(1)))                 # falls through
    d = block(0x3000, Jump(None, reg()))                              # computed jump
    e = block(0x4000, Return(None, []))
    g = networkx.DiGraph()
    g.add_edge(a, b)
    g.add_edge(b, d)
    g.add_edge(d, e)
    before = [list(n.statements) for n in (a, b, d, e)]
    assert retarget_jumps_to_successors(g) == 0
    assert before == [list(n.statements) for n in (a, b, d, e)]


def test_goto_with_two_successors_or_none_is_left_alone():
    a = block(0x1000, Jump(None, c(0x7777)))
    b, d = block(0x2000, Return(None, [])), block(0x3000, Return(None, []))
    g = networkx.DiGraph()
    g.add_edge(a, b)
    g.add_edge(a, d)
    lonely = block(0x5000, Jump(None, c(0x7777)))
    g.add_node(lonely)
    assert retarget_jumps_to_successors(g) == 0


def test_conditional_jump_with_one_stale_target():
    t, f = block(0x2000, Return(None, [])), block(0x3000, Return(None, []))
    a = block(0x1000, ConditionalJump(None, cond(), c(0x2000), c(0x7777), ins_addr=0x55))
    g = networkx.DiGraph()
    g.add_edge(a, t)
    g.add_edge(a, f)
    assert retarget_jumps_to_successors(g) == 1
    last = a.statements[-1]
    assert last.true_target.value == 0x2000 and last.false_target.value == 0x3000 and last.ins_addr == 0x55

    a2 = block(0x1100, ConditionalJump(None, cond(), c(0x7777), c(0x3000)))
    g2 = networkx.DiGraph()
    g2.add_edge(a2, t)
    g2.add_edge(a2, f)
    assert retarget_jumps_to_successors(g2) == 1
    last = a2.statements[-1]
    assert last.true_target.value == 0x2000 and last.false_target.value == 0x3000


def test_conditional_jump_that_cannot_be_decided_is_left_alone():
    t, f = block(0x2000, Return(None, [])), block(0x3000, Return(None, []))
    for tt, ft in ((0x7777, 0x8888), (0x2000, 0x3000), (0x2000, 0x2000)):
        a = block(0x1000, ConditionalJump(None, cond(), c(tt), c(ft)))
        g = networkx.DiGraph()
        g.add_edge(a, t)
        g.add_edge(a, f)
        assert retarget_jumps_to_successors(g) == 0, (tt, ft)


def test_self_loop():
    a = block(0x1000, Jump(None, c(0x7777)))
    g = networkx.DiGraph()
    g.add_edge(a, a)
    assert retarget_jumps_to_successors(g) == 1
    assert a.statements[-1].target.value == 0x1000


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
