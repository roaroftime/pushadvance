"""A path that ends the function with its own value gets its own return statement."""
import networkx

from ailment import Block
from ailment.expression import BinaryOp, Const, Load, Register
from ailment.statement import Assignment, Call, ConditionalJump, Jump, Label, Return, Store
from angr.analyses.decompiler.return_duplication import duplicate_returns, replace_gotos_to_returns
from angr.analyses.decompiler.structuring.structurer_nodes import SequenceNode, ConditionNode, LoopNode, CodeNode

EAX, RBX = 16, 40
RET = 0x9000


def c(v, bits=32):
    return Const(None, None, v & ((1 << bits) - 1), bits)


def reg(off=EAX, bits=32):
    return Register(None, None, off, bits)


def block(addr, *stmts, idx=None):
    return Block(addr, 1, statements=list(stmts), idx=idx)


def setv(v):
    return Assignment(None, reg(), c(v))


def goto(addr):
    return Jump(None, c(addr, 64))


def cond(true, false, true_idx=None, false_idx=None):
    return ConditionalJump(None, BinaryOp(None, "CmpEQ", [reg(RBX, 64), c(0, 64)], False, bits=1),
                           c(true, 64), c(false, 64), true_target_idx=true_idx, false_target_idx=false_idx)


def ret_block():
    return block(RET, Label(None, "LABEL_9000", ins_addr=RET), Return(7, [reg()], ins_addr=0x1234))


def test_assignment_and_jump_become_a_return_of_the_value():
    a = block(0x1000, Call(None, c(0x401000, 64), args=[]), setv(-1), goto(RET))
    b = block(0x2000, setv(0), goto(RET))
    head = block(0x500, cond(0x1000, 0x2000))
    r = ret_block()
    g = networkx.DiGraph()
    g.add_edges_from([(head, a), (head, b), (a, r), (b, r)])
    assert duplicate_returns(g) == 2
    assert r not in g
    assert [type(s).__name__ for s in a.statements] == ["Call", "Return"]
    ra, rb = a.statements[-1], b.statements[-1]
    assert isinstance(ra.ret_exprs[0], Const) and ra.ret_exprs[0].value == 0xFFFFFFFF
    assert isinstance(rb.ret_exprs[0], Const) and rb.ret_exprs[0].value == 0
    assert ra is not rb and ra.idx == 7 and ra.ins_addr == 0x1234
    assert g.out_degree(a) == 0 and g.out_degree(b) == 0
    assert duplicate_returns(g) == 0


def test_value_computed_from_other_things():
    src = Load(None, reg(RBX, 64), 4, "Iend_LE")
    a = block(0x1000, Assignment(None, reg(), src), goto(RET))
    b = block(0x2000, setv(1), goto(RET))
    r = ret_block()
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (b, r)])
    assert duplicate_returns(g) == 2
    assert len(a.statements) == 1 and a.statements[0].ret_exprs[0] is src
    # the value may be computed from the register itself: ``eax = eax + 1; return eax`` returns eax + 1
    inc = BinaryOp(None, "Add", [reg(), c(1)], False, bits=32)
    a = block(0x1000, Assignment(None, reg(), inc), goto(RET))
    b = block(0x2000, setv(1), goto(RET))
    r = ret_block()
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (b, r)])
    assert duplicate_returns(g) == 2 and a.statements[0].ret_exprs[0] is inc


def test_fallthrough_predecessor():
    a = block(0x1000, setv(1))          # no jump at the end
    b = block(0x2000, setv(2), goto(RET))
    r = ret_block()
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (b, r)])
    assert duplicate_returns(g) == 2
    assert isinstance(a.statements[-1], Return) and a.statements[-1].ret_exprs[0].value == 1


def test_paths_that_do_not_set_the_value_keep_the_shared_return():
    a = block(0x1000, setv(5), Store(None, reg(RBX, 64), c(1), 4, "Iend_LE"), goto(RET))   # set earlier
    b = block(0x2000, Assignment(None, reg(RBX), c(3)), goto(RET))              # another register, same width
    d = block(0x3000, Assignment(None, reg(EAX, 64), c(3, 64)), goto(RET))      # the whole register, not eax
    e = block(0x4000, setv(9), goto(RET))                                       # this one does
    r = ret_block()
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (b, r), (d, r), (e, r)])
    before = {n: list(n.statements) for n in (a, b, d)}
    assert duplicate_returns(g) == 1
    assert before == {n: list(n.statements) for n in (a, b, d)}
    assert sorted(p.addr for p in g.predecessors(r)) == [0x1000, 0x2000, 0x3000]
    assert isinstance(e.statements[-1], Return) and e.statements[-1].ret_exprs[0].value == 9


def test_plain_join_in_front_of_a_common_return_is_left_alone():
    """if (c) A; else B; return 0;  -- nothing to gain from two returns."""
    a = block(0x1000, Call(None, c(0x401000, 64), args=[]), goto(RET))
    b = block(0x2000, Call(None, c(0x402000, 64), args=[]), goto(RET))
    head = block(0x500, cond(0x1000, 0x2000))
    r = block(RET, Return(None, [c(0)]))
    g = networkx.DiGraph()
    g.add_edges_from([(head, a), (head, b), (a, r), (b, r)])
    before = {n: list(n.statements) for n in g.nodes()}
    edges = set(g.edges())
    assert duplicate_returns(g) == 0
    assert before == {n: list(n.statements) for n in g.nodes()} and edges == set(g.edges())
    # the same with the value in a register that both arms leave alone
    a = block(0x1000, Call(None, c(0x401000, 64), args=[]), goto(RET))
    b = block(0x2000, Call(None, c(0x402000, 64), args=[]), goto(RET))
    r = ret_block()
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (b, r)])
    assert duplicate_returns(g) == 0 and r in g


def test_conditional_predecessor_gets_its_own_block_once_the_return_is_split():
    a = block(0x1000, setv(1), cond(RET, 0x2000))
    b = block(0x2000, setv(2), goto(RET))
    r = ret_block()
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (a, b), (b, r)])
    assert duplicate_returns(g) == 2
    assert r not in g
    (clone,) = [n for n in g.successors(a) if n is not b]
    assert clone.addr == RET and clone.idx is not None and clone.idx != r.idx
    assert len(clone.statements) == 1 and isinstance(clone.statements[0], Return)
    jump = a.statements[-1]
    assert jump.true_target.value == RET and jump.true_target_idx == clone.idx and jump.false_target_idx is None
    assert isinstance(a.statements[0], Assignment)          # the value stays an assignment here
    assert isinstance(b.statements[-1], Return)
    # ... but not when no path was given a return of its own
    a = block(0x1000, setv(1), cond(RET, 0x2000))
    b = block(0x2000, Call(None, c(0x401000, 64), args=[]), goto(RET))
    r = ret_block()
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (a, b), (b, r)])
    assert duplicate_returns(g) == 0 and r in g and g.in_degree(r) == 2


def test_left_alone():
    def unchanged(g):
        before = {n: list(n.statements) for n in g.nodes()}
        edges = set(g.edges())
        assert duplicate_returns(g) == 0
        assert before == {n: list(n.statements) for n in g.nodes()} and edges == set(g.edges())

    # one way in
    a, r = block(0x1000, setv(1), goto(RET)), ret_block()
    g = networkx.DiGraph()
    g.add_edge(a, r)
    unchanged(g)
    # the last block does more than return
    a, b = block(0x1000, setv(1), goto(RET)), block(0x2000, setv(2), goto(RET))
    r = block(RET, Call(None, c(0x401000, 64), args=[]), Return(None, [reg()]))
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (b, r)])
    unchanged(g)
    # not the end of the function
    a, b = block(0x1000, setv(1), goto(RET)), block(0x2000, setv(2), goto(RET))
    r, after = ret_block(), block(0xA000, Return(None, []))
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (b, r), (r, after)])
    unchanged(g)
    # a return without a value, or of two
    for exprs in ([], [reg(), reg(RBX)]):
        a, b = block(0x1000, setv(1), goto(RET)), block(0x2000, setv(2), goto(RET))
        r = block(RET, Return(None, exprs))
        g = networkx.DiGraph()
        g.add_edges_from([(a, r), (b, r)])
        unchanged(g)


def test_conditional_jump_whose_arm_cannot_be_told_keeps_its_edge():
    a = block(0x1000, setv(1), cond(0x7777, 0x8888))       # stale targets
    b = block(0x2000, setv(2), goto(RET))
    d = block(0x3000, setv(3), goto(RET))
    other = block(0x8888, Return(None, []))
    r = ret_block()
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (a, other), (b, r), (d, r)])
    assert duplicate_returns(g) == 2
    assert r in g and list(g.predecessors(r)) == [a]
    assert isinstance(b.statements[-1], Return) and isinstance(d.statements[-1], Return)


def test_statements_are_not_mutated():
    a = block(0x1000, setv(1), goto(RET))
    b = block(0x2000, setv(2), goto(RET))
    r = ret_block()
    original = r.statements[-1]
    exprs = list(original.ret_exprs)
    g = networkx.DiGraph()
    g.add_edges_from([(a, r), (b, r)])
    duplicate_returns(g)
    assert original.ret_exprs == exprs and isinstance(original.ret_exprs[0], Register)


# ---------------------------------------------------------------------------------------------------------
# after structuring: a goto to a bare return is a return
# ---------------------------------------------------------------------------------------------------------

def _loop_with_early_exit(target=RET, ret_exprs=()):
    """do { A; if (x) goto RET; B; } while (c);  ...;  RET: return;"""
    bail = block(0x1010, goto(target))
    body = SequenceNode(0x1000, nodes=[
        block(0x1000, Call(None, c(0x401000, 64), args=[])),
        ConditionNode(0x1008, None, BinaryOp(None, "CmpEQ", [reg(RBX, 64), c(0, 64)], False, bits=1), bail),
        CodeNode(block(0x1020, Call(None, c(0x402000, 64), args=[])), None),
    ])
    loop = LoopNode("do-while", BinaryOp(None, "CmpNE", [reg(RBX, 64), c(1, 64)], False, bits=1), body, addr=0x1000)
    last = block(RET, Label(None, "LABEL_9000", ins_addr=RET), Return(7, list(ret_exprs), ins_addr=0x1234))
    seq = SequenceNode(0x1000, nodes=[loop, block(0x3000, Call(None, c(0x403000, 64), args=[])), last])
    return seq, bail, last


def test_goto_to_a_bare_return_becomes_the_return():
    """samples/blaster_vmp: ``if (sock == -1) goto LABEL;`` in a loop, ``LABEL: return;`` at the end."""
    seq, bail, last = _loop_with_early_exit()
    assert replace_gotos_to_returns(seq) == 1
    (only,) = bail.statements
    assert isinstance(only, Return) and only is not last.statements[-1] and only.ret_exprs == []
    assert only.idx == 7 and only.ins_addr == 0x1234
    # nothing jumps to the label any more
    assert [type(x).__name__ for x in last.statements] == ["Return"]
    assert replace_gotos_to_returns(seq) == 0
    # a value is returned the same way
    seq, bail, last = _loop_with_early_exit(ret_exprs=[c(0)])
    assert replace_gotos_to_returns(seq) == 1 and bail.statements[0].ret_exprs[0].value == 0


def test_gotos_elsewhere_stay():
    seq, bail, last = _loop_with_early_exit(target=0x3000)        # to a block that does something
    before = list(bail.statements)
    assert replace_gotos_to_returns(seq) == 0
    assert bail.statements == before and isinstance(last.statements[0], Label)
    seq, bail, last = _loop_with_early_exit(target=0x7777)        # to nowhere in the tree
    assert replace_gotos_to_returns(seq) == 0
    # one goto replaced, another jump to the label remains: the label stays
    seq, bail, last = _loop_with_early_exit()
    seq.nodes.insert(1, block(0x2000, setv(1), cond(RET, 0x3000)))
    assert replace_gotos_to_returns(seq) == 1
    assert isinstance(last.statements[0], Label)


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
