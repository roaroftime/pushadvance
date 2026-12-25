"""
Definitions that are used only to compute one another (AILSimplifier._dead_definition_cycles).

Themida keeps a running value in its context and folds something into it after every handler:

    g = g + junk0;  eax = g ^ junk1;  g = eax + junk2;  ...

Every statement of the ring has a use, the next one, so removing definitions without uses never gets at it.  The
pass marks what something that has to stay needs -- a call, a jump, a return, a store that may not go -- and
what those need in turn; the rest is dead.

The reaching definitions are given by hand here: which statement defines what, and which statements use it.
"""
import sys

import networkx

from ailment import Block
from ailment.expression import BinaryOp, Const, Load, Register, Tmp
from ailment.statement import Assignment, Call, ConditionalJump, Store
from angr.analyses.decompiler.ail_simplifier import AILSimplifier

ADDR = 0x1000
G = 0x585214


def c(v, bits=32):
    return Const(None, None, v, bits)


def reg(off):
    return Register(None, None, off, 32)


def g():
    return Load(None, c(G), 4, "Iend_LE")


def add(a, b):
    return BinaryOp(None, "Add", [a, b], False, bits=32)


class Loc:
    def __init__(self, stmt_idx, block_addr=ADDR):
        self.block_addr, self.block_idx, self.stmt_idx = block_addr, None, stmt_idx

    def __eq__(self, other):
        return (self.block_addr, self.stmt_idx) == (other.block_addr, other.stmt_idx)

    def __hash__(self):
        return hash((self.block_addr, self.stmt_idx))


class Def:
    dummy = False

    def __init__(self, stmt_idx, block_addr=ADDR, atom="value"):
        self.codeloc, self.atom = Loc(stmt_idx, block_addr), atom


class Uses:
    def __init__(self, used_by):
        self.used_by = used_by              # Def -> locations

    def get_uses(self, def_):
        return set(self.used_by.get(def_, ()))

    def get_uses_by_location(self, loc):
        return {d for d, users in self.used_by.items() if loc in users}


class RD:
    def __init__(self, used_by):
        self.all_definitions = set(used_by)
        self.all_uses = Uses(used_by)


class Project:
    class arch:
        bits = 32


def simplifier_for(graph):
    simplifier = object.__new__(AILSimplifier)
    simplifier.func_graph = graph
    simplifier.blocks = {}
    simplifier.project = Project()
    simplifier._hammocks_to_collapse = []
    return simplifier


def dead(statements, used_by, may_go=lambda d: True):
    """`used_by`: index of the defining statement -> indices of the statements that use the definition."""
    block = Block(ADDR, 1, statements=statements)
    graph = networkx.DiGraph()
    graph.add_node(block)
    defs = {i: Def(i) for i in used_by}
    result, hammocks = simplifier_for(graph)._dead_definition_cycles(
        RD({defs[i]: [Loc(j) for j in users] for i, users in used_by.items()}),
        lambda d: may_go(d.codeloc.stmt_idx))
    assert set(result) <= {(ADDR, None)} and not hammocks
    return sorted(result.get((ADDR, None), ()))


def dead_in_graph(blocks, edges, used_by, may_go=lambda addr, i: True):
    """
    `blocks`: address -> statements; `used_by`: (address, index) of the defining statement -> (address, index)
    of the statements that use the definition.  Returns the dead statements as a sorted list of (address,
    index) and the dead branches as (head, merge, sorted arms), addresses only.
    """
    nodes = {addr: Block(addr, 1, statements=list(stmts)) for addr, stmts in blocks.items()}
    graph = networkx.DiGraph()
    graph.add_nodes_from(nodes.values())
    for a, b in edges:
        graph.add_edge(nodes[a], nodes[b])
    defs = {key: Def(key[1], key[0]) for key in used_by}
    result, hammocks = simplifier_for(graph)._dead_definition_cycles(
        RD({defs[key]: [Loc(j, addr) for addr, j in users] for key, users in used_by.items()}),
        lambda d: may_go(d.codeloc.block_addr, d.codeloc.stmt_idx))
    gone = sorted((addr, i) for (addr, _), indices in result.items() for i in indices)
    return gone, [(h[0], m[0], sorted(a[0] for a in arms)) for h, m, arms in hammocks]


RING = [
    Store(None, c(G), add(g(), c(1)), 4, "Iend_LE"),              # 0  g = g + 1
    Assignment(None, reg(8), add(g(), c(5))),                     # 1  eax = g + 5
    Store(None, c(G), add(reg(8), c(3)), 4, "Iend_LE"),           # 2  g = eax + 3
    Assignment(None, reg(20), c(7)),                              # 3  ebx = 7
    Assignment(None, reg(12), add(reg(20), c(1))),                # 4  ecx = ebx + 1
    Call(None, c(0x401000), args=[reg(12)]),                      # 5  f(ecx)
]
RING_USES = {0: [1], 1: [2], 2: [0], 3: [4], 4: [5]}


def test_a_ring_nobody_else_reads_is_dead():
    # the three statements of the ring go; what the call needs stays
    assert dead(RING, RING_USES) == [0, 1, 2]


def test_a_ring_something_reads_stays():
    stmts = RING + [
        Assignment(None, Tmp(None, None, 1, 32), g()),                                              # 6  t1 = g
        ConditionalJump(None, BinaryOp(None, "CmpNE", [Tmp(None, None, 1, 32), c(0)], False, bits=1),
                        c(0x2000), c(0x3000)),                                                      # 7
    ]
    uses = dict(RING_USES)
    uses[2] = [0, 6]
    uses[6] = [7]
    assert dead(stmts, uses) == []
    # the same without the jump: the temporary is one more dead link
    uses[6] = []
    assert dead(stmts[:-1], uses) == [0, 1, 2, 6]


def test_what_may_not_go_keeps_what_it_needs():
    # the second store may not be removed (say, its address is handed out): it needs eax, eax needs the first
    assert dead(RING, RING_USES, may_go=lambda i: i != 2) == []
    # a member that calls something is no candidate either
    stmts = list(RING)
    stmts[1] = Assignment(None, reg(8), Call(None, c(0x402000), args=[g()], bits=32))
    assert dead(stmts, RING_USES) == []


def test_a_store_through_a_pointer_is_not_decided_here():
    """
    samples/blaster_vmp: ``timeout.tv_usec = 0`` reaches the struct through a pointer the VM keeps in a slot; its
    only recorded reader was a dead temporary, and ``select(..., &timeout)`` lost the field.
    """
    stmts = [
        Assignment(None, reg(8), c(0)),                                           # 0  eax = 0
        Store(None, Load(None, c(G), 4, "Iend_LE"), reg(8), 4, "Iend_LE"),        # 1  *g = eax
        Assignment(None, Tmp(None, None, 1, 32), g()),                            # 2  t1 = g     (nobody reads t1)
    ]
    assert dead(stmts, {0: [1], 1: [2], 2: []}) == [2]
    assert not AILSimplifier._is_static_definition(Def(1))
    # the same store at a fixed address is a candidate like any other
    stmts[1] = Store(None, c(G), reg(8), 4, "Iend_LE")
    assert dead(stmts, {0: [1], 1: [2], 2: []}) == [0, 1, 2]


def test_what_counts_as_a_store_through_a_pointer():
    from ailment.expression import StackBaseOffset
    sb = StackBaseOffset(None, 32, -464)
    is_ptr = AILSimplifier._is_pointer_store
    assert is_ptr(Store(None, Load(None, sb, 4, "Iend_LE"), c(0), 4, "Iend_LE"))
    assert is_ptr(Store(None, add(reg(8), c(4)), c(0), 4, "Iend_LE"))
    assert is_ptr(Store(None, Tmp(None, None, 3, 32), c(0), 4, "Iend_LE"))
    # an address that is spelled out, however clumsily
    assert not is_ptr(Store(None, sb, c(0), 4, "Iend_LE"))
    assert not is_ptr(Store(None, add(sb, c(0x24)), c(0), 4, "Iend_LE"))
    assert not is_ptr(Store(None, c(G), c(0), 4, "Iend_LE"))
    assert not is_ptr(Assignment(None, reg(8), c(0)))


def test_chains_and_unused_definitions():
    stmts = [
        Assignment(None, reg(8), c(1)),                               # 0  used by 1
        Assignment(None, reg(12), add(reg(8), c(1))),                 # 1  used by 2
        Assignment(None, reg(16), add(reg(12), c(1))),                # 2  used by nothing
        Assignment(None, reg(20), c(9)),                              # 3  used by the call
        Call(None, c(0x401000), args=[reg(20)]),                      # 4
    ]
    assert dead(stmts, {0: [1], 1: [2], 2: [], 3: [4]}) == [0, 1, 2]
    # a statement the reaching definitions know nothing about is left alone
    assert dead(stmts, {3: [4]}) == []


#
# branches that only junk depends on
#

H, A, B, M = 0x1000, 0x2000, 0x3000, 0x4000
JUNK = 0x585230


def junk():
    return Load(None, c(JUNK), 4, "Iend_LE")


def jump(cond, t, f):
    return ConditionalJump(None, cond, c(t), c(f))


def goto(t):
    from ailment.statement import Jump
    return Jump(None, c(t))


def gt(a, b):
    return BinaryOp(None, "CmpGT", [a, b], False, bits=1)


def diamond(arm_a=None, arm_b=None, merge=None, cond=None):
    """``g = g + 1; if (g > 5) A else B`` with junk in both arms, and a call in the block where they meet."""
    return {
        H: [Store(None, c(G), add(g(), c(1)), 4, "Iend_LE"),                 # 0  g = g + 1
            jump(cond if cond is not None else gt(g(), c(5)), A, B)],        # 1  if (g > 5)
        A: arm_a if arm_a is not None else [
            Store(None, c(JUNK), add(junk(), c(7)), 4, "Iend_LE"),           # 0  junk = junk + 7
            goto(M)],
        B: arm_b if arm_b is not None else [
            Assignment(None, reg(8), c(3)),                                  # 0  eax = 3
            Store(None, c(JUNK), add(junk(), reg(8)), 4, "Iend_LE"),         # 1  junk = junk + eax
            goto(M)],
        M: merge if merge is not None else [
            Store(None, c(JUNK), add(junk(), c(1)), 4, "Iend_LE"),           # 0  junk = junk + 1
            Assignment(None, reg(20), c(7)),                                 # 1  ebx = 7
            Call(None, c(0x401000), args=[reg(20)])],                        # 2  f(ebx)
    }


DIAMOND_EDGES = [(H, A), (H, B), (A, M), (B, M)]
DIAMOND_USES = {
    (H, 0): [(H, 0), (H, 1)],            # g feeds itself and the condition
    (A, 0): [(M, 0)],
    (B, 0): [(B, 1)],
    (B, 1): [(M, 0)],
    (M, 0): [(A, 0), (B, 1), (M, 0)],    # (as if in a loop)
    (M, 1): [(M, 2)],
}


def test_a_branch_only_junk_depends_on_goes_with_it():
    gone, hammocks = dead_in_graph(diamond(), DIAMOND_EDGES, DIAMOND_USES)
    assert gone == [(H, 0), (A, 0), (B, 0), (B, 1), (M, 0)]
    assert hammocks == [(H, M, [A, B])]


def test_something_needed_in_an_arm_keeps_the_branch_and_its_condition():
    # a call in one arm
    arm = [Call(None, c(0x402000), args=[c(1)]), goto(M)]
    uses = {k: v for k, v in DIAMOND_USES.items() if k != (A, 0)}
    uses[(M, 0)] = [(B, 1), (M, 0)]
    gone, hammocks = dead_in_graph(diamond(arm_a=arm), DIAMOND_EDGES, uses)
    assert gone == [(B, 0), (B, 1), (M, 0)] and hammocks == []
    # an arm sets what the call after the branch is given
    uses = dict(DIAMOND_USES)
    uses[(B, 0)] = [(B, 1), (M, 2)]
    gone, hammocks = dead_in_graph(diamond(), DIAMOND_EDGES, uses)
    assert gone == [(A, 0), (B, 1), (M, 0)] and hammocks == []
    # a store in an arm that may not be removed
    gone, hammocks = dead_in_graph(diamond(), DIAMOND_EDGES, DIAMOND_USES, may_go=lambda addr, i: (addr, i) != (A, 0))
    assert hammocks == [] and (H, 0) not in gone


def test_a_condition_that_calls_something_stays():
    cond = gt(Call(None, c(0x402000), args=[g()], bits=32), c(5))
    gone, hammocks = dead_in_graph(diamond(cond=cond), DIAMOND_EDGES, DIAMOND_USES)
    assert hammocks == [] and (H, 0) not in gone


def test_a_branch_with_one_arm():
    blocks = diamond()
    del blocks[B]
    uses = {k: v for k, v in DIAMOND_USES.items() if k[0] != B}
    uses[(M, 0)] = [(A, 0), (M, 0)]
    gone, hammocks = dead_in_graph(blocks, [(H, A), (H, M), (A, M)], uses)
    assert gone == [(H, 0), (A, 0), (M, 0)] and hammocks == [(H, M, [A])]


def test_only_arms_that_meet_again():
    # one arm leaves for somewhere else: this branch decides something
    blocks = diamond()
    blocks[0x5000] = [Assignment(None, reg(20), c(9)), Call(None, c(0x401000), args=[reg(20)])]
    uses = dict(DIAMOND_USES)
    uses[(0x5000, 0)] = [(0x5000, 1)]
    gone, hammocks = dead_in_graph(blocks, [(H, A), (H, B), (A, M), (B, 0x5000)], uses)
    assert hammocks == [] and (H, 0) not in gone
    # an arm that comes back to the head is a loop
    gone, hammocks = dead_in_graph(diamond(), [(H, A), (H, B), (A, H), (B, M)], DIAMOND_USES)
    assert hammocks == [] and (H, 0) not in gone
    # a branch inside an arm: the outer one waits until the inner one is gone
    blocks = diamond()
    blocks[A] = [jump(gt(junk(), c(1)), 0x2100, M)]
    blocks[0x2100] = [Store(None, c(JUNK), add(junk(), c(7)), 4, "Iend_LE"), goto(M)]
    uses = {k: v for k, v in DIAMOND_USES.items() if k != (A, 0)}
    uses[(0x2100, 0)] = [(M, 0)]
    uses[(M, 0)] = [(0x2100, 0), (B, 1), (M, 0), (A, 0)]
    gone, hammocks = dead_in_graph(blocks, [(H, A), (H, B), (A, 0x2100), (A, M), (0x2100, M), (B, M)], uses)
    assert hammocks == [(A, M, [0x2100])] and (H, 0) not in gone


def sp(off):
    from ailment.expression import StackBaseOffset
    return StackBaseOffset(None, 32, off)


def slot(off):
    return Load(None, sp(off), 4, "Iend_LE")


def twin_arms(arm_a, arm_b, head_extra=()):
    """A junk branch whose arms both set eax for the call after it; `arm_x`: the statement that does it."""
    blocks = {
        H: list(head_extra) + [Store(None, c(G), add(g(), c(1)), 4, "Iend_LE"), jump(gt(g(), c(5)), A, B)],
        A: [Store(None, c(JUNK), add(junk(), c(7)), 4, "Iend_LE")] + list(arm_a) + [goto(M)],
        B: list(arm_b) + [goto(M)],
        M: [Call(None, c(0x401000), args=[reg(8)])],
    }
    n = len(head_extra)
    uses = {(H, n): [(H, n), (H, n + 1)], (A, 0): [(A, 0)]}
    for i in range(len(arm_a)):
        uses[(A, 1 + i)] = [(M, 0)]
    for i in range(len(arm_b)):
        uses[(B, i)] = [(M, 0)]
    for i in range(n):
        uses[(H, i)] = [(A, len(arm_a)), (B, len(arm_b) - 1)]
    return dead_in_graph(blocks, DIAMOND_EDGES, uses)


def test_arms_that_keep_the_same_statement():
    """
    samples/smt_no_solve_themida: the trace put the program's ``rax = [sp-32]`` on both sides of a junk branch,
    once directly and once through a register loaded further up.
    """
    same = Assignment(None, reg(8), slot(-32))
    gone, hammocks = twin_arms([same], [Assignment(None, reg(8), slot(-32))])
    # the junk and the condition's value go, the branch goes, one arm stays
    assert gone == [(H, 0), (A, 0)] and hammocks == [(H, A, [B])]
    # the same value through a register
    load = Assignment(None, reg(52), slot(-32))
    gone, hammocks = twin_arms([Assignment(None, reg(8), reg(52))], [same], head_extra=[load])
    assert gone == [(H, 1), (A, 0)] and hammocks == [(H, A, [B])]
    # ... unless the slot is written in between
    write = Store(None, sp(-32), c(9), 4, "Iend_LE")
    gone, hammocks = twin_arms([write, Assignment(None, reg(8), reg(52))], [write, same], head_extra=[load])
    assert hammocks == [] and (H, 1) not in gone
    # ... or something is stored through a pointer
    poke = Store(None, reg(60), c(9), 4, "Iend_LE")
    gone, hammocks = twin_arms([poke, Assignment(None, reg(8), reg(52))], [poke, same], head_extra=[load])
    assert hammocks == []
    # arms that keep different things decide something
    gone, hammocks = twin_arms([same], [Assignment(None, reg(8), slot(-36))])
    assert hammocks == [] and gone == [(A, 0)]
    gone, hammocks = twin_arms([same], [same, Assignment(None, reg(12), c(1))])
    assert hammocks == []


def test_the_arms_are_taken_out_of_the_graph():
    from ailment.statement import Jump, Label
    nodes = {addr: Block(addr, 1, statements=stmts) for addr, stmts in {
        H: [Assignment(None, reg(20), c(7)), Jump(None, c(M))],     # as _remove_dead_assignments leaves the head
        A: [Label(None, "a", A), goto(M)],
        B: [goto(M)],
        M: [Call(None, c(0x401000), args=[reg(20)])],
        0x5000: [goto(H)],
    }.items()}
    graph = networkx.DiGraph()
    for a, b in DIAMOND_EDGES + [(0x5000, H)]:
        graph.add_edge(nodes[a], nodes[b])
    simplifier = simplifier_for(graph)
    simplifier._hammocks_to_collapse = [((H, None), (M, None), [(A, None), (B, None)])]
    simplifier._collapse_dead_hammocks()
    # ... and what is left, a head that jumps to the one block after it, is one block
    assert len(graph.nodes()) == 2 and nodes[0x5000] in graph
    merged = next(b for b in graph.nodes() if b is not nodes[0x5000])
    assert merged.addr == H and [type(st).__name__ for st in merged.statements] == ["Assignment", "Call"]
    assert set(graph.edges()) == {(nodes[0x5000], merged)}
    assert simplifier._hammocks_to_collapse == []
    # a block that ends in a call is not extended: call sites are made from the last statement of a block
    blocks = {
        H: [Assignment(None, reg(20), c(7)), Jump(None, c(M))],
        M: [Call(None, c(0x401000), args=[reg(20)])],
        0x6000: [Assignment(None, reg(8), c(1)), Jump(None, c(0x7000))],
        0x7000: [Call(None, c(0x402000), args=[reg(8)])],
    }
    chain = {addr: Block(addr, 1, statements=stmts) for addr, stmts in blocks.items()}
    graph = networkx.DiGraph()
    for a, b in [(H, M), (M, 0x6000), (0x6000, 0x7000)]:
        graph.add_edge(chain[a], chain[b])
    simplifier = simplifier_for(graph)
    simplifier._hammocks_to_collapse = [((H, None), (M, None), [])]
    simplifier._collapse_dead_hammocks()
    assert len(graph.nodes()) == 3 and chain[0x6000] in graph and chain[0x7000] in graph
    # not if the block after it can be reached from elsewhere, or loops back
    for extra in [(0x5000, M)], [(M, H)]:
        graph = networkx.DiGraph()
        for a, b in DIAMOND_EDGES + [(0x5000, H)] + extra:
            graph.add_edge(nodes[a], nodes[b])
        simplifier = simplifier_for(graph)
        simplifier._hammocks_to_collapse = [((H, None), (M, None), [(A, None), (B, None)])]
        simplifier._collapse_dead_hammocks()
        if extra == [(0x5000, M)]:
            assert set(graph.nodes()) == {nodes[H], nodes[M], nodes[0x5000]}
        else:
            # a loop of two blocks becomes a block that loops on itself
            assert len(graph.nodes()) == 2
            merged = next(b for b in graph.nodes() if b is not nodes[0x5000])
            assert graph.has_edge(merged, merged) and graph.has_edge(nodes[0x5000], merged)
    # an arm something else jumps into is left where it is
    graph = networkx.DiGraph()
    for a, b in DIAMOND_EDGES + [(0x5000, A)]:
        graph.add_edge(nodes[a], nodes[b])
    simplifier = simplifier_for(graph)
    simplifier._hammocks_to_collapse = [((H, None), (M, None), [(A, None), (B, None)])]
    simplifier._collapse_dead_hammocks()
    assert len(graph.nodes()) == 5


if __name__ == "__main__":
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
    print()
    print(f"{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
