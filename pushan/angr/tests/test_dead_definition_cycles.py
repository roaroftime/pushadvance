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
    def __init__(self, stmt_idx):
        self.block_addr, self.block_idx, self.stmt_idx = ADDR, None, stmt_idx

    def __eq__(self, other):
        return self.stmt_idx == other.stmt_idx

    def __hash__(self):
        return hash(self.stmt_idx)


class Def:
    dummy = False

    def __init__(self, stmt_idx, atom="value"):
        self.codeloc, self.atom = Loc(stmt_idx), atom


class Uses:
    def __init__(self, used_by):
        self.used_by = used_by              # Def -> statement indices

    def get_uses(self, def_):
        return {Loc(i) for i in self.used_by.get(def_, ())}

    def get_uses_by_location(self, loc):
        return {d for d, users in self.used_by.items() if loc.stmt_idx in users}


class RD:
    def __init__(self, used_by):
        self.all_definitions = set(used_by)
        self.all_uses = Uses(used_by)


def dead(statements, used_by, may_go=lambda d: True):
    """`used_by`: index of the defining statement -> indices of the statements that use the definition."""
    block = Block(ADDR, 1, statements=statements)
    graph = networkx.DiGraph()
    graph.add_node(block)
    simplifier = object.__new__(AILSimplifier)
    simplifier.func_graph = graph
    simplifier.blocks = {}
    defs = {i: Def(i) for i in used_by}
    result = simplifier._dead_definition_cycles(RD({defs[i]: users for i, users in used_by.items()}),
                                                lambda d: may_go(d.codeloc.stmt_idx))
    assert set(result) <= {(ADDR, None)}
    return sorted(result.get((ADDR, None), ()))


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
