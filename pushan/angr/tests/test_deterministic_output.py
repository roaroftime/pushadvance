"""The pseudocode is a function of the input, not of the run.

Three places took "the first" element of a set whose order follows memory addresses:

* the type solver worked through its constraints in set order, and its closure depends on the order;
* a type variable equated with two constants kept whichever came last;
* an expression that variable recovery offers several variables for was linked to an arbitrary one.

samples/smt_no_solve_vmp came out in four different ways in six runs
(``unsigned long v4`` / ``char v4``, ``v4 /= 10`` / ``v4 = *((long long *)&v4) / 10``, ...).
"""
import random

from angr.analyses.decompiler.clinic import Clinic
from angr.analyses.typehoon.simple_solver import SimpleSolver, _OrderedWorklist
from angr.analyses.typehoon.typeconsts import Int8, Int32, Int64, Pointer64, BottomType
from angr.analyses.typehoon.typevars import TypeVariable, Subtype, Equivalence
from angr.sim_variable import SimStackVariable


def test_worklist_is_first_in_first_out_and_holds_an_item_once():
    w = _OrderedWorklist([3, 1, 2, 1])
    assert len(w) == 3 and bool(w)
    assert w.pop() == 3
    w.add(2)            # already waiting
    w.add(3)            # was taken out: may wait again
    assert [w.pop(), w.pop(), w.pop()] == [1, 2, 3]
    assert not w and len(w) == 0
    # long runs do not grow without bound and keep their order
    w = _OrderedWorklist()
    out = []
    for i in range(20000):
        w.add(i)
        if i % 2:
            out.append(w.pop())
    while w:
        out.append(w.pop())
    assert out == list(range(20000))


def _solve(constraints, seed):
    """Solve with the constraint set built in a shuffled order (which changes its iteration order)."""
    items = list(constraints)
    random.Random(seed).shuffle(items)
    filler = [object() for _ in range(seed * 7 % 23)]   # move later allocations around
    s = set()
    for c in items:
        s.add(c)
    del filler
    return SimpleSolver(64, s).solution


def test_solution_does_not_depend_on_the_order_of_the_constraints():
    tvs = [TypeVariable() for _ in range(12)]
    rng = random.Random(5)
    consts = [Int8(), Int32(), Int64(), Pointer64(Int8()), Pointer64(Int64())]
    constraints = []
    for _ in range(40):
        a, b = rng.choice(tvs), rng.choice(tvs)
        if a is not b:
            constraints.append(Subtype(a, b))
    for _ in range(14):
        constraints.append(Subtype(rng.choice(consts), rng.choice(tvs)))
        constraints.append(Subtype(rng.choice(tvs), rng.choice(consts)))
    reference = None
    for seed in range(1, 25):
        solution = _solve(constraints, seed)
        text = sorted("%r=%r" % (k, v) for k, v in solution.items())
        if reference is None:
            reference = text
        assert text == reference, "seed %d:\n%s\n----\n%s" % (seed, "\n".join(reference), "\n".join(text))
    assert reference


def _equivalences(constraints, seed):
    items = list(constraints)
    random.Random(seed).shuffle(items)
    s = set()
    for c in items:
        s.add(c)
    return SimpleSolver(64, s)._equivalence


def test_variable_equated_with_two_constants_takes_the_wider():
    tv = TypeVariable()
    for seed in range(1, 9):
        eq = _equivalences([Equivalence(tv, Int8()), Equivalence(tv, Int64()), Equivalence(Int32(), tv)], seed)
        assert isinstance(eq.get(tv), Int64), eq
    # one constant, either way round
    tv2 = TypeVariable()
    assert isinstance(SimpleSolver(64, {Equivalence(Int8(), tv2)})._equivalence.get(tv2), Int8)
    assert SimpleSolver._size_of(BottomType()) == 0 and SimpleSolver._size_of(Int64()) > SimpleSolver._size_of(Int8())


def _var(offset, size, ident):
    return SimStackVariable(offset, size, base="bp", ident=ident, region=0x1000)


def test_linked_variable_is_the_one_of_the_size_accessed():
    wide, narrow = _var(-32, 8, "is_22"), _var(-32, 1, "is_3")
    for order in ([(wide, 0), (narrow, 0)], [(narrow, 0), (wide, 0)]):
        assert Clinic._pick_variable(set(order), 8)[0] is wide
        assert Clinic._pick_variable(order, 8)[0] is wide
        assert Clinic._pick_variable(set(order), 1)[0] is narrow
        # no size to go by, or a size neither has: the larger
        assert Clinic._pick_variable(set(order))[0] is wide
        assert Clinic._pick_variable(set(order), 4)[0] is wide


def test_linked_variable_among_equals_goes_by_name():
    a, b, d = _var(-32, 8, "is_7"), _var(-32, 8, "is_12"), _var(-32, 8, "is_30")
    for seed in range(10):
        items = [(a, 0), (b, 0), (d, 0)]
        random.Random(seed).shuffle(items)
        assert Clinic._pick_variable(items, 8)[0] is b          # "is_12" sorts first
    assert Clinic._pick_variable([(a, 0)], 8) == (a, 0)
    assert Clinic._pick_variable({(a, 8), (a, 0)}, 8) == (a, 0)  # same variable at two offsets: the lower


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
