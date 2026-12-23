"""claripy's "exhausted" caches share structure between the copies of a solver.

Every copy of a solver used to copy five WeakSets, so a path of N states held N sets of up to N
entries each.  The replacement must behave exactly like a WeakSet for what the solver does with it,
and a chain of copies must cost memory in proportion to what was added, not to its square.
"""
import gc
import random
import weakref

from claripy.frontend_mixins.model_cache_mixin import _SharedWeakSet


class Key:
    """Stands in for an AST cache key: hashable, weakly referenceable."""

    __slots__ = ("n", "__weakref__")

    def __init__(self, n):
        self.n = n

    def __repr__(self):
        return "K%d" % self.n


def test_behaves_like_a_set():
    keys = [Key(i) for i in range(10)]
    s = _SharedWeakSet()
    assert len(s) == 0 and not s and keys[0] not in s and list(s) == []
    s.add(keys[0])
    s.add(keys[1])
    s.add(keys[0])
    assert len(s) == 2 and s and keys[0] in s and keys[1] in s and keys[2] not in s
    assert sorted(k.n for k in s) == [0, 1]
    s.update([keys[2], keys[1]])
    assert sorted(k.n for k in s) == [0, 1, 2]
    s.clear()
    assert len(s) == 0 and keys[0] not in s
    t = _SharedWeakSet(keys[:3])
    assert len(t) == 3


def test_copies_are_independent():
    keys = [Key(i) for i in range(10)]
    a = _SharedWeakSet()
    a.add(keys[0])
    b = a.copy()
    assert keys[0] in b and len(b) == 1
    a.add(keys[1])
    b.add(keys[2])
    assert keys[1] in a and keys[1] not in b
    assert keys[2] in b and keys[2] not in a
    c = b.copy()
    b.clear()
    assert len(b) == 0 and sorted(k.n for k in c) == [0, 2] and sorted(k.n for k in a) == [0, 1]
    c.clear()
    assert sorted(k.n for k in a) == [0, 1]
    # update from a set that shares layers with this one adds nothing twice
    d = a.copy()
    d.update(a)
    assert len(d) == 2


def test_references_are_weak():
    keys = [Key(i) for i in range(4)]
    a = _SharedWeakSet(keys[:3])
    b = a.copy()          # keys 0..2 are in a shared layer now
    b.add(keys[3])
    dropped = keys.pop(1)
    del dropped
    gc.collect()
    assert {k.n for k in a} == {0, 2} and len(a) == 2
    assert {k.n for k in b} == {0, 2, 3} and len(b) == 3


def test_random_operations_against_plain_sets():
    rng = random.Random(11)
    for _ in range(60):
        keys = [Key(i) for i in range(40)]
        sets = [(_SharedWeakSet(), set())]
        for _ in range(300):
            i = rng.randrange(len(sets))
            mine, model = sets[i]
            op = rng.randrange(12)
            if op < 6:
                k = rng.choice(keys)
                mine.add(k)
                model.add(k)
            elif op < 9:
                if len(sets) < 12:
                    sets.append((mine.copy(), set(model)))
            elif op == 9:
                j = rng.randrange(len(sets))
                mine.update(sets[j][0])
                model.update(sets[j][1])
            elif op == 10 and rng.randrange(4) == 0:
                mine.clear()
                model.clear()
            # every set agrees with its model after every step
            for m, ref in sets:
                assert len(m) == len(ref), (len(m), len(ref))
                assert set(m) == ref
            k = rng.choice(keys)
            assert (k in mine) == (k in model)


def _distinct_entries(sets):
    """Weak references actually held by all these sets together (shared layers count once)."""
    seen = {}
    for s in sets:
        if s._own is not None:
            seen[id(s._own)] = len(s._own)
        for layer in s._layers:
            seen[id(layer)] = len(layer)
    return sum(seen.values())


def test_a_long_path_costs_what_was_added_not_its_square():
    n, per_state = 3000, 2
    keys = [Key(i) for i in range(n * per_state)]
    chain = [_SharedWeakSet()]
    for i in range(n):
        cur = chain[-1].copy()
        for j in range(per_state):
            cur.add(keys[i * per_state + j])
        chain.append(cur)
    # all states are alive, as in a CFG that keeps them
    assert len(chain[-1]) == n * per_state
    assert all(len(chain[i]) == i * per_state for i in (1, 10, 1000, n))
    assert keys[0] in chain[-1] and keys[-1] in chain[-1] and keys[-1] not in chain[-2]
    held = _distinct_entries(chain)
    plain = sum(i * per_state for i in range(n + 1))          # what n WeakSet copies hold: ~9 million
    assert held < 40 * n * per_state, held                     # n log n, with room
    assert held * 50 < plain, (held, plain)
    assert max(len(s._layers) for s in chain) <= 16


def test_layers_double_in_size_from_newest_to_oldest():
    keys = [Key(i) for i in range(5000)]
    s = _SharedWeakSet()
    for i, k in enumerate(keys):
        s.add(k)
        if i % 3 == 0:
            s = s.copy()
    sizes = [len(layer) for layer in s._layers]
    assert all(a >= 2 * b for a, b in zip(sizes, sizes[1:])), sizes
    assert isinstance(s._layers[0], weakref.WeakSet)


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
