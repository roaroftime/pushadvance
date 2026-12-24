"""
The symbolizer remembers, for every node, the memory and registers the node was entered with, to tell on a
later visit whether its input changed.  It keeps a digest per page instead of the pages (which bytes are
present, which of them are TOP).  These tests check that comparing digests decides exactly what comparing the
pages decides, on random pairs of states, and that a digest taken of a state stays true to what the state was
at that moment whatever is written afterwards -- to a copy, or to the state itself.
"""
import logging
import random
import sys

import claripy

import angr
from angr.storage.memory_mixins import DefaultListPagesMemory
from angr.analyses.symbolizer.symbolizer import Symbolizer, _InputSnapshot

logging.disable(logging.CRITICAL)

angr.SimState._presets["default"]._default_plugins["sym_memory"] = DefaultListPagesMemory

PAGE = 0x1000
BASE = 0x40000
PAGES = 4
REG_LO, REG_HI = 16, 200


def new_checker():
    """A Symbolizer with just what the two comparisons use."""
    s = object.__new__(Symbolizer)
    s._page_digests = {}
    return s


def new_state():
    return angr.SimState(arch="AMD64", mode="symbolic",
                         add_options={angr.sim_options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                                      angr.sim_options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS})


def random_value(rng, bits):
    k = rng.randrange(6)
    if k == 0:
        return claripy.BVS("TOP", bits)
    if k == 1:
        return claripy.BVS("TOP", bits) + rng.randrange(1, 9)
    if k == 2:
        return claripy.BVS("x", bits)
    return claripy.BVV(rng.getrandbits(bits), bits)


def random_writes(rng, state, count):
    for _ in range(count):
        k = rng.randrange(20)
        if k == 0:
            # a value as large as a page, stored on a page boundary
            page = rng.randrange(PAGES)
            state.memory.store(BASE + page * PAGE, random_value(rng, PAGE * 8))
        elif k < 13:
            size = rng.choice((1, 2, 4, 8, 16))
            # mostly in a narrow band so that writes collide, sometimes across a page boundary
            if rng.randrange(4):
                addr = BASE + rng.randrange(PAGES) * PAGE + rng.randrange(0, 64)
            else:
                addr = BASE + rng.randrange(1, PAGES) * PAGE - rng.randrange(0, size + 1)
            state.memory.store(addr, random_value(rng, size * 8))
        else:
            size = rng.choice((1, 2, 4, 8))
            off = rng.randrange(REG_LO, REG_HI - size)
            state.registers.store(off, random_value(rng, size * 8))


def snapshot(checker, state):
    snap = _InputSnapshot(state)
    snap.digests = {name: checker._plugin_digest(plugin) for name, plugin in snap.plugins.items()}
    return snap


def by_pages(checker, new, old):
    return checker._compare_storage(new, old)


def by_digests(checker, new, snap):
    return checker._digests_differ(new, snap)


def test_digests_decide_what_pages_decide(rounds=200, seed=1):
    rng = random.Random(seed)
    checker = new_checker()
    changed = same = 0
    for _ in range(rounds):
        writes_seed, count = rng.getrandbits(64), rng.randrange(0, 40)
        old = new_state()
        random_writes(random.Random(writes_seed), old, count)
        # the reference for the page comparison: the same writes to another state, so that the two share no
        # page and `old` is the only owner of its pages when its digest is taken
        frozen = new_state()
        random_writes(random.Random(writes_seed), frozen, count)
        snap = snapshot(checker, old)

        # a successor of the state, written to or not
        new = old.copy()
        random_writes(rng, new, rng.choice((0, 0, 1, 1, 2, 5, 20)))
        expect = by_pages(checker, new, frozen)
        assert by_digests(checker, new, snap) == expect, "successor"
        changed += expect
        same += not expect

        # an unrelated state built by the same kind of writes
        other = new_state()
        random_writes(rng, other, rng.randrange(0, 40))
        expect = by_pages(checker, other, frozen)
        assert by_digests(checker, other, snap) == expect, "unrelated state"
        changed += expect
        same += not expect

        # the state itself, written to after its digest was taken: the digest must still describe what the
        # state was, and the state's new digest what it is now
        random_writes(rng, old, rng.choice((1, 2, 5, 20)))
        expect = by_pages(checker, old, frozen)
        assert by_digests(checker, old, snap) == expect, "state written after its digest was taken"
        changed += expect
        same += not expect
        assert not by_digests(checker, frozen, snap), "the digest no longer matches the state it was taken of"
    # both outcomes have to occur for the comparison to mean anything
    assert changed > rounds // 4 and same > rounds // 4, (changed, same)
    return changed, same


def test_only_top_and_presence_count():
    checker = new_checker()
    a = new_state()
    a.memory.store(BASE, claripy.BVV(1, 64))
    a.memory.store(BASE + 8, claripy.BVS("TOP", 64))
    snap = snapshot(checker, a)

    b = a.copy()
    b.memory.store(BASE, claripy.BVV(2, 64))            # another constant
    assert not by_digests(checker, b, snap)
    b.memory.store(BASE, claripy.BVS("y", 64))          # symbolic but not TOP
    assert not by_digests(checker, b, snap)
    b.memory.store(BASE + 8, claripy.BVS("TOP", 64))    # another TOP
    assert not by_digests(checker, b, snap)

    c = a.copy()
    c.memory.store(BASE, claripy.BVS("TOP", 64))        # a constant became TOP
    assert by_digests(checker, c, snap)
    d = a.copy()
    d.memory.store(BASE + 8, claripy.BVV(0, 64))        # a TOP became a constant
    assert by_digests(checker, d, snap)
    e = a.copy()
    e.memory.store(BASE + 16, claripy.BVV(0, 8))        # a byte that was not there
    assert by_digests(checker, e, snap)
    f = a.copy()
    f.memory.store(BASE + 5 * PAGE, claripy.BVV(0, 8))  # a page that was not there
    assert by_digests(checker, f, snap)
    g = a.copy()
    g.registers.store(REG_LO, claripy.BVS("TOP", 64))   # the registers count too
    assert by_digests(checker, g, snap)


def test_equal_digests_are_one_object():
    checker = new_checker()
    a = new_state()
    a.memory.store(BASE, claripy.BVV(1, 64))
    first = snapshot(checker, a)
    b = a.copy()
    b.memory.store(BASE, claripy.BVV(7, 64))            # a new page with the same shape
    second = snapshot(checker, b)
    pageno = BASE // PAGE
    assert first.digests["memory"][pageno] is second.digests["memory"][pageno]
    assert a.memory._pages[pageno] is not b.memory._pages[pageno]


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
