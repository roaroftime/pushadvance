"""The blocks that Function objects cache are bounded in total.

Every Function kept every Block it ever handed out, each with its capstone disassembly.  A CFG over
a protected binary's memory dump has a hundred thousand "functions"; the whole-image CFG that the
Themida samples start with ran out of memory before the VM analysis began.
"""
from angr.knowledge_plugins.functions.function import _BlockCacheBudget, _CACHED_BLOCKS


class _Fn:
    """Stands in for a Function: all the budget touches is its cache dictionary."""

    def __init__(self):
        self._block_cache = {}

    def get(self, budget, addr):
        if addr in self._block_cache:
            budget.touch(self, addr)
            return self._block_cache[addr]
        block = object()
        self._block_cache[addr] = block
        budget.added(self, addr)
        return block


def test_total_is_bounded_across_functions():
    budget = _BlockCacheBudget(limit=10)
    fns = [_Fn() for _ in range(50)]
    for i, f in enumerate(fns):
        f.get(budget, 0x1000 + i)
        f.get(budget, 0x2000 + i)
    assert len(budget) == 10
    assert sum(len(f._block_cache) for f in fns) == 10
    # the most recently used entries are the ones that are left
    assert all(len(f._block_cache) == 2 for f in fns[-5:]) and not any(f._block_cache for f in fns[:-5])


def test_a_cached_block_is_the_same_object_until_it_is_dropped():
    budget = _BlockCacheBudget(limit=3)
    f = _Fn()
    a = f.get(budget, 1)
    assert f.get(budget, 1) is a
    f.get(budget, 2)
    f.get(budget, 3)
    assert f.get(budget, 1) is a          # touching it made it the most recent
    f.get(budget, 4)                       # drops 2, the least recently used
    assert set(f._block_cache) == {1, 3, 4}
    b = f.get(budget, 2)                   # asked for again: lifted again, a new object
    assert b is not None and set(f._block_cache) == {1, 2, 4}


def test_caches_that_were_replaced_or_emptied_do_no_harm():
    budget = _BlockCacheBudget(limit=4)
    f, g = _Fn(), _Fn()
    f.get(budget, 1)
    f.get(budget, 2)
    old = f._block_cache
    f._block_cache = {}                    # what Function.__setstate__ and copy do
    f.get(budget, 1)
    g.get(budget, 1)
    g.get(budget, 2)                       # pushes out the entries of the abandoned dictionary
    g._block_cache.pop(1)                  # an entry the function removed itself (a changed size)
    g.get(budget, 3)
    g.get(budget, 4)
    g.get(budget, 5)
    assert len(budget) == 4 and len(old) <= 2
    assert sum(len(x._block_cache) for x in (f, g)) <= 4
    # two functions with the same block address are different entries
    h, k = _Fn(), _Fn()
    budget2 = _BlockCacheBudget(limit=8)
    assert h.get(budget2, 7) is not k.get(budget2, 7) and len(budget2) == 2


def test_default_budget():
    assert _CACHED_BLOCKS.limit >= 1024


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
