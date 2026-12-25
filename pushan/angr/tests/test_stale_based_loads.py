"""The propagator must not inline a temporary past a store that overwrites the
memory the temporary's definition read, also when the address is relative to a
register that is not (yet) known to be a stack pointer.

Shape taken from samples/loop_ultra_vmp, where the VM stack pointer is r10:

    t343 = ~Load(r10 + 0x8c) & ~Load(r10 + 0x90)
    STORE(r10 + 0x90) = ...            <- overwrites what t343 read
    flags = rflags(LOGICL, t343)       <- t343 must stay a temporary here
"""
from ailment import Block
from ailment.expression import BinaryOp, UnaryOp, Convert, Const, Tmp, Load, Register, DirtyExpression, \
    VEXCCallExpression, StackBaseOffset
from ailment.statement import Assignment, Store
from angr.code_location import CodeLocation
from angr.analyses.propagator.stack_load_staleness import (
    has_stale_stack_load_source, has_stale_based_load_source, _based_addr, _collect_tmp_ids, MAYBE_STACK,
)

R10 = Register(None, None, 80, 64)


def c(v, bits=64):
    return Const(None, None, v, bits)


def at(off, base=R10, swap=True):
    ops = [c(off), base] if swap else [base, c(off)]
    return BinaryOp(None, "Add", ops, False)


def ld(off, size=4, base=R10, swap=True):
    return Load(None, at(off, base, swap), size, "Iend_LE")


def nor(a, b):
    return BinaryOp(None, "And", [UnaryOp(None, "BitwiseNeg", a), UnaryOp(None, "BitwiseNeg", b)], False)


def rflags(dep1):
    return DirtyExpression(None, VEXCCallExpression(None, "amd64g_calculate_rflags_all",
                                                    [c(0x13), dep1, c(0), c(0)], bits=64), bits=64)


def _block(stmts):
    return Block(0x1000, 0, statements=stmts)


def _stale(blk, expr, def_idx, cur_idx):
    return has_stale_stack_load_source(blk, expr, CodeLocation(0x1000, def_idx), CodeLocation(0x1000, cur_idx))


def test_based_addr_forms():
    assert _based_addr(R10) == (("reg", 80, 8), 0)
    assert _based_addr(at(0x90)) == (("reg", 80, 8), 0x90)
    assert _based_addr(at(0x90, swap=False)) == (("reg", 80, 8), 0x90)
    assert _based_addr(BinaryOp(None, "Sub", [R10, c(8)], False)) == (("reg", 80, 8), -8)
    assert _based_addr(BinaryOp(None, "Add", [at(0x10), c(4)], False)) == (("reg", 80, 8), 0x14)
    assert _based_addr(Tmp(None, None, 5, 64)) == (("tmp", 5), 0)
    assert _based_addr(c(0x1000)) is None
    assert _based_addr(BinaryOp(None, "Mul", [R10, c(8)], False)) is None
    assert _based_addr(BinaryOp(None, "Add", [R10, Register(None, None, 16, 64)], False)) is None


def test_loop_ultra_vmp_shape_is_stale():
    t343 = Tmp(None, None, 343, 64)
    defn = Convert(None, 32, 64, False, nor(ld(0x8c), ld(0x90)))
    blk = _block([
        Assignment(None, t343, defn),
        Store(None, at(0x90, swap=False), nor(ld(0x8c), ld(0x90)), 4, "Iend_LE"),
        Store(None, StackBaseOffset(None, 64, -856), rflags(t343), 8, "Iend_LE"),
        Store(None, at(0x88, swap=False), rflags(t343), 8, "Iend_LE"),
    ])
    assert _stale(blk, defn, 0, 2)
    assert _stale(blk, defn, 0, 3)
    assert not _stale(blk, defn, 0, 1)          # nothing in between yet


def test_non_overlapping_or_other_base_store_is_not_stale():
    t = Tmp(None, None, 1, 64)
    defn = Convert(None, 32, 64, False, nor(ld(0x8c), ld(0x90)))
    use = Store(None, StackBaseOffset(None, 64, -856), rflags(t), 8, "Iend_LE")
    for mid in (
        Store(None, at(0x94, swap=False), c(0, 32), 4, "Iend_LE"),                               # adjacent, above
        Store(None, at(0x88, swap=False), c(0, 32), 4, "Iend_LE"),                               # adjacent, below
        Store(None, at(0x90, base=Register(None, None, 16, 64), swap=False), c(0, 32), 4, "Iend_LE"),  # other base
        Store(None, StackBaseOffset(None, 64, -856), c(0), 8, "Iend_LE"),
    ):
        blk = _block([Assignment(None, t, defn), mid, use])
        assert not _stale(blk, defn, 0, 2), mid


def test_partial_overlap_is_stale():
    t = Tmp(None, None, 1, 64)
    defn = Convert(None, 32, 64, False, nor(ld(0x8c), ld(0x90)))
    use = Store(None, StackBaseOffset(None, 64, -856), rflags(t), 8, "Iend_LE")
    for off, size in ((0x93, 1), (0x8a, 8), (0x8f, 1), (0x8e, 2)):
        blk = _block([Assignment(None, t, defn), Store(None, at(off, swap=False), c(0, size * 8), size, "Iend_LE"), use])
        assert _stale(blk, defn, 0, 2), (off, size)


def test_stale_through_tmp_chain():
    t1, t2 = Tmp(None, None, 1, 32), Tmp(None, None, 2, 32)
    blk = _block([
        Assignment(None, t1, ld(0x90)),
        Assignment(None, t2, UnaryOp(None, "BitwiseNeg", t1)),
        Store(None, at(0x90, swap=False), c(0, 32), 4, "Iend_LE"),
        Store(None, StackBaseOffset(None, 64, -856), Convert(None, 32, 64, False, t2), 8, "Iend_LE"),
    ])
    # t2's own definition has no load, but propagating "~t1" to statement 3 and
    # then t1 -> Load would read the overwritten slot
    assert has_stale_based_load_source(blk, UnaryOp(None, "BitwiseNeg", t1), 1, 3)
    assert not has_stale_based_load_source(blk, UnaryOp(None, "BitwiseNeg", t1), 1, 2)


def test_store_through_resolved_stack_address_of_same_base():
    # after a partial rewrite the store address is already a stack offset while
    # the temporary's definition still reads through r10 (= stack_base-464)
    t = Tmp(None, None, 343, 64)
    defn = Convert(None, 32, 64, False, nor(ld(0x8c), ld(0x90)))
    resolved = BinaryOp(None, "Add", [StackBaseOffset(None, 64, -464), c(0x90)], False)
    use = Store(None, StackBaseOffset(None, 64, -856), rflags(t), 8, "Iend_LE")
    blk = _block([Assignment(None, t, defn), Store(None, resolved, c(0, 32), 4, "Iend_LE"), use])
    knows = lambda key: -464 if key == ("reg", 80, 8) else None   # noqa: E731
    assert has_stale_based_load_source(blk, defn, 0, 2, resolve_base=knows)
    assert has_stale_based_load_source(blk, defn, 0, 2, resolve_base=lambda key: -4640) is False
    assert has_stale_based_load_source(blk, defn, 0, 2) is False              # no resolver: as before
    # a base the resolver knows nothing about is an ordinary pointer: assumed not to alias the stack
    assert has_stale_based_load_source(blk, defn, 0, 2, resolve_base=lambda key: None) is False
    # a base known to be *some* stack address: the store may land on the slot
    assert has_stale_based_load_source(blk, defn, 0, 2, resolve_base=lambda key: MAYBE_STACK) is True
    # a plain StackBaseOffset store that lands on the slot
    blk = _block([Assignment(None, t, defn), Store(None, StackBaseOffset(None, 64, -320), c(0, 32), 4, "Iend_LE"), use])
    assert has_stale_based_load_source(blk, defn, 0, 2, resolve_base=knows)
    # ... or next to it
    blk = _block([Assignment(None, t, defn), Store(None, StackBaseOffset(None, 64, -316), c(0, 32), 4, "Iend_LE"), use])
    assert not has_stale_based_load_source(blk, defn, 0, 2, resolve_base=knows)
    # the base being reassigned in the interval makes its current value meaningless
    blk = _block([Assignment(None, t, defn), Assignment(None, R10, c(0)),
                  Store(None, StackBaseOffset(None, 64, -316), c(0, 32), 4, "Iend_LE"), use])
    assert has_stale_based_load_source(blk, defn, 0, 3, resolve_base=knows)


def test_stack_load_overwritten_through_resolvable_register():
    # the load is already a stack load; the store still goes through r10
    t = Tmp(None, None, 9, 32)
    defn = Load(None, StackBaseOffset(None, 64, -320), 4, "Iend_LE")
    use = Store(None, StackBaseOffset(None, 64, -856), Convert(None, 32, 64, False, t), 8, "Iend_LE")
    knows = lambda key: -464 if key == ("reg", 80, 8) else None   # noqa: E731
    blk = _block([Assignment(None, t, defn), Store(None, at(0x90, swap=False), c(0, 32), 4, "Iend_LE"), use])
    d, u = CodeLocation(0x1000, 0), CodeLocation(0x1000, 2)
    assert has_stale_stack_load_source(blk, defn, d, u, resolve_base=knows)
    assert not has_stale_stack_load_source(blk, defn, d, u)                                 # unchanged without resolver
    assert not has_stale_stack_load_source(blk, defn, d, u, resolve_base=lambda key: None)  # pointer store: permissive
    assert has_stale_stack_load_source(blk, defn, d, u, resolve_base=lambda key: MAYBE_STACK)
    blk = _block([Assignment(None, t, defn), Store(None, at(0x94, swap=False), c(0, 32), 4, "Iend_LE"), use])
    assert not has_stale_stack_load_source(blk, defn, d, u, resolve_base=knows)


def test_a_store_over_part_of_the_slot_it_read():
    """
    samples/smt_no_solve_ultra_vmp: ``STORE(sp-82) = Load(sp-88)``, eight bytes each.  The store changes the top two
    bytes of the slot it read, so the value it stored must not be read back as ``Load(sp-88)`` further down (the
    output had ``v3 = v2; v5 = v7 + v2`` for ``v5 = v7 + v6 % 10``).
    """
    def slot(off):
        return Load(None, StackBaseOffset(None, 64, off), 8, "Iend_LE")

    def put(off, data):
        return Store(None, StackBaseOffset(None, 64, off), data, 8, "Iend_LE")

    defn = slot(-88)
    use = put(-24, BinaryOp(None, "Add", [slot(-90), slot(-82)], False))
    blk = _block([put(-82, defn), use])
    assert _stale(blk, defn, 0, 1)
    # a slot next to it is another matter
    blk = _block([put(-80, defn), use])
    assert not _stale(blk, defn, 0, 1)
    # the value read into a temporary first: the store that reads the temporary is not where the slot was read
    t = Tmp(None, None, 9, 64)
    blk = _block([Assignment(None, t, defn), put(-82, t), use])
    assert _stale(blk, defn, 0, 2)


def test_children_reach_into_flag_helpers():
    t = Tmp(None, None, 7, 64)
    assert _collect_tmp_ids(rflags(t)) == {7}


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
            print("FAIL " + fn.__name__ + "  " + str(e)[:300])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
