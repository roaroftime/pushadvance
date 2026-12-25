"""Which stack addresses count as handed to someone else.

Upstream's dead-store removal deleted every stack store without a use in the function, including
the fields of a struct whose address is then passed to a call: in samples/newstar_backdoor_vmp
``sa.sin_family = AF_INET; sa.sin_port = htons(1234); ...; bind(s, &sa, 16)`` came out as
``htons(1234); htonl(0); bind(s, &sa, 16)``.  Stores at or above an address that leaves the function
are now kept.  A VM also parks stack addresses in its own context; those must not count, or its
scratch slots become untouchable.
"""
from ailment import Block
from ailment.expression import BinaryOp, Convert, Const, DirtyExpression, Load, Register, StackBaseOffset, \
    VEXCCallExpression
from ailment.statement import Assignment, Store, Call, Return, ConditionalJump
from angr.analyses.decompiler.stack_temp_forwarding import lowest_escaped_stack_offset as lowest, \
    escaped_stack_offsets


def sb(off):
    return StackBaseOffset(None, 64, off)


def c(v, bits=64):
    return Const(None, None, v, bits)


def st(off, data, size=8):
    return Store(None, sb(off), data, size, "Iend_LE")


def call(*args):
    return Call(None, c(0x401000), calling_convention=object(), args=list(args))


def blk(*stmts):
    return [Block(0x1000, 1, statements=list(stmts))]


def test_nothing_escapes():
    assert lowest(blk(st(-0x20, c(1)), Return(None, [Load(None, sb(-0x20), 8, "Iend_LE")]))) is None
    assert lowest(blk(st(-0x20, c(1))), leaving_only=True) is None


def test_call_arguments():
    b = blk(st(-0x274, c(2, 16), 2), call(Register(None, None, 16, 64), sb(-0x274), c(16)), call(sb(-0x100)))
    assert lowest(b) == -0x274 and lowest(b, leaving_only=True) == -0x274
    # through a conversion, or inside an expression that is an argument
    assert lowest(blk(call(Convert(None, 64, 32, False, sb(-0x30)))), leaving_only=True) == -0x30
    assert lowest(blk(call(BinaryOp(None, "Add", [sb(-0x30), c(8)], False, bits=64))), leaving_only=True) == -0x30
    # a call nested in an expression
    nested = Assignment(None, Register(None, None, 16, 64), call(sb(-0x48)))
    assert lowest(blk(nested), leaving_only=True) == -0x48


def test_stored_through_a_pointer_or_returned():
    ptr = Register(None, None, 24, 64)
    assert lowest(blk(Store(None, ptr, sb(-0x50), 8, "Iend_LE")), leaving_only=True) == -0x50
    assert lowest(blk(Store(None, c(0x404000), sb(-0x58), 8, "Iend_LE")), leaving_only=True) == -0x58
    assert lowest(blk(Return(None, [sb(-0x60)])), leaving_only=True) == -0x60


def test_addresses_parked_in_the_frame_do_not_leave():
    """What a VM does with a saved stack pointer: stack address into a stack slot, arithmetic, comparisons."""
    b = blk(
        st(-0x3a0, sb(-0x390)),                                                 # saved in the VM context
        Assignment(None, Register(None, None, 40, 64), sb(-0x380)),             # kept in a register
        ConditionalJump(None, BinaryOp(None, "CmpEQ", [sb(-0x370), c(0)], False, bits=1), c(1), c(2)),
        Assignment(None, Register(None, None, 16, 64),
                   Load(None, BinaryOp(None, "Add", [sb(-0x360), Register(None, None, 24, 64)], False, bits=64), 4,
                        "Iend_LE")),
        call(sb(-0x100)),
    )
    assert lowest(b) == -0x390, "every value use counts for the cautious callers"
    assert lowest(b, leaving_only=True) == -0x100


def test_all_offsets():
    b = blk(call(sb(-0x2cc), sb(-0x284)), call(sb(-0x274)), call(sb(-0x264)), call(sb(-0xd4)), st(-0x10, sb(-0x8)))
    assert escaped_stack_offsets(b, leaving_only=True) == {-0x2cc, -0x284, -0x274, -0x264, -0xd4}
    assert escaped_stack_offsets(b) == {-0x2cc, -0x284, -0x274, -0x264, -0xd4, -0x8}


def test_loads_and_stores_of_slots_are_not_address_uses():
    b = blk(st(-0x20, Load(None, sb(-0x28), 8, "Iend_LE")), call(Load(None, sb(-0x20), 8, "Iend_LE")))
    assert lowest(b) is None and lowest(b, leaving_only=True) is None


def test_bases_of_indexed_accesses():
    from angr.analyses.decompiler.stack_temp_forwarding import indexed_stack_bases
    from angr.analyses.decompiler.ail_simplifier import AILSimplifier

    idx = BinaryOp(None, "Mul", [Register(None, None, 32, 64), c(4)], False, bits=64)
    array_store = Store(None, BinaryOp(None, "Add", [idx, sb(-0x5c)], False, bits=64), c(1, 32), 4, "Iend_LE")
    array_load = Assignment(None, Register(None, None, 16, 64),
                            Load(None, BinaryOp(None, "Add", [sb(-0x58), idx], False, bits=64), 8, "Iend_LE"))
    cookie = st(-0x8, BinaryOp(None, "Xor", [c(0x636F6F6B), sb(-0x4)], False, bits=64))
    b = blk(st(-0x6c, c(2, 16), 2), array_store, array_load, cookie, call(sb(-0x6c), c(16)),
            Assignment(None, Register(None, None, 24, 64), sb(-0x30)))
    # only what an address is computed from counts: not a direct access, not a stored or assigned address
    assert indexed_stack_bases(b) == {-0x5c, -0x58}
    # of the object passed to the call, the field that is stored is protected ...
    end = AILSimplifier._end_of_highest_escaped_object
    assert end(b, {-0x6c}) == -0x6a
    assert end(b, {-0x100, -0x6c}) == -0x6a
    # ... and the fields after it, never past where the array begins
    fields = blk(st(-0x6c, c(2, 16), 2), st(-0x6a, c(0x4d2, 16), 2), st(-0x68, c(0, 32), 4), st(-0x5c, c(7, 32), 4),
                 array_store, call(sb(-0x6c), c(16)))
    assert end(fields, {-0x6c}) == -0x64
    assert end(blk(st(-0x6c, c(2, 16), 2), st(-0x6a, c(0x4d2, 16), 2), call(sb(-0x6c), c(16))), {-0x6c}) == -0x68
    # nothing stored above the highest object handed out: only what lies below it is protected
    assert end(b, {-0x40}) == -0x40
    assert end(blk(cookie, call(sb(-0x108))), {-0x108}) == -0x108
    assert end(b, set()) is None


def test_the_highest_object_handed_out_is_not_everything_above_it():
    """
    samples/huffman_vmp: two arrays are passed to calls, the higher one at -1032; the next address the function
    indexes into is at -56, and from -256 up lies the scratch area of the VM.  Taking the object to reach up to
    -56 made 592 scratch stores untouchable.
    """
    from angr.analyses.decompiler.ail_simplifier import AILSimplifier
    end = AILSimplifier._end_of_highest_escaped_object

    idx = BinaryOp(None, "Mul", [Register(None, None, 32, 64), c(4)], False, bits=64)
    indexed = Store(None, BinaryOp(None, "Add", [idx, sb(-56)], False, bits=64), c(1, 32), 4, "Iend_LE")
    scratch = [st(off, c(0x202, 32), 4) for off in range(-256, -180, 4)]
    b = blk(*scratch, indexed, call(sb(-2056), c(0x400)), call(sb(-1032), c(0x400)))
    assert end(b, {-2056, -1032}) == -1032
    # a struct has fields nobody sets: STARTUPINFO between cb and dwFlags (44 bytes)
    si = blk(st(-0x2cc, c(68, 32), 4), st(-0x2cc + 0x2c, c(257, 32), 4), st(-0x2cc + 0x30, c(0, 16), 2),
             indexed, call(sb(-0x2cc)))
    assert end(si, {-0x2cc}) == -0x2cc + 0x32
    # a slot the function reads back itself is not a field only the callee looks at
    read_back = Assignment(None, Register(None, None, 16, 64), Load(None, sb(-0x2cc + 0x2c), 4, "Iend_LE"))
    assert end(blk(*si[0].statements, read_back), {-0x2cc}) == -0x2cc + 4


def test_flag_words_are_not_addresses():
    """
    samples/hunatcha_themida: the VM saves the flags of ``add esp, 8`` in its context, at a static address.  That
    word is computed from the stack pointer but is not a pointer, and counting it made every scratch slot above
    it untouchable (267 lines of output instead of 32).
    """
    flags = DirtyExpression(None, VEXCCallExpression(None, "x86g_calculate_eflags_all",
                                                     (c(3, 32), sb(-0x41c), c(8, 32), c(0, 32)), bits=32), bits=32)
    word = BinaryOp(None, "Or", [flags, c(0x202, 32)], False, bits=32)
    b = blk(Store(None, c(0x4260bed), word, 4, "Iend_LE"), call(sb(-0x314), c(0x100)))
    assert lowest(b, leaving_only=True) == -0x314
    assert lowest(b) == -0x41c, "every value use counts for the cautious callers"
    cond = VEXCCallExpression(None, "amd64g_calculate_condition", (c(4), c(3), sb(-0x90), c(8), c(0)), bits=64)
    assert lowest(blk(Return(None, [cond])), leaving_only=True) is None
    # neither is the outcome of a comparison
    same = BinaryOp(None, "CmpEQ", [sb(-0x70), Register(None, None, 24, 64)], False, bits=1)
    assert lowest(blk(call(same), Store(None, c(0x404000), Convert(None, 1, 32, False, same), 4, "Iend_LE")),
                  leaving_only=True) is None
    # a helper that hands back an address is still one
    seg = VEXCCallExpression(None, "x86g_use_seg_selector", (c(0), c(0), c(0), sb(-0x50)), bits=64)
    assert lowest(blk(Store(None, c(0x404000), seg, 8, "Iend_LE")), leaving_only=True) == -0x50


def test_static_stores_when_the_globals_are_the_functions_own():
    """
    samples/newstar_infect_themida: Themida keeps its context at static addresses and saves the stack pointer in
    it at every turn.  Where the function's stores to static addresses are its own business (the decompiler's
    ``allow_global_dead_ass_elim``), an address stored at one has not left the function.
    """
    ptr = Register(None, None, 24, 64)
    b = blk(Store(None, c(0x5851ac), sb(-0x394), 8, "Iend_LE"),         # parked in the VM context
            Store(None, ptr, sb(-0x50), 8, "Iend_LE"),                  # stored through a pointer
            call(sb(-0x100)))
    assert escaped_stack_offsets(b, leaving_only=True) == {-0x394, -0x100, -0x50}
    assert escaped_stack_offsets(b, leaving_only=True, static_stores_leave=False) == {-0x100, -0x50}
    assert lowest(b, leaving_only=True, static_stores_leave=False) == -0x100
    assert lowest(b, static_stores_leave=False) == -0x394, "every value use counts for the cautious callers"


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
            print("FAIL " + fn.__name__ + "  " + str(e)[:400])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
