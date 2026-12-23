"""Which stack addresses count as handed to someone else.

Upstream's dead-store removal deleted every stack store without a use in the function, including
the fields of a struct whose address is then passed to a call: in samples/newstar_backdoor_vmp
``sa.sin_family = AF_INET; sa.sin_port = htons(1234); ...; bind(s, &sa, 16)`` came out as
``htons(1234); htonl(0); bind(s, &sa, 16)``.  Stores at or above an address that leaves the function
are now kept.  A VM also parks stack addresses in its own context; those must not count, or its
scratch slots become untouchable.
"""
from ailment import Block
from ailment.expression import BinaryOp, Convert, Const, Load, Register, StackBaseOffset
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
