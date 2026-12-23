"""``(0 CONCAT n) /m 10`` is ``n / 10`` and its high half ``n % 10``."""
from ailment.expression import BinaryOp, Convert, Const, Tmp
from angr.analyses.decompiler.peephole_optimizations import EXPR_OPTS
from angr.analyses.decompiler.peephole_optimizations.divmod_of_zero_extended import DivModOfZeroExtended

OPT = DivModOfZeroExtended(None, None)


def var(n, bits=64):
    return Tmp(None, None, n, bits)


def c(v, bits):
    return Const(None, None, v, bits)


def concat(hi, lo):
    return BinaryOp(None, "Concat", [hi, lo], False)


def divmod_(a, b, signed=False):
    return BinaryOp(None, "DivMod", [a, b], signed, bits=a.bits)


def low(e, n=64):
    return Convert(None, 2 * n, n, False, e)


def high(e, n=64):
    return Convert(None, 2 * n, n, False, BinaryOp(None, "Shr", [e, c(n, 8)], False, bits=2 * n))


x = var(0)


def test_registered():
    assert DivModOfZeroExtended in EXPR_OPTS


def test_shapes_of_smt_no_solve_vmp():
    dm = divmod_(concat(c(0, 64), x), c(10, 128))
    assert dm.bits == 128
    q = OPT.optimize(low(dm))
    assert q.op == "Div" and q.operands[0] is x and q.operands[1].value == 10 and q.operands[1].bits == 64
    assert q.bits == 64 and q.signed is False
    r = OPT.optimize(high(dm))
    assert r.op == "Mod" and r.operands[0] is x and r.operands[1].value == 10 and r.bits == 64


def test_other_spellings_of_the_operands():
    y = var(1)
    zext = lambda e, n=64: Convert(None, n, 2 * n, False, e)
    # zero extension by conversion instead of concatenation, variable divisor of either width
    assert OPT.optimize(low(divmod_(zext(x), zext(y)))).operands[1] is y
    dm = BinaryOp(None, "DivMod", [concat(c(0, 64), x), y], False, bits=128)
    assert OPT.optimize(high(dm)).operands[1] is y
    # 32-bit code: DivModU64to32
    x32 = var(2, 32)
    r = OPT.optimize(high(divmod_(concat(c(0, 32), x32), c(7, 64)), n=32))
    assert r.op == "Mod" and r.bits == 32 and r.operands[1].bits == 32


def test_agrees_with_the_machine():
    """The identity itself, for 8-bit operands: every dividend and divisor."""
    for a in range(256):
        for d in range(1, 256):
            wide = ((a % d) << 8) | (a // d)          # what DivModU16to8 returns for the dividend 0:a
            assert wide & 0xFF == a // d and (wide >> 8) & 0xFF == a % d
    # and where the high half is not zero the single-width results differ, which is why it is required
    a, d = 0x1234, 0x56
    assert (a // d) & 0xFF != (a & 0xFF) // d


def test_left_alone():
    y = var(1)
    dm = divmod_(concat(c(0, 64), x), c(10, 128))
    assert OPT.optimize(low(divmod_(concat(c(0, 64), x), c(10, 128), signed=True))) is None       # signed
    assert OPT.optimize(low(divmod_(concat(y, x), c(10, 128)))) is None                            # real 128-bit dividend
    assert OPT.optimize(low(divmod_(concat(c(1, 64), x), c(10, 128)))) is None
    assert OPT.optimize(low(divmod_(concat(c(0, 64), x), c(0, 128)))) is None                      # division by zero
    assert OPT.optimize(low(divmod_(concat(c(0, 64), x), c(1 << 64, 128)))) is None                # divisor too wide
    sext = Convert(None, 64, 128, True, x)
    assert OPT.optimize(low(divmod_(sext, c(10, 128)))) is None                                    # sign extension
    shifted = Convert(None, 128, 64, False, BinaryOp(None, "Shr", [dm, c(32, 8)], False, bits=128))
    assert OPT.optimize(shifted) is None                                                           # not the high half
    assert OPT.optimize(Convert(None, 64, 128, False, x)) is None
    assert OPT.optimize(low(BinaryOp(None, "Div", [concat(c(0, 64), x), c(10, 128)], False, bits=128))) is None


def test_tags_survive():
    dm = divmod_(concat(c(0, 64), x), c(10, 128))
    e = Convert(5, 128, 64, False, dm, ins_addr=0x4010)
    r = OPT.optimize(e)
    assert r.idx == 5 and r.tags.get("ins_addr") == 0x4010


def test_fewer_bits_wanted_than_the_operation_has():
    """samples/netsky1_vmp: ``cProcesses = iCbneeded / sizeof(DWORD)`` on 32-bit values, divided in 64 bits."""
    n32 = var(5, 32)
    zext = Convert(None, 32, 64, False, n32)
    dm = divmod_(concat(c(0, 64), zext), c(4, 128))
    q = OPT.optimize(Convert(None, 128, 32, False, dm))
    assert isinstance(q, BinaryOp) and q.op == "Div" and q.bits == 32
    assert q.operands[0] is n32 and q.operands[1].value == 4 and q.operands[1].bits == 32
    r = OPT.optimize(Convert(None, 128, 32, False, BinaryOp(None, "Shr", [dm, c(64, 8)], False, bits=128)))
    assert r.op == "Mod" and r.bits == 32 and r.operands[0] is n32
    # variable divisor that is a zero extension as well
    d32 = var(6, 32)
    dm = divmod_(concat(c(0, 64), zext), Convert(None, 32, 64, False, d32))
    q = OPT.optimize(Convert(None, 128, 32, False, dm))
    assert q.op == "Div" and q.bits == 32 and q.operands[0] is n32 and q.operands[1] is d32
    # the dividend is a full 64-bit value: the division stays 64-bit and its result is truncated
    dm = divmod_(concat(c(0, 64), x), c(4, 128))
    q = OPT.optimize(Convert(None, 128, 32, False, dm))
    assert isinstance(q, Convert) and q.from_bits == 64 and q.to_bits == 32
    assert q.operand.op == "Div" and q.operand.bits == 64 and q.operand.operands[0] is x
    # a divisor that does not fit in 32 bits: the 32-bit division would be a different one
    dm = divmod_(concat(c(0, 64), zext), c(1 << 40, 128))
    q = OPT.optimize(Convert(None, 128, 32, False, dm))
    assert isinstance(q, Convert) and q.operand.bits == 64 and q.operand.operands[1].value == 1 << 40
    # widening conversions are not this rule's business
    assert OPT.optimize(Convert(None, 64, 128, False, x)) is None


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
            print("FAIL " + fn.__name__ + "  " + str(e)[:600])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
