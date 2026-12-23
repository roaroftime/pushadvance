"""Two conversions in a row are folded into one only where one conversion means the same.

Upstream folded every pair, including ``(unsigned long long)(unsigned int)x`` to ``x``: the mask was lost.
Every pair of widths and signs is checked against evaluation here.
"""
import itertools

from ailment.expression import Convert, Tmp, BinaryOp
from angr.analyses.decompiler.peephole_optimizations import EXPR_OPTS
from angr.analyses.decompiler.peephole_optimizations.remove_cascading_conversions import RemoveCascadingConversions

OPT = RemoveCascadingConversions(None, None)
WIDTHS = (8, 16, 32, 64)
VALUES = (0, 1, 0x7F, 0x80, 0xFF, 0x1234, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x123456789ABCDEF0,
          0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0xDEADBEEFCAFEF00D)


def ev(e, x):
    if isinstance(e, Tmp):
        return x & ((1 << e.bits) - 1)
    assert isinstance(e, Convert), type(e).__name__
    v = ev(e.operand, x)
    if e.to_bits <= e.from_bits:
        return v & ((1 << e.to_bits) - 1)
    if e.is_signed and v >> (e.from_bits - 1):
        v |= ((1 << e.to_bits) - 1) ^ ((1 << e.from_bits) - 1)
    return v


def conv(a, b, signed, operand):
    return Convert(None, a, b, signed, operand)


def test_registered():
    assert RemoveCascadingConversions in EXPR_OPTS


def test_every_pair_of_integer_conversions():
    folded = kept = 0
    for a, b, c in itertools.product(WIDTHS, repeat=3):
        for s_in, s_out in itertools.product((False, True), repeat=2):
            x = Tmp(None, None, 0, a)
            e = conv(b, c, s_out, conv(a, b, s_in, x))
            r = OPT.optimize(e)
            if r is None:
                kept += 1
                # exactly the pairs that are not one conversion: the low bits re-extended, or sign then zero
                assert (b < a and c > b) or (b > a and c > b and s_in and not s_out), (a, b, c, s_in, s_out)
                continue
            folded += 1
            assert r.bits == c, (a, b, c, s_in, s_out, r)
            assert not (isinstance(r, Convert) and isinstance(r.operand, Convert))
            for v in VALUES:
                assert ev(e, v) == ev(r, v), (a, b, c, s_in, s_out, hex(v), str(e), str(r))
    assert folded > 80 and kept > 30, (folded, kept)


def test_truncation_then_extension_keeps_its_meaning():
    """The pairs upstream got wrong."""
    x = Tmp(None, None, 0, 64)
    mask = conv(32, 64, False, conv(64, 32, False, x))          # x & 0xffffffff
    assert OPT.optimize(mask) is None
    assert ev(mask, 0x1_2345_6789) == 0x2345_6789
    sext = conv(32, 64, True, conv(64, 32, False, x))           # (long long)(int)x
    assert OPT.optimize(sext) is None
    assert ev(sext, 0x1_8000_0000) == 0xFFFF_FFFF_8000_0000
    y = Tmp(None, None, 1, 32)
    assert OPT.optimize(conv(16, 32, False, conv(32, 16, False, y))) is None
    # sign extension followed by zero extension is not one conversion either
    z = Tmp(None, None, 2, 8)
    both = conv(16, 32, False, conv(8, 16, True, z))
    assert OPT.optimize(both) is None and ev(both, 0x80) == 0x0000FF80


def test_the_usual_cases():
    x32 = Tmp(None, None, 0, 32)
    r = OPT.optimize(conv(64, 32, False, conv(32, 64, False, x32)))       # widened and cut back
    assert r is x32
    r = OPT.optimize(conv(64, 32, False, conv(32, 64, True, x32)))
    assert r is x32
    r = OPT.optimize(conv(64, 8, False, conv(32, 64, True, x32)))         # cut below the original
    assert isinstance(r, Convert) and (r.from_bits, r.to_bits) == (32, 8) and r.operand is x32
    x8 = Tmp(None, None, 1, 8)
    r = OPT.optimize(conv(32, 64, True, conv(8, 32, False, x8)))          # zero extension, then any extension
    assert (r.from_bits, r.to_bits, r.is_signed) == (8, 64, False)
    r = OPT.optimize(conv(32, 64, True, conv(8, 32, True, x8)))
    assert (r.from_bits, r.to_bits, r.is_signed) == (8, 64, True)
    r = OPT.optimize(conv(64, 16, False, conv(8, 64, True, x8)))          # widened less far: still signed
    assert (r.from_bits, r.to_bits, r.is_signed) == (8, 16, True)
    x64 = Tmp(None, None, 2, 64)
    r = OPT.optimize(conv(32, 8, False, conv(64, 32, False, x64)))        # truncated twice
    assert (r.from_bits, r.to_bits) == (64, 8) and r.operand is x64


def test_left_alone():
    x = Tmp(None, None, 0, 32)
    assert OPT.optimize(conv(32, 64, False, x)) is None
    assert OPT.optimize(conv(32, 64, False, BinaryOp(None, "Add", [x, x], False, bits=32))) is None
    # widths that do not chain
    assert OPT.optimize(conv(32, 64, False, conv(32, 16, False, x))) is None
    # floating point conversions are not this rule's business
    f = Convert(None, 32, 64, False, conv(64, 32, False, Tmp(None, None, 1, 64)),
                from_type=Convert.TYPE_INT, to_type=Convert.TYPE_FP)
    assert OPT.optimize(f) is None
    g = conv(64, 32, False, Convert(None, 32, 64, False, x, from_type=Convert.TYPE_FP, to_type=Convert.TYPE_INT))
    assert OPT.optimize(g) is None


def test_tags_and_idx_survive():
    x = Tmp(None, None, 0, 8)
    e = Convert(9, 32, 64, False, conv(8, 32, False, x), ins_addr=0x4010)
    r = OPT.optimize(e)
    assert r.idx == 9 and r.tags.get("ins_addr") == 0x4010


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
