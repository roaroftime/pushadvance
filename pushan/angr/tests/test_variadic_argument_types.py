"""The arguments a format string asks for get the types it asks for.

Upstream made every one an ``int``; the argument expression is cut to the width of its type, so
``scanf("%llu", &n)`` was printed as ``scanf("%llu", (unsigned int)&n)``.
"""
import archinfo

from angr.analyses.decompiler.callsite_maker import CallSiteMaker
from angr.sim_type import SimTypePointer, SimTypeChar, SimTypeInt, SimTypeLongLong, SimTypeBottom


class _Spec:
    def __init__(self, text, signed=True):
        self.string = text
        self.signed = signed


class _Func:
    def __init__(self, name):
        self.name = name


class _Project:
    def __init__(self, arch):
        self.arch = arch


class _Self:
    def __init__(self, arch):
        self.project = _Project(arch)


AMD64, X86 = archinfo.ArchAMD64(), archinfo.ArchX86()


def types(name, *specs, arch=AMD64):
    return CallSiteMaker._variadic_argument_types(_Self(arch), _Func(name), list(specs))


def test_scanf_arguments_are_pointers():
    (t,) = types("scanf", _Spec(b"llu", signed=False))
    assert isinstance(t, SimTypePointer) and isinstance(t.pts_to, SimTypeLongLong) and not t.pts_to.signed
    assert t.size == 64
    d, s, f = types("__isoc99_sscanf", _Spec(b"d"), _Spec(b"s"), _Spec(b"f"))
    assert isinstance(d, SimTypePointer) and isinstance(d.pts_to, SimTypeInt)
    assert isinstance(s, SimTypePointer) and isinstance(s.pts_to, SimTypeChar)
    assert isinstance(f, SimTypePointer) and isinstance(f.pts_to, SimTypeBottom)
    # 32-bit code: a pointer is 32 bits there
    (t,) = types("scanf", _Spec(b"d"), arch=X86)
    assert isinstance(t, SimTypePointer) and t.size == 32


def test_printf_strings_pointers_and_wide_integers():
    s, p, n = types("printf", _Spec(b"s"), _Spec(b"p"), _Spec(b"n"))
    assert isinstance(s, SimTypePointer) and isinstance(s.pts_to, SimTypeChar) and s.size == 64
    assert isinstance(p, SimTypePointer) and isinstance(n, SimTypePointer)
    for text in (b"lld", b"llu", b"llx", b"zu", b"jd", b"td", b"I64d", b"016llx"):
        (t,) = types("printf", _Spec(text))
        assert isinstance(t, SimTypeLongLong) and t.size == 64, text
    (u,) = types("printf", _Spec(b"llu", signed=False))
    assert not u.signed
    # upper-case conversions
    (t,) = types("sprintf", _Spec(b"llX"))
    assert isinstance(t, SimTypeLongLong)


def test_printf_plain_integers_stay_int():
    for text in (b"d", b"u", b"x", b"c", b"5d", b"-3i", b"ld", b"lu", b"hd", b"hhu"):
        (t,) = types("printf", _Spec(text))
        assert isinstance(t, SimTypeInt) and t.size == 32, text
    # floating point keeps the old treatment
    (t,) = types("printf", _Spec(b"f"))
    assert isinstance(t, SimTypeInt)
    # on a 32-bit target a 64-bit integer does not fit one argument slot; left as it was
    (t,) = types("printf", _Spec(b"lld"), arch=X86)
    assert isinstance(t, SimTypeInt)


def test_one_type_per_specifier_in_order():
    ts = types("printf", _Spec(b"s"), _Spec(b"d"), _Spec(b"lld"), _Spec(b"p"))
    assert [type(t).__name__ for t in ts] == ["SimTypePointer", "SimTypeInt", "SimTypeLongLong", "SimTypePointer"]
    assert types("printf") == []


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
