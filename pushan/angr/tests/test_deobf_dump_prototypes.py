"""
Prototypes in the decompilation dump (vm_deobfuscation/deobf_writer.py).

samples/huffman_vmp declares its callees with ``SimTypePointer(SimTypeTop(label="heap_t*"))`` for an opaque handle
and with ``None`` for "returns nothing".  The writer found no C declaration that parses back to the same shape for
either, stored the prototype as null, and the dump could not be decompiled again: without a prototype the
function's calling convention is analysed, which lifts blocks that only exist in the dump.
"""
import sys

import archinfo

from angr.sim_type import SimTypeFunction, SimTypeInt, SimTypeLong, SimTypePointer, SimTypeTop, parse_signature
from angr.analyses.vm_deobfuscation.deobf_writer import _Writer


class _Factory:
    @staticmethod
    def _default_cc(arch):
        return None


class _Project:
    arch = archinfo.ArchX86()
    factory = _Factory()


def render(proto):
    writer = _Writer(_Project())
    return writer._prototype(proto.with_arch(_Project.arch)), writer.unrendered_prototypes


def shape(decl):
    parsed = parse_signature(decl, arch=_Project.arch)
    return [type(a).__name__ for a in parsed.args], type(parsed.returnty).__name__


def test_pointer_to_any_type():
    decl, lost = render(SimTypeFunction([SimTypeInt(), SimTypePointer(SimTypeLong(), label="long *")],
                                        SimTypePointer(SimTypeTop(label="heap_t*"))))
    assert decl is not None and not lost
    assert shape(decl) == (["SimTypeInt", "SimTypePointer"], "SimTypePointer")


def test_returns_nothing():
    for proto in (SimTypeFunction([SimTypePointer(SimTypeTop(), label="heap_t *"), SimTypeInt()], None),
                  SimTypeFunction([SimTypePointer(SimTypeTop(), label="heap_t *")], None)):
        decl, lost = render(proto)
        assert decl is not None and not lost, proto
        args, ret = shape(decl)
        assert args[0] == "SimTypePointer" and ret == "SimTypeBottom", decl


def test_plain_prototypes_as_before():
    decl, lost = render(SimTypeFunction([SimTypePointer(SimTypeTop(), label="heap_t *")], SimTypeInt()))
    assert decl is not None and not lost and shape(decl) == (["SimTypePointer"], "SimTypeInt")
    decl, lost = render(SimTypeFunction([SimTypeInt(), SimTypeInt()], SimTypeInt()))
    assert decl == "int (f)(int, int)" and not lost


if __name__ == "__main__":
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
