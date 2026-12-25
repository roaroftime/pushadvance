"""
Loads from "a static address plus something not known yet" (vm_deobfuscation.indexed_static_loads).

Themida reads its VM registers as ``[context + index]`` with an index it decrypts with a rolling key.  While the
key is not folded, the reaching definitions record no use for such a load, and the whole-CFG dead store removal
deleted the store it reads (samples/newstar_backdoor_themida: the saved-register pointer of the VM context, 64 of
66 times).  The pass now keeps static stores that are in memory where such a load runs; this is the part that
finds the loads.
"""
import sys

import archinfo
import pyvex

from angr.analyses.vm_deobfuscation.vm_deobfuscation import indexed_static_loads

LOW, HIGH = 0xEB0000, 0xF80000
CONTEXT = 0xEB8E1C


def lift(code: bytes):
    return pyvex.lift(code, 0xEC5BF5, archinfo.ArchX86(), opt_level=0)


def found(code: bytes):
    return indexed_static_loads(lift(code), LOW, HIGH)


def test_register_plus_static_address():
    # mov eax, [ebx + 0xeb8e1c]
    loads = found(bytes.fromhex("8b831c8eeb00"))
    assert [base for _, base in loads] == [CONTEXT]
    # the handler as it is: xor edx, [esi]; and edx, 0xffff; add edx, ebx; mov edx, [edx]   with ebx = context
    # (ebx is not a constant in the lifted block: nothing is found until the symbolizer has put the base in)
    assert found(bytes.fromhex("3316" "81e2ffff0000" "01da" "8b12")) == []


def test_after_the_base_has_been_folded_in():
    """The shape the symbolizer leaves: ``t9 = Add32(t7, 0x00eb8e1c); t10 = LDle(t9)``."""
    irsb = lift(bytes.fromhex("3316" "81e2ffff0000" "81c21c8eeb00" "8b12"))   # ... add edx, 0xeb8e1c; mov edx, [edx]
    loads = indexed_static_loads(irsb, LOW, HIGH)
    assert [base for _, base in loads] == [CONTEXT]
    idx = loads[0][0]
    assert isinstance(irsb.statements[idx].data, pyvex.expr.Load)


def test_known_addresses_and_other_bases_are_not_reported():
    assert found(bytes.fromhex("8b05858eeb00")) == []          # mov eax, [0xeb8e85]: the address is known
    assert found(bytes.fromhex("8b4308")) == []                # mov eax, [ebx + 8]: no static address in it
    assert found(bytes.fromhex("8b8424a0000000")) == []        # mov eax, [esp + 0xa0]
    assert found(bytes.fromhex("8b8300004000")) == []          # mov eax, [ebx + 0x400000]: outside the image
    assert found(bytes.fromhex("89831c8eeb00")) == []          # mov [ebx + 0xeb8e1c], eax: a store


def test_base_survives_further_arithmetic():
    # lea eax, [ebx + 0xeb8e1c]; mov eax, [eax + 4]
    loads = found(bytes.fromhex("8d831c8eeb00" "8b4004"))
    assert [base for _, base in loads] == [CONTEXT]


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
