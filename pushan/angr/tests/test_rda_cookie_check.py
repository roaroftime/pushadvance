"""
Reaching definitions of VEX: the check of the stack cookie changes no register.

``__security_check_cookie`` compares ecx with the cookie and returns, and the compiler counts on that: the
``xor eax, eax`` of a ``return 0`` comes before the check.  Treated as an ordinary call, the check redefines eax,
the ``xor`` is left without a use and the VM front end's dead assignment elimination removes the return value
(samples/newstar_infect_themida returned whatever the last handler had left in eax).
"""
import logging
import sys

import pyvex

import angr
from angr.knowledge_plugins.key_definitions.constants import OP_AFTER

logging.disable(logging.CRITICAL)


def statements(irsb, offset):
    return [idx for idx, stmt in enumerate(irsb.statements) if isinstance(stmt, pyvex.stmt.Put) and stmt.offset == offset]


XOR_EAX = bytes.fromhex("33c0")               # xor eax, eax
CALL_NEXT = bytes.fromhex("e800000000")       # call the next instruction
EAX = 8


def eax_after_a_call(display_name):
    """Which statements define the eax that is live after ``xor eax, eax; call f``, f hooked under a name."""
    code = XOR_EAX + CALL_NEXT + bytes.fromhex("c3")
    project = angr.load_shellcode(code, arch="x86", load_address=0x1000, start_offset=0)
    stub = angr.SIM_PROCEDURES["stubs"]["Nop"](project=project, display_name=display_name,
                                               prototype="void x(int a)")
    project.hook(0x1000 + len(XOR_EAX) + len(CALL_NEXT), stub)
    irsb = pyvex.lift(XOR_EAX + CALL_NEXT, 0x1000, project.arch, opt_level=0)
    block = angr.Block(0x1000, project=project, vex=irsb)
    rd = project.analyses.ReachingDefinitions(block, track_tmps=True, track_consts=False,
                                              observation_points=[("node", 0x1000, OP_AFTER)])
    live = rd.one_result
    defs = set()
    for values in live.register_definitions.load(EAX, size=4).values():
        for value in values:
            defs |= set(live.extract_defs(value))
    return irsb, {d.codeloc.stmt_idx for d in defs}


def test_the_cookie_check_changes_no_register():
    """``return 0`` is ``xor eax, eax`` before the check of the stack cookie; the zero has to survive the call."""
    irsb, defined_at = eax_after_a_call("security_check_cookie")
    put_eax = statements(irsb, EAX)
    assert put_eax and defined_at == {put_eax[-1]}, (defined_at, put_eax)
    # any other callee may return something in eax
    irsb, defined_at = eax_after_a_call("some_function")
    assert statements(irsb, EAX)[-1] not in defined_at, defined_at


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
