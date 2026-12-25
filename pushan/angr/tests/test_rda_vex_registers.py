"""
Reaching definitions of VEX: a read that is wider than what has been written.

    movzx cx, byte ptr [edi]     PUT(cx) = t2
    test  ecx, 0x16ba758c        t27 = GET:I32(ecx)
    not   cl                     t48 = GET:I8(cl)

Only cx has a definition when ecx is read.  The engine used to give the whole of ecx an external definition at
that point, which replaced the one of cx: the read of cl then used the external definition, ``PUT(cx)`` was left
without a use, and the VM front end's dead assignment elimination, which trusts the uses, removed it.  In
samples/cairuh_vmp that is the operand of the handler that negates the byte ``kaza[strlen(kaza) - 1]`` before it is
compared with '/': the handler went on to negate whatever junk the previous handler had left in ecx.
"""
import logging
import sys

import pyvex

import angr
from angr.knowledge_plugins.key_definitions import atoms
from angr.knowledge_plugins.key_definitions.constants import OP_AFTER

logging.disable(logging.CRITICAL)

MOVZX_CX = bytes.fromhex("660fb60f")          # movzx cx, byte ptr [edi]
TEST_ECX = bytes.fromhex("f7c18c75ba16")      # test ecx, 0x16ba758c
NOT_CL = bytes.fromhex("f6d1")                # not cl
MOV_ECX = bytes.fromhex("b978563412")         # mov ecx, 0x12345678
MOV_CH = bytes.fromhex("b507")                # mov ch, 7
ECX = 12


def analyse(code, opt_level=0):
    project = angr.load_shellcode(code, arch="x86", load_address=0x1000, start_offset=0)
    irsb = pyvex.lift(code, 0x1000, project.arch, opt_level=opt_level)
    block = angr.Block(0x1000, project=project, vex=irsb)
    rd = project.analyses.ReachingDefinitions(block, track_tmps=True, track_consts=False,
                                              observation_points=[("node", 0x1000, OP_AFTER)])
    return irsb, rd


def statements(irsb, kind, offset, size=None):
    found = []
    for idx, stmt in enumerate(irsb.statements):
        if kind == "put" and isinstance(stmt, pyvex.stmt.Put) and stmt.offset == offset:
            found.append(idx)
        elif kind == "get" and isinstance(stmt, pyvex.stmt.WrTmp) and isinstance(stmt.data, pyvex.expr.Get) \
                and stmt.data.offset == offset:
            if size is None or stmt.data.result_size(irsb.tyenv) == size:
                found.append(idx)
    return found


def uses_of_put(rd, stmt_idx):
    uses = set()
    found = False
    for d in rd.all_definitions:
        if isinstance(d.atom, atoms.Register) and not d.dummy and d.codeloc.stmt_idx == stmt_idx:
            found = True
            uses |= {u.stmt_idx for u in rd.all_uses.get_uses(d)}
    assert found, "no definition recorded at statement %d" % stmt_idx
    return uses


def test_wide_read_keeps_the_partial_definition():
    irsb, rd = analyse(MOVZX_CX + TEST_ECX + NOT_CL)
    put_cx = statements(irsb, "put", ECX)[0]
    wide = statements(irsb, "get", ECX, 32)
    narrow = statements(irsb, "get", ECX, 8)
    assert wide and narrow
    uses = uses_of_put(rd, put_cx)
    assert narrow[0] in uses, "the read of cl does not use PUT(cx): %s" % sorted(uses)
    assert wide[0] in uses, "the read of ecx does not use PUT(cx): %s" % sorted(uses)


def test_bytes_nobody_wrote_come_from_outside():
    irsb, rd = analyse(MOVZX_CX + TEST_ECX)
    wide = statements(irsb, "get", ECX, 32)[0]
    external = [d for d in rd.all_definitions
                if isinstance(d.atom, atoms.Register) and d.codeloc.stmt_idx is None
                and wide in {u.stmt_idx for u in rd.all_uses.get_uses(d)}]
    # the upper half of ecx, and only that
    assert [(d.atom.reg_offset, d.atom.size) for d in external] == [(ECX + 2, 2)], \
        [(d.atom.reg_offset, d.atom.size) for d in external]


def test_two_pieces_with_a_gap():
    # cl is not written, ch is, the upper half is not
    irsb, rd = analyse(MOV_CH + TEST_ECX)
    put_ch = statements(irsb, "put", ECX + 1)[0]
    wide = statements(irsb, "get", ECX, 32)[0]
    assert wide in uses_of_put(rd, put_ch)
    external = sorted((d.atom.reg_offset, d.atom.size) for d in rd.all_definitions
                      if isinstance(d.atom, atoms.Register) and d.codeloc.stmt_idx is None
                      and wide in {u.stmt_idx for u in rd.all_uses.get_uses(d)})
    assert external == [(ECX, 1), (ECX + 2, 2)], external


def test_fully_defined_and_undefined_reads_are_as_before():
    # everything written: the full definition is used, nothing external
    irsb, rd = analyse(MOV_ECX + TEST_ECX + NOT_CL)
    put_ecx = statements(irsb, "put", ECX)[0]
    uses = uses_of_put(rd, put_ecx)
    assert statements(irsb, "get", ECX, 32)[0] in uses and statements(irsb, "get", ECX, 8)[0] in uses
    # nothing written: one external definition of what is read
    irsb, rd = analyse(TEST_ECX)
    wide = statements(irsb, "get", ECX, 32)[0]
    external = [(d.atom.reg_offset, d.atom.size) for d in rd.all_definitions
                if isinstance(d.atom, atoms.Register) and d.codeloc.stmt_idx is None
                and wide in {u.stmt_idx for u in rd.all_uses.get_uses(d)}]
    assert external == [(ECX, 4)], external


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
