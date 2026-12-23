"""The AIL propagator handles LogicalOr like LogicalAnd.

It had a handler for LogicalAnd only.  An expression containing ``a || b`` evaluated to None and the
handler of the enclosing expression dereferenced it; samples/newstar_infect_vmp died in the block
simplifier on ``t304 = Conv(1->32, (t420 == 0) || (t420 == 0))``.
"""
from ailment import Block
from ailment.expression import BinaryOp, Convert, Const, Tmp, Register, Load, StackBaseOffset
from ailment.statement import Assignment, Store


def _project():
    import angr
    return angr.load_shellcode(b"\xc3", arch="amd64", start_offset=0, load_address=0x400000)


def _cmp(a, b):
    return BinaryOp(None, "CmpEQ", [a, b], False, bits=1)


def _logical(op, a, b):
    return BinaryOp(None, op, [a, b], False, bits=1)


def _simplify(stmts):
    proj = _project()
    return proj.analyses.AILBlockSimplifier(Block(0x400010, 1, statements=stmts), 0x400000).result_block


def _block(op):
    eax = lambda: Register(None, None, 16, 32, reg_name="eax")
    zero = lambda: Const(None, None, 0, 32)
    cond = _logical(op, _cmp(eax(), zero()), _cmp(Load(None, StackBaseOffset(None, 64, -0x20), 4, "Iend_LE"), zero()))
    return [
        Assignment(0, Tmp(None, None, 304, 32), Convert(None, 1, 32, False, cond), ins_addr=0x400010),
        Store(1, StackBaseOffset(None, 64, -0x30), Tmp(None, None, 304, 32), 4, "Iend_LE", ins_addr=0x400014),
    ]


def test_logical_or_inside_a_conversion():
    out = _simplify(_block("LogicalOr"))
    assert "||" in str(out.statements) or "LogicalOr" in str(out.statements)


def test_logical_and_still_works():
    out = _simplify(_block("LogicalAnd"))
    assert "&&" in str(out.statements) or "LogicalAnd" in str(out.statements)


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS " + fn.__name__)
        except Exception as e:  # pylint:disable=broad-except
            failed += 1
            print("FAIL " + fn.__name__ + "  " + repr(e)[:400])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
