"""Tests for ITEHoisting: pulling ITE selects toward the root and collapsing
boolean ITEs. Branch constant-folding (Load-deref / eager-eval) is exercised by
the end-to-end sample run, not here; these tests cover the structural hoist and
the boolean collapse."""
from ailment.expression import BinaryOp, UnaryOp, Convert, Const, ITE, Load, Tmp
from angr.analyses.decompiler.peephole_optimizations.ite_hoist import ITEHoisting

OPT = ITEHoisting(None, None)
TAGS = {"ins_addr": 0x1000, "vex_block_addr": 0x1000, "vex_stmt_idx": 0}


def _c(v, bits=64):
    return Const(None, None, v, bits)


def _ite(cond, iftrue, iffalse):
    # constructor order is (idx, cond, iffalse, iftrue)
    return ITE(None, cond, iffalse, iftrue, **TAGS)


def _cond():
    return BinaryOp(None, "CmpEQ", [Tmp(None, None, 0, 32), _c(5, 32)], False, bits=1)


A = _c(0x1400A0000)
B = _c(0x1400A0AAF)


def test_hoist_through_load():
    c = _cond()
    out = OPT.optimize(Load(None, _ite(c, A, B), 4, "Iend_LE"))
    assert isinstance(out, ITE)
    assert isinstance(out.iftrue, Load) and isinstance(out.iffalse, Load)
    assert out.iftrue.addr.likes(A) and out.iffalse.addr.likes(B)


def test_hoist_through_convert():
    c = _cond()
    out = OPT.optimize(Convert(None, 64, 32, False, _ite(c, A, B)))
    assert isinstance(out, ITE)
    assert isinstance(out.iftrue, Convert) and isinstance(out.iffalse, Convert)


def test_hoist_through_unary():
    c = _cond()
    out = OPT.optimize(UnaryOp(None, "BitwiseNeg", _ite(c, A, B), **TAGS))
    assert isinstance(out, ITE)
    assert out.iftrue.op == "BitwiseNeg" and out.iffalse.op == "BitwiseNeg"


def test_hoist_binop_with_const():
    c = _cond()
    out = OPT.optimize(BinaryOp(None, "Xor", [_ite(c, A, B), _c(0x18207D64)], False, **TAGS))
    assert isinstance(out, ITE)
    assert out.iftrue.op == "Xor" and out.iffalse.op == "Xor"


def test_hoist_binop_same_cond_merge():
    c = _cond()
    left = Load(None, _ite(c, A, B), 4, "Iend_LE")
    right = Convert(None, 64, 32, False, _ite(c, A, B))
    out = OPT.optimize(BinaryOp(None, "Xor", [left, right], False, **TAGS))
    # Both sides share cond c, so a single merged ITE should result.
    assert isinstance(out, ITE)
    assert out.iftrue.op == "Xor" and out.iffalse.op == "Xor"


def test_hoist_recursive_to_root_cmp():
    """CmpEQ(K, f(Load(ITE), Convert(ITE))) hoists to ITE(c, CmpEQ(..), CmpEQ(..))."""
    c = _cond()
    inner = BinaryOp(None, "Xor",
                     [Load(None, _ite(c, A, B), 4, "Iend_LE"),
                      Convert(None, 64, 32, False, _ite(c, A, B))], False, **TAGS)
    cond_expr = BinaryOp(None, "CmpEQ", [_c(0x1401221ED), inner], False, bits=1)
    out = OPT.optimize(cond_expr)
    assert isinstance(out, ITE)
    assert out.iftrue.op == "CmpEQ" and out.iffalse.op == "CmpEQ"


def test_collapse_true_false():
    c = _cond()
    assert OPT.optimize(_ite(c, _c(1, 1), _c(0, 1))).likes(c)


def test_collapse_false_true_negates():
    c = _cond()
    out = OPT.optimize(_ite(c, _c(0, 1), _c(1, 1)))
    assert isinstance(out, BinaryOp) and out.op == "CmpNE"  # negation of CmpEQ


def test_collapse_equal_branches():
    c = _cond()
    out = OPT.optimize(_ite(c, _c(7, 32), _c(7, 32)))
    assert isinstance(out, Const) and out.value == 7


def test_no_collapse_nonbool_consts():
    c = _cond()
    assert OPT.optimize(_ite(c, _c(5, 32), _c(9, 32))) is None


def test_bail_no_ite():
    # A plain tree with no ITE must not be changed.
    e = BinaryOp(None, "Add", [Tmp(None, None, 0, 64), _c(3)], False, **TAGS)
    assert OPT.optimize(e) is None


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS " + fn.__name__)
        except AssertionError as e:
            failed += 1
            print("FAIL " + fn.__name__ + "  " + str(e))
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    import sys
    sys.exit(1 if failed else 0)
