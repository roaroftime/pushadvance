"""Bitwise logic that is really a function of at most two inputs is rebuilt with native operators.

VMProtect compiles every &, |, ^ and ~ to a network of NOR (or NAND) gates; the rule recognises the
function, not the shape, so the tests below build the networks in several ways and also check every
rewrite against brute-force evaluation.
"""
import itertools
import random

from ailment.expression import BinaryOp, UnaryOp, Convert, Const, Tmp, Load, Register
from ailment.statement import Call
from angr.analyses.decompiler.peephole_optimizations import EXPR_OPTS
from angr.analyses.decompiler.peephole_optimizations.bitwise_canonicalization import BitwiseCanonicalization

OPT = BitwiseCanonicalization(None, None)
BITS = 32
MASK = (1 << BITS) - 1


def var(n, bits=BITS):
    return Tmp(None, None, n, bits)


def c(v, bits=BITS):
    return Const(None, None, v & ((1 << bits) - 1), bits)


def NOT(a):
    return UnaryOp(None, "BitwiseNeg", a)


def op(name, a, b):
    return BinaryOp(None, name, [a, b], False, bits=a.bits)


def AND(a, b):
    return op("And", a, b)


def OR(a, b):
    return op("Or", a, b)


def XOR(a, b):
    return op("Xor", a, b)


def NOR(a, b):
    """The way the samples spell it: ~a & ~b."""
    return AND(NOT(a), NOT(b))


def NAND(a, b):
    return OR(NOT(a), NOT(b))


def ev(e, env):
    if isinstance(e, Const):
        return e.value
    if isinstance(e, Tmp):
        return env[e.tmp_idx]
    if isinstance(e, UnaryOp) and e.op == "BitwiseNeg":
        return ~ev(e.operand, env) & MASK
    if isinstance(e, BinaryOp):
        x, y = ev(e.operands[0], env), ev(e.operands[1], env)
        return {"And": x & y, "Or": x | y, "Xor": x ^ y, "Add": (x + y) & MASK}[e.op]
    raise AssertionError(type(e).__name__)


def ops(e):
    if isinstance(e, UnaryOp) and e.op == "BitwiseNeg":
        return 1 + ops(e.operand)
    if isinstance(e, BinaryOp) and e.op in ("And", "Or", "Xor"):
        return 1 + ops(e.operands[0]) + ops(e.operands[1])
    return 0


def same(a, b, nvars=3):
    rng = random.Random(1)
    points = [dict(enumerate(p)) for p in itertools.product((0, MASK, 0x0F0F1234, 0xA5A5FFFF), repeat=nvars)]
    points += [{k: rng.getrandbits(BITS) for k in range(nvars)} for _ in range(40)]
    return all(ev(a, p) == ev(b, p) for p in points)


def rewrite(e):
    r = OPT.optimize(e)
    if r is not None:
        assert same(e, r), "not equivalent: %s  ->  %s" % (e, r)
        assert ops(r) < ops(e), "not smaller: %s  ->  %s" % (e, r)
    return r


a, b, d = var(0), var(1), var(2)


def test_registered():
    assert BitwiseCanonicalization in EXPR_OPTS


def test_and_or_from_nor_and_nand():
    r = rewrite(NOR(NOT(a), NOT(b)))                       # NOR(~a, ~b) = a & b
    assert r.op == "And" and {r.operands[0].tmp_idx, r.operands[1].tmp_idx} == {0, 1}
    r = rewrite(NOT(NOR(a, b)))                             # ~NOR(a, b) = a | b
    assert r.op == "Or"
    r = rewrite(NOR(NOR(a, b), NOR(a, b)))                  # NOR(x, x) = ~x
    assert r.op == "Or"
    r = rewrite(NAND(NAND(a, b), NAND(a, b)))
    assert r.op == "And"
    r = rewrite(NAND(NAND(a, a), NAND(b, b)))
    assert r.op == "Or"


def test_xor_from_gates():
    shapes = [
        OR(AND(a, NOT(b)), AND(NOT(a), b)),
        NOR(NOR(a, b), NOR(NOT(a), NOT(b))),
        NOR(NOR(a, b), AND(a, b)),
        NAND(NAND(a, NAND(a, b)), NAND(b, NAND(a, b))),
        # the stack-cookie epilogue of samples/newstar_infect_vmp, after its temporaries are forwarded
        OR(NOT(OR(NOT(NOT(a)), NOT(b))), NOT(OR(NOT(a), NOT(NOT(b))))),
    ]
    for e in shapes:
        r = rewrite(e)
        assert r is not None and r.op == "Xor" and ops(r) == 1, e
    r = rewrite(NOT(OR(AND(a, NOT(b)), AND(NOT(a), b))))
    assert isinstance(r, UnaryOp) and r.operand.op == "Xor"   # xnor


def test_one_complement_forms():
    r = rewrite(NOR(NOT(a), b))                             # a & ~b
    assert r.op == "And" and ops(r) == 2
    r = rewrite(NOT(NOR(NOT(a), NOT(NOT(b)))))              # ~a | b
    assert r.op == "Or" and ops(r) == 2


def test_inputs_that_do_not_matter_disappear():
    assert rewrite(OR(AND(a, b), AND(a, NOT(b)))) is a      # a
    r = rewrite(NOR(OR(AND(a, b), AND(a, NOT(b))), a))
    assert isinstance(r, UnaryOp) and r.operand is a         # ~a
    r = rewrite(AND(a, NOT(a)))
    assert isinstance(r, Const) and r.value == 0
    r = rewrite(OR(XOR(a, b), NOT(XOR(a, b))))
    assert isinstance(r, Const) and r.value == MASK
    r = rewrite(XOR(XOR(a, d), XOR(d, b)))                  # d cancels
    assert r.op == "Xor" and ops(r) == 1


def test_all_ones_and_zero_are_constants_of_the_table():
    r = rewrite(XOR(XOR(a, c(MASK)), c(MASK)))
    assert r is a
    r = rewrite(AND(OR(a, c(0)), OR(b, c(0))))
    assert r.op == "And" and ops(r) == 1
    # any other constant is just an input
    r = rewrite(NOR(NOT(a), NOT(c(0x815))))
    assert r.op == "And" and isinstance(r.operands[1], Const) and r.operands[1].value == 0x815


def test_already_minimal_is_left_alone():
    for e in (AND(a, b), OR(a, b), XOR(a, b), NOT(a), NOT(AND(a, b)), NOT(OR(a, b)), AND(a, NOT(b)), OR(NOT(a), b),
              NOT(XOR(a, b)), a):
        assert OPT.optimize(e) is None if not isinstance(e, Tmp) else True, e


def test_three_input_functions_are_left_alone():
    mux = OR(AND(d, a), AND(NOT(d), b))
    assert OPT.optimize(mux) is None
    assert OPT.optimize(AND(AND(a, b), d)) is None
    assert OPT.optimize(XOR(XOR(a, b), d)) is None
    # the flag merge the VMProtect samples use: (0x815 & x) | (~0x815 & y) has four inputs
    merge = OR(AND(c(0x815), a), AND(c(~0x815), b))
    assert OPT.optimize(merge) is None
    # more than three distinct inputs anywhere in the tree: not looked at
    assert OPT.optimize(OR(AND(a, b), AND(d, var(3)))) is None


def test_non_logic_subtrees_are_opaque_inputs():
    s = op("Add", NOT(a), b)                                 # the ~(~a + b) of VMProtect's subtraction
    assert OPT.optimize(NOT(s)) is None
    r = rewrite(NOR(NOT(s), NOT(d)))
    assert r.op == "And" and (r.operands[0] is s or r.operands[1] is s)
    # structurally equal inputs are one input
    l1 = Load(None, Register(None, None, 16, 64), 4, "Iend_LE")
    l2 = Load(None, Register(None, None, 16, 64), 4, "Iend_LE")
    r = OPT.optimize(NOR(NOR(l1, b), NOR(NOT(l2), NOT(b))))
    assert r is not None and r.op == "Xor"


def test_width_changes_end_the_tree():
    wide = Convert(None, 32, 64, False, a)
    e = NOR(NOT(wide), NOT(var(5, 64)))
    r = OPT.optimize(e)
    assert r is not None and r.op == "And" and r.bits == 64
    assert r.operands[0] is wide or r.operands[1] is wide


def test_inputs_with_calls_are_never_dropped_or_duplicated():
    call = Call(None, Const(None, None, 0x401000, 64), args=[], bits=BITS)
    assert OPT.optimize(OR(AND(call, b), AND(call, NOT(b)))) is None
    assert OPT.optimize(NOR(NOT(call), NOT(b))) is None


def test_tags_and_idx_survive():
    e = BinaryOp(7, "And", [NOT(a), NOT(NOT(b))], False, bits=BITS, ins_addr=0x4010)
    r = OPT.optimize(e)
    assert r is not None and r.idx == 7 and r.tags.get("ins_addr") == 0x4010


def test_random_gate_networks():
    rng = random.Random(2026)
    leaves = [a, b, d]
    rewritten = 0

    def gen(depth, k):
        if depth == 0 or rng.random() < 0.2:
            return rng.choice(leaves[:k] + ([c(0), c(MASK), c(0x815)] if rng.random() < 0.15 else []))
        g = rng.randrange(6)
        x, y = gen(depth - 1, k), gen(depth - 1, k)
        return (NOR(x, y), NAND(x, y), AND(x, y), OR(x, y), XOR(x, y), NOT(x))[g]

    for _ in range(4000):
        e = gen(rng.randrange(2, 6), rng.choice([2, 2, 3]))
        r = OPT.optimize(e)
        if r is None:
            continue
        rewritten += 1
        assert same(e, r), "not equivalent: %s  ->  %s" % (e, r)
        assert ops(r) < ops(e) and ops(r) <= 2
    assert rewritten > 1500, rewritten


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
