"""A call that is handed the address of a stack variable defines that variable for the propagator.

samples/smt_no_solve_vmp is

    scanf("%llu", &n);
    while (n != 0) { ...; t = n / 10; n = t; }

Nothing defined ``n`` at the call, so at the loop header the state coming from the entry had no ``n``
at all and the merge with the back edge kept the back edge's ``n == t``.  The loop test was rewritten
to ``t != 0`` -- and ``t`` is an uninitialised scratch slot the first time round.  (Upstream's reference
output for the sample has exactly that test.)
"""
import networkx
from ailment import Block
from ailment.expression import BinaryOp, Convert, Const, Load, StackBaseOffset
from ailment.statement import Store, Call, ConditionalJump, Jump, Return
from angr.code_location import CodeLocation

N, T = -0x20, -0x50
ENTRY, HEAD, BODY, EXIT = 0x400010, 0x400020, 0x400030, 0x400040
_n = [0]


def i():
    _n[0] += 1
    return _n[0]


def sb(off):
    return StackBaseOffset(i(), 64, off)


def ld(off):
    return Load(i(), sb(off), 8, "Iend_LE")


def st(off, data, ins):
    return Store(i(), sb(off), data, 8, "Iend_LE", ins_addr=ins)


def c(v):
    return Const(i(), None, v, 64)


def _graph(arg):
    entry = Block(ENTRY, 4, statements=[
        Call(i(), c(0x401000), calling_convention=None, prototype=None, args=[c(0x402000), arg], ins_addr=ENTRY),
    ])
    head = Block(HEAD, 4, statements=[
        ConditionalJump(i(), BinaryOp(i(), "CmpEQ", [ld(N), c(0)], False, bits=1), c(EXIT), c(BODY), ins_addr=HEAD),
    ])
    body = Block(BODY, 8, statements=[
        st(T, BinaryOp(i(), "Div", [ld(N), c(10)], False, bits=64), BODY),
        st(N, ld(T), BODY + 4),
        Jump(i(), c(HEAD), ins_addr=BODY + 8),
    ])
    exit_ = Block(EXIT, 4, statements=[Return(i(), [ld(N)], ins_addr=EXIT)])
    g = networkx.DiGraph()
    g.add_edges_from([(entry, head), (head, body), (body, head), (head, exit_)])
    return g, head


def _n_at_loop_header(arg):
    import angr
    proj = angr.load_shellcode(b"\xc3" * 0x80, arch="amd64", start_offset=0, load_address=0x400000)
    func = proj.kb.functions.function(addr=0x400000, create=True)
    g, head = _graph(arg)
    rd = proj.analyses.ReachingDefinitions(subject=func, func_graph=g, observe_all=False).model
    prop = proj.analyses.Propagator(func=func, func_graph=g, reaching_definitions=rd)
    state = prop.model.input_states[(head.addr, head.idx)]
    value = state.load_stack_variable(N, 8, endness="Iend_LE")
    replaced = [str(new) for loc, reps in prop.model.replacements.items() if loc.block_addr == HEAD
                for old, new in reps.items()]
    return value, replaced


def _reads_t(expr):
    return expr is not None and ("stack_base%d" % T) in str(expr).replace("stack_base-", "stack_base-").replace(
        "stack_base-80", "stack_base%d" % T)


def test_variable_passed_by_address_is_not_the_back_edge_copy():
    for arg in (sb(N), Convert(i(), 64, 32, False, sb(N))):
        value, replaced = _n_at_loop_header(arg)
        expr = value.one_expr if value is not None else None
        assert not _reads_t(expr), "n at the loop header is still taken to be t: %s" % (expr,)
        assert not any("stack_base-80" in r for r in replaced), replaced


def test_without_the_call_argument_the_copy_is_all_there_is():
    """The control: if the call does not get the address, the copy is the only definition and may be used."""
    value, _ = _n_at_loop_header(c(0))
    assert value is not None and _reads_t(value.one_expr)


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
            print("FAIL " + fn.__name__ + "  " + repr(e)[:600])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
