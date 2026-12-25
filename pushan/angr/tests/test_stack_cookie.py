"""Calls to the MSVC stack cookie check are removed, whatever the symbol is decorated with."""
import networkx

from ailment import Block
from ailment.expression import BinaryOp, Const, Load, Register, StackBaseOffset
from ailment.statement import Assignment, Call, Jump, Return, Store
from angr.analyses.decompiler.stack_cookie import remove_cookie_checks, _plain_name

EAX = 16


class _Func:
    def __init__(self, name):
        self.name = name


class _Functions:
    """Stands in for kb.functions."""

    def __init__(self, names):
        self._names = names

    def function(self, addr=None, **kwargs):
        name = self._names.get(addr)
        return _Func(name) if name is not None else None


def c(v, bits=64):
    return Const(None, None, v, bits)


def reg(bits=32):
    return Register(None, None, EAX, bits)


def call(target, *args, ret=None):
    return Call(None, target if isinstance(target, str) else c(target), args=list(args), ret_expr=ret)


FUNCS = _Functions({0x401000: "security_check_cookie", 0x402000: "printf", 0x403000: "@__security_check_cookie@4",
                    0x404000: "__security_check_cookie", 0x405000: "security_check_cookie_wrapper"})


def graph_of(*blocks):
    g = networkx.DiGraph()
    for a, b in zip(blocks, blocks[1:]):
        g.add_edge(a, b)
    if len(blocks) == 1:
        g.add_node(blocks[0])
    return g


def test_names():
    for name in ("security_check_cookie", "_security_check_cookie", "__security_check_cookie",
                 "___security_check_cookie", "@__security_check_cookie@4", "__security_check_cookie@4"):
        assert _plain_name(name) == "security_check_cookie", name
    assert _plain_name("security_check_cookie_wrapper") != "security_check_cookie"
    assert _plain_name("printf") == "printf" and _plain_name(None) == "" and _plain_name("") == ""


def test_check_in_front_of_a_return_is_removed():
    """eax = 0; check(cookie ^ frame)  ->  eax = 0   (and eax reaches the return)"""
    cookie = BinaryOp(None, "Xor", [Load(None, StackBaseOffset(None, 64, -8), 4, "Iend_LE"),
                                    StackBaseOffset(None, 64, -0x360)], False, bits=32)
    a = Block(0x1000, 1, statements=[Assignment(None, reg(), c(0, 32)), call(0x401000, cookie, ret=reg())])
    b = Block(0x2000, 1, statements=[Return(None, [reg()])])
    g = graph_of(a, b)
    before = list(a.statements)
    assert remove_cookie_checks(g, FUNCS) == 1
    assert a.statements == before[:1] and g.has_edge(a, b)
    assert remove_cookie_checks(g, FUNCS) == 0


def test_every_spelling_and_position():
    setup = Store(None, StackBaseOffset(None, 64, -8), c(0xBB40E64E, 32), 4, "Iend_LE")
    a = Block(0x1000, 1, statements=[
        setup,
        call(0x403000, c(1, 32)),
        Assignment(None, reg(), call(0x404000, c(1, 32))),       # as an assignment of its "result"
        call("__security_check_cookie", c(1, 32)),               # a target given by name
        call(0x402000, c(0x404040)),
        Jump(None, c(0x2000)),
    ])
    g = graph_of(a)
    assert remove_cookie_checks(g, FUNCS) == 3
    assert [type(s).__name__ for s in a.statements] == ["Store", "Call", "Jump"]
    assert a.statements[0] is setup and a.statements[1].target.value == 0x402000


def test_other_calls_stay():
    stmts = [
        call(0x402000, c(0x404040)),
        call(0x405000),                                           # a different function with a similar name
        call(0x999999),                                           # unknown to the function manager
        Call(None, reg(64), args=[]),                             # indirect
        Assignment(None, reg(), call(0x402000)),
        Assignment(None, reg(), c(1, 32)),
    ]
    a = Block(0x1000, 1, statements=list(stmts))
    g = graph_of(a)
    assert remove_cookie_checks(g, FUNCS) == 0 and a.statements == stmts
    # without a function manager only targets given by name can be told
    b = Block(0x1000, 1, statements=[call(0x401000), call("security_check_cookie")])
    assert remove_cookie_checks(graph_of(b), None) == 1 and b.statements[0].target.value == 0x401000


class _Hook:
    def __init__(self, display_name):
        self.display_name = display_name


class _Project:
    """Stands in for a project whose script hooked some addresses."""

    def __init__(self, hooks):
        self._hooks = hooks

    def is_hooked(self, addr):
        return addr in self._hooks

    def hooked_by(self, addr):
        return _Hook(self._hooks[addr])


def test_a_hooked_check_is_known_by_the_name_of_its_hook():
    """
    Before call sites are made the callee is an address and nothing else.  The check has to go that early --
    the lifted call says it returns in eax, and the ``xor eax, eax`` in front of it would be removed as dead --
    so a check the sample hooked is recognised by what the hook is displayed as.
    """
    project = _Project({0x52116d: "security_check_cookie", 0x75d03bd0: "SetFileAttributesW"})
    zero = Assignment(None, reg(), c(0, 32))
    stmts = [zero, call(0x52116d, ret=reg()), call(0x75d03bd0), Return(None, [reg()])]
    g = graph_of(Block(0x1000, 1, statements=list(stmts)))
    assert remove_cookie_checks(g, None) == 0                    # an address says nothing by itself
    assert remove_cookie_checks(g, None, project) == 1
    (b,) = g.nodes()
    assert b.statements == [stmts[0], stmts[2], stmts[3]]
    # a hook under another name stays, and so does a call nobody hooked
    assert remove_cookie_checks(g, _Functions({}), project) == 0 and len(b.statements) == 3
    assert remove_cookie_checks(graph_of(Block(0x1000, 1, statements=[call(0x999999)])), None, project) == 0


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
