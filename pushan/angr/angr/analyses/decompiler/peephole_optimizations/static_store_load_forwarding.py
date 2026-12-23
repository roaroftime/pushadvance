"""
Forward values stored at static addresses to loads later in the same block, and drop stores to static
addresses that the block overwrites before anything can read them.

Themida keeps its VM context in the data section, so a devirtualised block that wants the
address of a string does ::

    STORE(0x7ff75452ef16) = 0x7d67
    printf(Load(0x7ff75452ef16) + 0x7ff7544f42a9)

and ``k = k + 1; i = i + 1`` in a loop body is ::

    STORE(G) = k;  STORE(G) = Load(G) + 1;  k = Load(G);
    STORE(G) = i;  STORE(G) = Load(G) + 1;  i = Load(G);

The propagator forwards values through registers and stack slots but not through global memory, so
these survive to the output as ``g_7ff75452ef16 = 32103; printf(g_7ff75452ef16 + sub_...)`` and
``g = v1; g = g + 1; v1 = g; ...``.  Within one block there is nothing to prove beyond straight-line
order:

* a load of bytes that were all written with constants earlier in the block reads those constants;
* a load of exactly what an earlier store wrote reads the stored expression, as long as nothing the
  expression depends on has been assigned in between;
* a store that is completely overwritten by a later store in the block, with nothing in between
  that could read it, is dead.

"Nothing in between" is strict: a call or a statement this pass does not understand forgets
everything; a store through a pointer forgets every known value (it may hit any of them) and a load
through a pointer may read any pending store.  Stores to the stack cannot alias a static address.
The last store to an address in a block always stays: whether global memory is dead at the end of
the block is not for a peephole to decide.
"""
from typing import Dict, List, Optional, Set, Tuple
import logging

from ailment import Expr, Stmt

from .base import PeepholeOptimizationBlockBase

_l = logging.getLogger(name=__name__)

RAISE_ERRORS = False  # set by the tests


def _children(node) -> Optional[list]:
    """The sub-expressions of a statement or expression, or None if its kind is not known here."""
    if isinstance(node, (Expr.Const, Expr.Tmp, Expr.Register, Expr.BasePointerOffset)):
        return []
    if isinstance(node, Expr.Load):
        return [node.addr] if node.guard is None and node.alt is None else None
    if isinstance(node, (Expr.UnaryOp, Expr.BinaryOp, Expr.TernaryOp, Expr.VEXCCallExpression)):
        return list(node.operands)
    if isinstance(node, Expr.ITE):
        return [node.cond, node.iftrue, node.iffalse]
    if isinstance(node, Expr.DirtyExpression):
        return [node.dirty_expr]
    if isinstance(node, Stmt.Call):
        out = [a for a in (node.args or [])]
        if isinstance(node.target, Expr.Expression):
            out.append(node.target)
        return out
    if isinstance(node, Stmt.Assignment):
        return [node.src]
    if isinstance(node, Stmt.Store):
        out = [node.addr, node.data]
        if node.guard is not None:
            out.append(node.guard)
        return out
    if isinstance(node, Stmt.ConditionalJump):
        return [x for x in (node.condition, node.true_target, node.false_target) if isinstance(x, Expr.Expression)]
    if isinstance(node, Stmt.Jump):
        return [node.target] if isinstance(node.target, Expr.Expression) else []
    if isinstance(node, Stmt.Return):
        return list(node.ret_exprs or [])
    if isinstance(node, Stmt.Label):
        return []
    return None


MAX_FORWARDED_NODES = 12  # a stored expression larger than this is not copied into its readers


class _Scan:
    """What a statement or expression reads, and whether it calls something or contains something unknown."""

    __slots__ = ("loads", "pointer_loads", "stack_reads", "regs", "tmps", "calls", "unknown", "nodes")

    def __init__(self, node):
        self.loads: List[Expr.Load] = []  # loads from static addresses
        self.pointer_loads = 0
        self.stack_reads: List[Tuple[int, int]] = []
        self.regs: Set[Tuple[int, int]] = set()
        self.tmps: Set[int] = set()
        self.calls = False
        self.unknown = False
        self.nodes = 0
        self._visit(node, 0)

    def _visit(self, node, depth):
        self.nodes += 1
        if depth > 200:
            self.unknown = True
            return
        if isinstance(node, Stmt.Call):
            self.calls = True
        children = _children(node)
        if children is None:
            self.unknown = True
            return
        if isinstance(node, Expr.Register):
            self.regs.add((node.reg_offset, node.size))
        elif isinstance(node, Expr.Tmp):
            self.tmps.add(node.tmp_idx)
        elif isinstance(node, Expr.Load):
            if not isinstance(node.size, int):
                self.unknown = True
            elif isinstance(node.addr, Expr.Const) and isinstance(node.addr.value, int):
                self.loads.append(node)
            elif isinstance(node.addr, Expr.StackBaseOffset):
                self.stack_reads.append((node.addr.offset, node.size))
            else:
                self.pointer_loads += 1
        for child in children:
            if isinstance(child, (Expr.Expression, Stmt.Call)):
                self._visit(child, depth + 1)
            elif child is not None:
                self.unknown = True


def _overlap(a: int, n: int, b: int, m: int) -> bool:
    return a < b + m and b < a + n


class _Stored:
    """An expression stored at a static address, and what it depends on."""

    __slots__ = ("expr", "endness", "deps")

    def __init__(self, expr, endness, deps: _Scan):
        self.expr, self.endness, self.deps = expr, endness, deps

    def reads_static(self, addr: int, size: int) -> bool:
        return any(_overlap(l.addr.value, l.size, addr, size) for l in self.deps.loads)

    def reads_stack(self, off: int, size: int) -> bool:
        return any(_overlap(o, n, off, size) for o, n in self.deps.stack_reads)

    def reads_reg(self, off: int, size: int) -> bool:
        return any(_overlap(o, n, off, size) for o, n in self.deps.regs)


def forward_static_stores(statements: list) -> Optional[list]:
    """
    :return: The new statement list, or None if nothing changed.
    """
    consts: Dict[int, int] = {}  # address -> byte, for bytes last written with a constant in this block
    exprs: Dict[Tuple[int, int], _Stored] = {}  # (address, size) -> what the block last stored there
    pending: Dict[Tuple[int, int], int] = {}  # (address, size) -> index in `out` of a store nothing has read yet
    out: list = []
    dead: Set[int] = set()
    changed = False

    def forget_everything():
        consts.clear()
        exprs.clear()
        pending.clear()

    for stmt in statements:
        scan = _Scan(stmt)
        new_stmt = stmt

        if not scan.unknown and (consts or exprs):
            for load in scan.loads:
                addr, size = load.addr.value, load.size
                replacement = None
                data = [consts.get(addr + i) for i in range(size)]
                if all(b is not None for b in data) and load.bits == size * 8 and load.endness in ("Iend_LE", "Iend_BE"):
                    if load.endness == "Iend_BE":
                        data.reverse()
                    value = sum(b << (8 * i) for i, b in enumerate(data))
                    replacement = Expr.Const(load.idx, None, value, load.bits, **load.tags)
                else:
                    stored = exprs.get((addr, size))
                    if stored is not None and stored.endness == load.endness and stored.expr.bits == load.bits:
                        replacement = stored.expr
                if replacement is None:
                    continue
                replaced, candidate = new_stmt.replace(load, replacement)
                if replaced and candidate is not None:
                    new_stmt = candidate

        if new_stmt is not stmt:
            changed = True
            scan = _Scan(new_stmt)
        out.append(new_stmt)
        here = len(out) - 1

        if scan.unknown or scan.calls:
            forget_everything()
            continue

        # what the statement reads
        if scan.pointer_loads:
            pending.clear()
        elif pending:
            for load in scan.loads:
                for key in [k for k in pending if _overlap(k[0], k[1], load.addr.value, load.size)]:
                    del pending[key]

        # what it writes
        if isinstance(new_stmt, Stmt.Store):
            addr = new_stmt.addr
            if isinstance(addr, Expr.StackBaseOffset):
                if isinstance(new_stmt.size, int):
                    for key in [k for k, v in exprs.items() if v.reads_stack(addr.offset, new_stmt.size)]:
                        del exprs[key]
                else:
                    exprs.clear()
            elif isinstance(addr, Expr.Const) and isinstance(addr.value, int) and isinstance(new_stmt.size, int):
                a, n = addr.value, new_stmt.size
                data = new_stmt.data
                unguarded = new_stmt.guard is None
                if unguarded:
                    # earlier stores that this one overwrites completely and that nothing has read
                    for key in [k for k in pending if a <= k[0] and k[0] + k[1] <= a + n]:
                        dead.add(pending.pop(key))
                for key in [k for k, v in exprs.items() if _overlap(k[0], k[1], a, n) or v.reads_static(a, n)]:
                    del exprs[key]
                if unguarded and isinstance(data, Expr.Const) and isinstance(data.value, int) \
                        and data.bits == n * 8 and new_stmt.endness in ("Iend_LE", "Iend_BE"):
                    raw = [(data.value >> (8 * i)) & 0xFF for i in range(n)]
                    if new_stmt.endness == "Iend_BE":
                        raw.reverse()
                    for i, b in enumerate(raw):
                        consts[a + i] = b
                else:
                    for i in range(n):
                        consts.pop(a + i, None)
                    if unguarded and getattr(data, "bits", None) == n * 8:
                        deps = _Scan(data)
                        if not (deps.unknown or deps.calls or deps.pointer_loads or deps.nodes > MAX_FORWARDED_NODES
                                or any(_overlap(l.addr.value, l.size, a, n) for l in deps.loads)):
                            exprs[(a, n)] = _Stored(data, new_stmt.endness, deps)
                if unguarded:
                    pending[(a, n)] = here
            else:
                # a store through a pointer may hit any static address or any stack slot
                consts.clear()
                exprs.clear()
        elif isinstance(new_stmt, Stmt.Assignment):
            dst = new_stmt.dst
            if isinstance(dst, Expr.Register):
                for key in [k for k, v in exprs.items() if v.reads_reg(dst.reg_offset, dst.size)]:
                    del exprs[key]
            elif isinstance(dst, Expr.Tmp):
                for key in [k for k, v in exprs.items() if dst.tmp_idx in v.deps.tmps]:
                    del exprs[key]
            else:
                forget_everything()
        elif not isinstance(new_stmt, (Stmt.Label, Stmt.ConditionalJump, Stmt.Jump, Stmt.Return)):
            forget_everything()

    if dead:
        out = [st for i, st in enumerate(out) if i not in dead]
        changed = True
    return out if changed else None


class StaticStoreLoadForwarding(PeepholeOptimizationBlockBase):
    """Forward values through static addresses within a block and drop overwritten static stores."""

    __slots__ = ()

    NAME = "Forward values stored at static addresses to later loads in the block"

    def optimize(self, block, **kwargs):  # pylint:disable=unused-argument
        try:
            new_statements = forward_static_stores(block.statements)
        except Exception:  # pylint:disable=broad-except
            if RAISE_ERRORS:
                raise
            _l.warning("Static store-to-load forwarding failed on block %#x; leaving it alone.", block.addr,
                       exc_info=True)
            return None
        if new_statements is None:
            return None
        return block.copy(statements=new_statements)
