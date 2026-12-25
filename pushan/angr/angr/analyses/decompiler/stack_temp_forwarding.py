"""
Forward single-use stack temporaries and drop stack stores nobody reads.

A devirtualised function keeps the virtual machine's scratch slots as ordinary stack
variables, so ``k = k + 1`` comes out as ::

    v0 = v2 + 1;
    v2 = v0;

and a loop counter as ``for (v3 = 0; v3 < 5; v3 = v1) { ...; v1 = v3 + 1; }``.  The decompiler's own
simplifications leave stack stores alone unless they can prove them dead, which they cannot for
memory.  This pass works on the final AIL graph, where the whole function is visible, and
rewrites three shapes:

* **forward** -- the value a statement stores in a stack slot has exactly one reader, an identical
  load later in the same block: the load is replaced by the stored expression and the store
  removed.  "Exactly one reader" is decided in one of two ways.  If the block overwrites the slot
  further down, only the reads up to (and in) the overwriting statement can see the value; a VM
  reuses one scratch slot for every intermediate result, ``v5 = ~p; v5 = ~(c & v5); v5 = ...``.
  Otherwise the value may leave the block, and the load has to be the only read of the slot in
  the entire function.  Temporaries are forwarded the same way;
* **partial read** -- the same, where the only read is of the low part of what was stored (the
  stored expression is truncated), or a wider load that is immediately truncated back to the width
  of the store (``v0 = x; v1 = 0; ... (int)*(long long *)&v0``), or a wider load whose upper part
  was stored as zero right before (``v0 = i; v1 = 0; ... pids[*(long long *)&v0]`` is
  ``pids[(unsigned long long)i]``);
* **redundant copy** -- a copy between two locations that already hold the same value, as
  established by an available-copies analysis over the whole function (see further down);
* **dead storage** -- a store to a slot, or an assignment to a temporary or to one of the flag
  registers (the direction, ID and AC flags and the flag thunk), whose value never reaches a
  statement with an effect.  This is a mark-and-sweep over the whole function, so it also removes
  values that only feed each other: the flag words a VM re-assembles around every native call
  (``v16 = (v0 >> 10 == 1 ? -1 : 1); ... v3 = flags | v16 & 0x400 | ...; v0 = v3``) keep each other
  alive in a loop long after the condition they were computed for has been recovered.

All three need the slot to be private to the function.  A slot counts as private only if

* it lies strictly below every stack address that is used as a value anywhere in the function
  (an address that escapes may be used to reach anything at or above it, never below), and
* it is a local (negative offset from the stack base), and
* every call site in the function is resolved: it has its arguments spelled out, or a
  prototype that passes everything in registers.  What a callee reads from the stack is then
  visible in the call.  At an unresolved call site a "dead" store may be an outgoing stack
  argument, and the function is left untouched.

Moving the stored expression down to its use is allowed only if nothing in between can change
what it reads; see `_movable`.
"""
from collections import defaultdict
from typing import Dict, List, Optional, Set, Tuple
import logging

from ailment import Expr, Stmt

from ...calling_conventions import SimRegArg

_l = logging.getLogger(name=__name__)

MAX_ROUNDS = 64
MAX_EXPR_NODES = 200  # do not duplicate/move huge expressions


class _GiveUp(Exception):
    """Something in the function is not understood; change nothing."""


class _Facts:
    """What a statement (or an expression) reads and writes."""

    __slots__ = ("stack_reads", "other_loads", "regs", "tmps", "tmp_nodes", "calls", "escapes", "nodes")

    def __init__(self):
        self.stack_reads: List[Tuple[int, int, object]] = []  # (offset, size, Load object)
        self.other_loads = 0
        self.regs: Set[Tuple[int, int]] = set()  # (reg_offset, size)
        self.tmps: Set[int] = set()
        self.tmp_nodes: List[Expr.Tmp] = []
        self.calls = 0
        self.escapes: Set[int] = set()
        self.nodes = 0


def _walk(expr, facts: _Facts) -> None:
    """Collect what `expr` (used as a value) reads."""
    facts.nodes += 1
    if isinstance(expr, Expr.Const):
        return
    if isinstance(expr, Expr.StackBaseOffset):
        facts.escapes.add(expr.offset)
        return
    if isinstance(expr, Expr.BasePointerOffset):
        raise _GiveUp("pointer relative to a base other than the stack: %s" % (expr,))
    if isinstance(expr, Expr.Tmp):
        facts.tmps.add(expr.tmp_idx)
        facts.tmp_nodes.append(expr)
        return
    if isinstance(expr, Expr.Register):
        facts.regs.add((expr.reg_offset, expr.size))
        return
    if isinstance(expr, Expr.Load):
        if expr.guard is not None or expr.alt is not None:
            raise _GiveUp("guarded load")
        if isinstance(expr.addr, Expr.StackBaseOffset):
            facts.stack_reads.append((expr.addr.offset, expr.size, expr))
            facts.nodes += 1
        else:
            facts.other_loads += 1
            _walk(expr.addr, facts)
        return
    if isinstance(expr, (Expr.UnaryOp, Expr.BinaryOp, Expr.TernaryOp)):  # includes Convert and Reinterpret
        for operand in expr.operands:
            _walk(operand, facts)
        return
    if isinstance(expr, Expr.ITE):
        _walk(expr.cond, facts)
        _walk(expr.iftrue, facts)
        _walk(expr.iffalse, facts)
        return
    if isinstance(expr, Expr.DirtyExpression):
        _walk(expr.dirty_expr, facts)
        return
    if isinstance(expr, Expr.VEXCCallExpression):
        for operand in expr.operands:
            _walk(operand, facts)
        return
    if isinstance(expr, Stmt.Call):
        _walk_call(expr, facts)
        return
    raise _GiveUp("expression of type %s" % type(expr).__name__)


def _walk_call(call, facts: _Facts) -> None:
    facts.calls += 1
    if call.calling_convention is None and call.prototype is None:
        # the call site was not resolved, so what the callee takes from the stack is unknown
        raise _GiveUp("unresolved call site: %s" % (call,))
    if call.args is None:
        # no argument expressions: fine as long as the prototype says nothing is passed on the stack
        if call.calling_convention is None or call.prototype is None:
            raise _GiveUp("unresolved call site: %s" % (call,))
        try:
            locs = call.calling_convention.arg_locs(call.prototype)
        except Exception as ex:  # pylint:disable=broad-except
            raise _GiveUp("cannot tell the argument locations of %s" % (call,)) from ex
        if any(not isinstance(loc, SimRegArg) for loc in locs):
            raise _GiveUp("call with stack arguments that are not spelled out: %s" % (call,))
        if isinstance(call.target, Expr.Expression):
            _walk(call.target, facts)
        return
    if isinstance(call.target, Expr.Expression):
        _walk(call.target, facts)
    for arg in call.args:
        _walk(arg, facts)


class _StmtInfo:
    """Reads and writes of one statement."""

    __slots__ = ("facts", "stack_write", "other_store", "reg_writes", "tmp_writes", "is_call")

    def __init__(self):
        self.facts = _Facts()
        self.stack_write: Optional[Tuple[int, int]] = None
        self.other_store = False
        self.reg_writes: Set[Tuple[int, int]] = set()
        self.tmp_writes: Set[int] = set()
        self.is_call = False


def _dst(dst, info: _StmtInfo) -> None:
    if isinstance(dst, Expr.Register):
        info.reg_writes.add((dst.reg_offset, dst.size))
    elif isinstance(dst, Expr.Tmp):
        info.tmp_writes.add(dst.tmp_idx)
    else:
        raise _GiveUp("assignment to %s" % type(dst).__name__)


def _stmt_info(stmt) -> _StmtInfo:
    info = _StmtInfo()
    f = info.facts
    if isinstance(stmt, Stmt.Label):
        pass
    elif isinstance(stmt, Stmt.Assignment):
        _dst(stmt.dst, info)
        _walk(stmt.src, f)
    elif isinstance(stmt, Stmt.Store):
        if stmt.guard is not None:
            raise _GiveUp("guarded store")
        if isinstance(stmt.addr, Expr.StackBaseOffset):
            if not isinstance(stmt.size, int):
                raise _GiveUp("store of symbolic size")
            info.stack_write = (stmt.addr.offset, stmt.size)
        else:
            info.other_store = True
            _walk(stmt.addr, f)
        _walk(stmt.data, f)
    elif isinstance(stmt, Stmt.Call):
        info.is_call = True
        _walk_call(stmt, f)
        for ret in (stmt.ret_expr, stmt.fp_ret_expr):
            if ret is not None:
                _dst(ret, info)
    elif isinstance(stmt, Stmt.ConditionalJump):
        _walk(stmt.condition, f)
        for target in (stmt.true_target, stmt.false_target):
            if isinstance(target, Expr.Expression):
                _walk(target, f)
    elif isinstance(stmt, Stmt.Jump):
        if isinstance(stmt.target, Expr.Expression):
            _walk(stmt.target, f)
    elif isinstance(stmt, Stmt.Return):
        for e in stmt.ret_exprs or []:
            _walk(e, f)
    else:
        raise _GiveUp("statement of type %s" % type(stmt).__name__)
    return info


def _overlap(a: int, n: int, b: int, m: int) -> bool:
    return a < b + m and b < a + n


def _regs_overlap(a: Tuple[int, int], b: Tuple[int, int]) -> bool:
    return _overlap(a[0], a[1], b[0], b[1])


class _Function:
    """Function-wide view of the graph."""

    def __init__(self, graph):
        self.blocks = list(graph.nodes())
        self.infos: Dict[object, List[_StmtInfo]] = {}
        self.reads_by_byte: Dict[int, List[tuple]] = defaultdict(list)
        # occurrences of loads whose every byte was stored earlier in their own block: (id(block), index, n)
        self.supplied_locally: Set[Tuple[int, int, int]] = set()
        escapes: Set[int] = set()
        for block in self.blocks:
            infos = [_stmt_info(s) for s in block.statements]
            self.infos[block] = infos
            written: Set[int] = set()  # stack bytes this block has stored so far
            for idx, info in enumerate(infos):
                escapes |= info.facts.escapes
                for n, (off, size, load) in enumerate(info.facts.stack_reads):
                    # one record per occurrence.  the propagator re-uses expression objects, so the same Load
                    # object can stand in several statements (or twice in one): occurrences are told apart by
                    # where they are, never by object identity
                    rec = (block, idx, off, size, load, n)
                    for byte in range(off, off + size):
                        self.reads_by_byte[byte].append(rec)
                    if written and all(byte in written for byte in range(off, off + size)):
                        self.supplied_locally.add((id(block), idx, n))
                if info.stack_write is not None:
                    w_off, w_size = info.stack_write
                    written.update(range(w_off, w_off + w_size))
        self.lowest_escape = min(escapes) if escapes else None
        self.tmp_writers: Dict[int, int] = defaultdict(int)
        self.tmp_reads: Dict[int, List[Tuple[object, int, Expr.Tmp]]] = defaultdict(list)
        for block in self.blocks:
            for idx, info in enumerate(self.infos[block]):
                for t in info.tmp_writes:
                    self.tmp_writers[t] += 1
                for node in info.facts.tmp_nodes:
                    self.tmp_reads[node.tmp_idx].append((block, idx, node))

    def private(self, off: int, size: int) -> bool:
        if off + size > 0:
            return False
        return self.lowest_escape is None or off + size <= self.lowest_escape

    def reads_of(self, off: int, size: int):
        """Every occurrence of a load overlapping stack bytes [off, off+size): (block, index, off, size, Load)."""
        seen, out = set(), []
        for byte in range(off, off + size):
            for rec in self.reads_by_byte.get(byte, ()):
                key = (id(rec[0]), rec[1], rec[5])
                if key not in seen:
                    seen.add(key)
                    out.append(rec[:5])
        return out


def _readers_of_store(fn: _Function, block, i: int, off: int, size: int):
    """
    The occurrences of loads that may see what statement `i` of `block` stores in the private stack bytes
    [off, off+size), for a store whose value may leave the block: (block, index, off, size, Load).

    Every load that overlaps those bytes counts, except one that stands somewhere else (in another block, or
    in front of the store) and has had all of its own bytes stored earlier in its own block -- whatever this
    store wrote is gone by the time that load runs.  A VM reuses the same few scratch slots in every block
    (``v1 = n - 35; if (v1) ...`` here, ``v1 = c - table[i]; if (v1) ...`` there); without this each of those
    stores has "two readers" and none is ever forwarded.
    """
    seen, out = set(), []
    for byte in range(off, off + size):
        for rec in fn.reads_by_byte.get(byte, ()):
            key = (id(rec[0]), rec[1], rec[5])
            if key in seen:
                continue
            seen.add(key)
            downstream = rec[0] is block and rec[1] > i
            if not downstream and key in fn.supplied_locally:
                continue
            out.append(rec[:5])
    return out


def _movable(fn: _Function, block, i: int, j: int, expr_facts: _Facts) -> bool:
    """
    Can an expression evaluated at statement `i` be evaluated just before statement `j` (i < j) instead?
    """
    if expr_facts.calls or expr_facts.nodes > MAX_EXPR_NODES:
        return False
    reads_exposed = expr_facts.other_loads > 0 or any(
        not fn.private(off, size) for off, size, _ in expr_facts.stack_reads)
    infos = fn.infos[block]
    for k in range(i + 1, j):
        info = infos[k]
        if info.is_call or info.facts.calls:
            # a callee may write anything that is not private, and defines registers
            if reads_exposed or expr_facts.regs:
                return False
        if info.other_store and reads_exposed:
            return False
        if info.stack_write is not None:
            w_off, w_size = info.stack_write
            if any(_overlap(off, size, w_off, w_size) for off, size, _ in expr_facts.stack_reads):
                return False
            if expr_facts.other_loads and not fn.private(w_off, w_size):
                # a load through a pointer may read any slot whose address is known outside
                return False
        if info.reg_writes and any(_regs_overlap(r, w) for r in expr_facts.regs for w in info.reg_writes):
            return False
        if info.tmp_writes & expr_facts.tmps:
            return False
    return True


def _no_write_between(fn: _Function, block, i: int, j: int, off: int, size: int) -> bool:
    for k in range(i + 1, j):
        w = fn.infos[block][k].stack_write
        if w is not None and _overlap(off, size, w[0], w[1]):
            return False
    return True


def _low_part(data, bits: int):
    """The low `bits` bits of `data`; an extension from exactly that width is simply undone."""
    if isinstance(data, Expr.Convert) and data.from_bits == bits and data.to_bits > bits \
            and getattr(data, "from_type", Expr.Convert.TYPE_INT) == Expr.Convert.TYPE_INT \
            and getattr(data, "to_type", Expr.Convert.TYPE_INT) == Expr.Convert.TYPE_INT:
        return data.operand
    return Expr.Convert(None, data.bits, bits, False, data, **data.tags)


def _zero_store_above(fn: _Function, block, j: int, off: int, size: int) -> Optional[int]:
    """
    The index of the store in front of statement `j` that fills exactly [off, off + size) with zero and is
    the last write to any of those bytes before `j`; or None.
    """
    stmts = block.statements
    for k in range(j - 1, -1, -1):
        w = fn.infos[block][k].stack_write
        if w is None or not _overlap(off, size, w[0], w[1]):
            continue
        stmt = stmts[k]
        if (w == (off, size) and isinstance(stmt, Stmt.Store) and stmt.guard is None
                and isinstance(stmt.data, Expr.Const) and stmt.data.value == 0):
            return k
        return None
    return None


def _reads_until_overwritten(fn: _Function, block, i: int, off: int, size: int):
    """
    Follow the value stored in stack bytes [off, off+size) by statement `i` down the block.

    :return: None if the block does not overwrite all of those bytes after `i` (the value may leave the block),
             otherwise the list of reads (statement index, offset, size, Load) that can see the value: those up
             to and including the overwriting statement, whose own operands are read before it writes.
    """
    infos = fn.infos[block]
    found = []
    for k in range(i + 1, len(infos)):
        info = infos[k]
        for r_off, r_size, load in info.facts.stack_reads:
            if _overlap(off, size, r_off, r_size):
                found.append((k, r_off, r_size, load))
        w = info.stack_write
        if w is not None and w[0] <= off and off + size <= w[0] + w[1]:
            return found
    return None


def _tmp_reads_until_reassigned(fn: _Function, block, i: int, tmp_idx: int):
    """The same for a temporary: its reads up to and including the next assignment to it, or None."""
    infos = fn.infos[block]
    found = []
    for k in range(i + 1, len(infos)):
        info = infos[k]
        found += [(k, node) for node in info.facts.tmp_nodes if node.tmp_idx == tmp_idx]
        if tmp_idx in info.tmp_writes:
            return found
    return None


def _forward_tmp(fn: _Function, block, i: int) -> bool:
    """Forward the temporary assigned by statement `i` into its only reader.  Returns True on a rewrite."""
    stmts = block.statements
    stmt = stmts[i]
    info = fn.infos[block][i]
    t = stmt.dst.tmp_idx
    src = stmt.src
    if info.facts.calls or getattr(src, "bits", None) != stmt.dst.bits:
        return False

    local = _tmp_reads_until_reassigned(fn, block, i, t)
    if local is not None:
        if not local:
            # reassigned before anything read it
            block.statements = stmts[:i] + stmts[i + 1:]
            return True
        if len(local) != 1:
            return False
        j, node = local[0]
    else:
        reads = fn.tmp_reads.get(t, [])
        if fn.tmp_writers.get(t, 0) != 1 or len(reads) != 1:
            return False
        r_block, j, node = reads[0]
        if r_block is not block or j <= i:
            return False
    if node.bits != src.bits or not _movable(fn, block, i, j, info.facts):
        return False
    try:
        replaced, new_stmt = stmts[j].replace(node, src)
    except Exception:  # pylint:disable=broad-except
        return False
    if not replaced or new_stmt is None:
        return False
    try:
        after = _stmt_info(new_stmt)
    except _GiveUp:
        return False
    # the reader must not read the temporary any more, except where the forwarded expression itself does
    inside = sum(1 for n in info.facts.tmp_nodes if n.tmp_idx == t)
    if sum(1 for n in after.facts.tmp_nodes if n.tmp_idx == t) != inside:
        return False
    new_list = list(stmts)
    new_list[j] = new_stmt
    del new_list[i]
    block.statements = new_list
    return True


def _find_truncation(node, load):
    """The Convert node that truncates `load` directly, if `load` is used that way inside `node`."""
    if isinstance(node, Expr.Convert) and node.operand is load:
        return node if node.to_bits < node.from_bits else None
    children = []
    if isinstance(node, (Expr.UnaryOp, Expr.BinaryOp, Expr.TernaryOp, Expr.VEXCCallExpression)):
        children = list(node.operands)
    elif isinstance(node, Expr.Load):
        children = [node.addr]
    elif isinstance(node, Expr.ITE):
        children = [node.cond, node.iftrue, node.iffalse]
    elif isinstance(node, Expr.DirtyExpression):
        children = [node.dirty_expr]
    elif isinstance(node, Stmt.Call):
        children = [a for a in (node.args or [])] + ([node.target] if isinstance(node.target, Expr.Expression) else [])
    elif isinstance(node, Stmt.Assignment):
        children = [node.src]
    elif isinstance(node, Stmt.Store):
        children = [node.addr, node.data]
    elif isinstance(node, Stmt.ConditionalJump):
        children = [node.condition]
    elif isinstance(node, Stmt.Return):
        children = list(node.ret_exprs or [])
    for child in children:
        if isinstance(child, (Expr.Expression, Stmt.Call)):
            r = _find_truncation(child, load)
            if r is not None:
                return r
    return None


def _replace_in_stmt(stmt, old, new, off: int, size: int):
    """
    `stmt` with `old` replaced by `new`, or None if afterwards it would still read stack bytes [off, off+size).
    """
    try:
        replaced, new_stmt = stmt.replace(old, new)
    except Exception:  # pylint:disable=broad-except
        return None
    if not replaced or new_stmt is None:
        return None
    try:
        info = _stmt_info(new_stmt)
    except _GiveUp:
        return None
    new_reads = {id(load) for _, _, load in _facts_of(new).stack_reads}
    for r_off, r_size, load in info.facts.stack_reads:
        if _overlap(off, size, r_off, r_size) and id(load) not in new_reads:
            return None
    return new_stmt


def _facts_of(expr) -> _Facts:
    f = _Facts()
    _walk(expr, f)
    return f


# Registers that carry no value across a call or a return in compiled code.  The devirtualised code
# assigns them because the VM restores a saved flags word before every native call.
FLAG_REGISTER_NAMES = ("d", "id", "ac", "cc_op", "cc_dep1", "cc_dep2", "cc_ndep")


def flag_register_ranges(arch) -> List[Tuple[int, int]]:
    """(offset, size) of the registers of `arch` whose assignments may be removed when nothing reads them."""
    out = []
    for name in FLAG_REGISTER_NAMES:
        if name in arch.registers:
            out.append(tuple(arch.registers[name]))
    return out


def _is_flag_register(reg: Tuple[int, int], flag_regs) -> bool:
    return any(off <= reg[0] and reg[0] + reg[1] <= off + size for off, size in flag_regs)


def _sweep_dead(graph, flag_regs=()) -> int:
    """
    Remove stores to private stack slots and assignments to temporaries and flag registers whose values
    never reach a statement with an effect.  Returns the number of statements removed.

    Liveness is flow-insensitive: a statement that is kept keeps every store to the bytes it loads and
    every assignment to the temporaries and flag registers it reads, wherever they are.
    """
    fn = _Function(graph)
    stmts = []  # (block, index, info, removable)
    writers_by_byte = defaultdict(list)
    writers_by_tmp = defaultdict(list)
    reg_writers = []
    for block in fn.blocks:
        for idx, info in enumerate(fn.infos[block]):
            stmt = block.statements[idx]
            removable = False
            if not info.facts.calls and not info.is_call:
                if isinstance(stmt, Stmt.Store) and info.stack_write is not None:
                    removable = fn.private(*info.stack_write)
                elif isinstance(stmt, Stmt.Assignment):
                    if info.tmp_writes:
                        removable = True
                    elif info.reg_writes:
                        removable = all(_is_flag_register(r, flag_regs) for r in info.reg_writes)
            n = len(stmts)
            stmts.append((block, idx, info, removable))
            if removable:
                if info.stack_write is not None:
                    off, size = info.stack_write
                    for byte in range(off, off + size):
                        writers_by_byte[byte].append(n)
                for t in info.tmp_writes:
                    writers_by_tmp[t].append(n)
                if info.reg_writes:
                    reg_writers.append(n)
    if not any(removable for _, _, _, removable in stmts):
        return 0

    live = [not removable for _, _, _, removable in stmts]
    work = [n for n, is_live in enumerate(live) if is_live]

    def keep(n):
        if not live[n]:
            live[n] = True
            work.append(n)

    while work:
        info = stmts[work.pop()][2]
        for off, size, _ in info.facts.stack_reads:
            for byte in range(off, off + size):
                for n in writers_by_byte.get(byte, ()):
                    keep(n)
        for t in info.facts.tmps:
            for n in writers_by_tmp.get(t, ()):
                keep(n)
        if info.facts.regs:
            for n in reg_writers:
                if not live[n] and any(_regs_overlap(r, w) for r in info.facts.regs for w in stmts[n][2].reg_writes):
                    keep(n)

    dead_by_block = defaultdict(set)
    for n, (block, idx, _, _) in enumerate(stmts):
        if not live[n]:
            dead_by_block[block].add(idx)
    for block, dead in dead_by_block.items():
        block.statements = [st for i, st in enumerate(block.statements) if i not in dead]
    return sum(len(d) for d in dead_by_block.values())


def _one_round(graph) -> int:
    """Apply at most one rewrite per block.  Returns the number of rewrites."""
    fn = _Function(graph)
    changed = 0
    for block in fn.blocks:
        stmts = block.statements
        infos = fn.infos[block]
        for i, stmt in enumerate(stmts):
            info = infos[i]
            if isinstance(stmt, Stmt.Assignment) and isinstance(stmt.dst, Expr.Tmp):
                if _forward_tmp(fn, block, i):
                    changed += 1
                    break
                continue
            if info.stack_write is None or not isinstance(stmt, Stmt.Store):
                continue
            off, size = info.stack_write
            if not fn.private(off, size):
                continue
            data = stmt.data
            if getattr(data, "bits", None) != size * 8:
                continue

            # which reads can see this value?  if the block overwrites the slot further down, only the ones
            # up to there; otherwise every read of the slot in the function
            local = _reads_until_overwritten(fn, block, i, off, size)
            if local is not None:
                reads = [(block, j, r_off, r_size, load) for j, r_off, r_size, load in local]
            else:
                reads = _readers_of_store(fn, block, i, off, size)

            # dead store
            if not reads:
                if info.facts.calls:
                    continue
                block.statements = stmts[:i] + stmts[i + 1:]
                changed += 1
                break

            if len(reads) != 1:
                continue
            r_block, j, r_off, r_size, load = reads[0]
            if r_block is not block or j <= i or r_off != off:
                continue
            also = None  # a second store that the rewrite makes dead
            if getattr(stmt, "endness", None) != load.endness:
                continue
            data_facts = info.facts  # a stack store's facts are exactly those of its data
            if not _no_write_between(fn, block, i, j, off, size) or not _movable(fn, block, i, j, data_facts):
                continue

            new = data
            if r_size == size:
                old = load
            elif r_size < size and load.endness == "Iend_LE":
                # only the low part of what was stored is read
                old = load
                new = _low_part(data, r_size * 8)
            elif r_size > size and load.endness == "Iend_LE":
                if local is not None or not fn.private(r_off, r_size):
                    continue
                old = _find_truncation(stmts[j], load)
                if old is not None and old.to_bits == size * 8:
                    # the wider read is cut back to exactly what was stored; it must be the only read of
                    # everything it covers
                    if len(fn.reads_of(r_off, r_size)) != 1:
                        continue
                else:
                    # read whole.  what lies above the stored value must then be known: a zero stored there
                    # makes the read a zero extension (a VM widens a 32-bit value by pushing it and a zero
                    # and popping 64 bits).  that store goes too, so this read has to be all that sees it
                    also = _zero_store_above(fn, block, j, off + size, r_size - size)
                    if also is None or also == i:
                        continue
                    upper = _readers_of_store(fn, block, also, off + size, r_size - size)
                    if len(upper) != 1 or upper[0][0] is not block or upper[0][1] != j:
                        continue
                    old = load
                    new = Expr.Convert(None, size * 8, r_size * 8, False, data, **data.tags)
            else:
                continue

            new_stmt = _replace_in_stmt(stmts[j], old, new, off, size)
            if new_stmt is None:
                continue
            new_list = list(stmts)
            new_list[j] = new_stmt
            for dead in sorted({i, also} - {None}, reverse=True):
                del new_list[dead]
                changed += 1
            changed -= 1  # counted again below
            block.statements = new_list
            changed += 1
            break
    return changed


def lowest_escaped_stack_offset(blocks, leaving_only: bool = False, static_stores_leave: bool = True) -> Optional[int]:
    """
    The lowest stack offset whose address is used as a value somewhere in the given blocks, or None if no stack
    address is.  See `escaped_stack_offsets`.
    """
    offsets = escaped_stack_offsets(blocks, leaving_only=leaving_only, static_stores_leave=static_stores_leave)
    return min(offsets) if offsets else None


_FLAG_HELPERS = ("calculate_eflags", "calculate_rflags", "calculate_condition")


def _is_flag_word(expr) -> bool:
    """A VEX flag helper or a comparison: what it yields says something about its operands but is none of them."""
    if isinstance(expr, Expr.VEXCCallExpression):
        name = expr.cee_name if isinstance(expr.cee_name, str) else ""
        return any(helper in name for helper in _FLAG_HELPERS)
    if isinstance(expr, Expr.BinaryOp):
        return expr.op.startswith("Cmp") or expr.op in ("LogicalAnd", "LogicalOr")
    return False


def escaped_stack_offsets(blocks, leaving_only: bool = False, static_stores_leave: bool = True) -> Set[int]:
    """
    The stack offsets whose addresses are used as values somewhere in the given blocks.

    A pointer that leaves the function may be used to reach anything at or above it -- the rest of a struct, the
    elements of an array -- so nothing at or above the lowest of them is private to the function.

    :param leaving_only: Count only addresses that provably leave the function: arguments of calls, data stored
                         through a pointer or at a static address, returned values.  A VM also parks stack
                         addresses in its own context (saved stack pointers, mostly); with this flag those do not
                         count, and neither does address arithmetic.
    :param static_stores_leave: Whether data stored at a static address leaves the function.  It does not when
                         the function's stores to static addresses are its own business -- the decompiler's
                         ``allow_global_dead_ass_elim``, which a sample sets when the VM keeps its context
                         there (Themida does, and saves the stack pointer in it at every turn).

    Unlike the rest of this module the scan never gives up: what it cannot look into it skips, which makes the
    result a lower bound on what escapes, for callers that only want to be more careful than they were.
    """
    found: Set[int] = set()

    def note(offset):
        if isinstance(offset, int):
            found.add(offset)

    def children(expr):
        out = []
        ops = getattr(expr, "operands", None)
        if isinstance(ops, (list, tuple)):
            out += [c for c in ops if isinstance(c, (Expr.Expression, Stmt.Call))]
        for attr in ("operand", "cond", "iftrue", "iffalse", "dirty_expr"):
            child = getattr(expr, attr, None)
            if isinstance(child, (Expr.Expression, Stmt.Call)):
                out.append(child)
        return out

    def value(expr, leaves: bool, depth=0):
        """`leaves`: the value of `expr` goes somewhere outside the function."""
        if depth > 200 or expr is None:
            return
        if isinstance(expr, Expr.StackBaseOffset):
            if leaves or not leaving_only:
                note(expr.offset)
            return
        if isinstance(expr, Expr.Load):
            if not isinstance(expr.addr, Expr.StackBaseOffset):
                # an address computed from a stack address is arithmetic on it, not a way out
                value(expr.addr, False, depth + 1)
            return
        if isinstance(expr, Stmt.Call):
            if isinstance(expr.target, Expr.Expression):
                value(expr.target, False, depth + 1)
            for arg in expr.args or ():
                value(arg, True, depth + 1)
            return
        if _is_flag_word(expr):
            # the flags of ``add esp, 8`` are computed from the stack pointer, and a VM that saves them in its
            # context stores that word at a static address.  A flag word or a truth value is not the address.
            leaves = False
        for child in children(expr):
            value(child, leaves, depth + 1)

    for block in blocks:
        for stmt in getattr(block, "statements", None) or ():
            if isinstance(stmt, Stmt.Store):
                to_stack = isinstance(stmt.addr, Expr.StackBaseOffset)
                if not to_stack:
                    value(stmt.addr, False)
                stays = to_stack or (not static_stores_leave and isinstance(stmt.addr, Expr.Const))
                value(stmt.data, not stays)
            elif isinstance(stmt, Stmt.Assignment):
                value(stmt.src, False)
            elif isinstance(stmt, Stmt.Call):
                value(stmt, False)
            elif isinstance(stmt, Stmt.ConditionalJump):
                value(stmt.condition, False)
            elif isinstance(stmt, Stmt.Return):
                for e in stmt.ret_exprs or ():
                    value(e, True)
            elif isinstance(stmt, Stmt.Jump):
                if isinstance(stmt.target, Expr.Expression):
                    value(stmt.target, False)
    return found


# --- copies that put a value back where it already is ------------------------------------------
#
# A VM saves the native registers into its context before a call and restores them afterwards.  After
# devirtualisation that is a chain of copies, and in a loop the chain closes:
#
#     while (true) { v13 = v0; ...; v14 = FindNextFileW(v13, &v7); v2 = v13; if (!v14) break; ...; v0 = v2; }
#
# ``v0 = v2`` assigns v0 the value it already has.  Which locations hold the same value is a forward
# "available copies" analysis: the state is a partition of the tracked locations (private stack slots,
# registers, temporaries), a plain copy ``x = y`` moves x into y's class, any other write to x makes x a
# class of its own, a call does that to every register that is not callee-saved, and where paths meet
# only what holds on all of them survives.  A copy between two locations already in one class is removed.

def indexed_stack_bases(blocks) -> Set[int]:
    """
    The stack offsets that serve as the base of a computed memory access somewhere in the given blocks:
    ``*(&v18 + 4 * i)``.  Such an address is the start of an object of its own (an array, usually) even if
    it is never handed to anyone.  Like `escaped_stack_offsets` this never gives up.
    """
    found: Set[int] = set()
    for block in blocks:
        for stmt in getattr(block, "statements", None) or ():
            for node in _expressions(stmt):
                addr = None
                if isinstance(node, (Expr.Load, Stmt.Store)):
                    addr = node.addr
                if addr is None or isinstance(addr, Expr.StackBaseOffset):
                    continue
                for inner in _expressions(addr):
                    if isinstance(inner, Expr.StackBaseOffset) and isinstance(inner.offset, int):
                        offset = inner.offset
                        bits = getattr(inner, "bits", None) or 64
                        if offset >= 0 and offset >> (bits - 1) & 1:
                            offset -= 1 << bits  # stored unsigned
                        found.add(offset)
    return found


def callee_saved_register_ranges(arch, cc=None) -> List[Tuple[int, int]]:
    """
    (offset, size) of the general purpose registers a callee preserves, for the given calling convention
    (an instance or class with CALLER_SAVED_REGS).  Empty if that cannot be told.
    """
    caller_saved = getattr(cc, "CALLER_SAVED_REGS", None)
    if not caller_saved:
        return []
    by_arch = {
        "AMD64": ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"),
        "X86": ("ebx", "ebp", "esi", "edi"),
    }
    out = []
    for name in by_arch.get(arch.name, ()):
        if name not in caller_saved and name in arch.registers:
            out.append(tuple(arch.registers[name]))
    return out


def _tracked(expr, fn: "_Function"):
    """The location `expr` reads, if it is a plain read of a tracked location."""
    if isinstance(expr, Expr.Load):
        if isinstance(expr.addr, Expr.StackBaseOffset) and isinstance(expr.size, int) \
                and expr.guard is None and fn.private(expr.addr.offset, expr.size):
            return ("s", expr.addr.offset, expr.size)
        return None
    if isinstance(expr, Expr.Register):
        return ("r", expr.reg_offset, expr.size)
    if isinstance(expr, Expr.Tmp):
        return ("t", expr.tmp_idx, expr.bits)
    return None


def _copy_of(stmt, info: _StmtInfo, fn: "_Function"):
    """(destination, source) if the statement is a plain copy between tracked locations, else (destination, None)."""
    dst = None
    src_expr = None
    if isinstance(stmt, Stmt.Store) and info.stack_write is not None:
        off, size = info.stack_write
        if fn.private(off, size):
            dst = ("s", off, size)
            src_expr = stmt.data
    elif isinstance(stmt, Stmt.Assignment):
        if isinstance(stmt.dst, Expr.Register):
            dst = ("r", stmt.dst.reg_offset, stmt.dst.size)
        elif isinstance(stmt.dst, Expr.Tmp):
            dst = ("t", stmt.dst.tmp_idx, stmt.dst.bits)
        src_expr = stmt.src
    if dst is None:
        return None, None
    src = _tracked(src_expr, fn)
    if src is None or src == dst:
        return dst, None
    # same width on both sides
    width = lambda loc: loc[2] if loc[0] == "t" else loc[2] * 8
    if width(src) != width(dst):
        return dst, None
    return dst, src


def _loc_killed(loc, info: _StmtInfo, callee_saved) -> bool:
    kind = loc[0]
    if kind == "s":
        w = info.stack_write
        return w is not None and _overlap(loc[1], loc[2], w[0], w[1])
    if kind == "r":
        if any(_regs_overlap((loc[1], loc[2]), w) for w in info.reg_writes):
            return True
        if info.is_call or info.facts.calls:
            return not any(off <= loc[1] and loc[1] + loc[2] <= off + size for off, size in callee_saved)
        return False
    return loc[1] in info.tmp_writes


def _copies_transfer(partition: frozenset, stmt, info: _StmtInfo, fn: "_Function", callee_saved):
    """:return: (partition after the statement, True if the statement is a copy between equal locations)"""
    dst, src = _copy_of(stmt, info, fn)
    if src is not None and any(dst in cls and src in cls for cls in partition):
        return partition, True
    classes = []
    for cls in partition:
        kept = frozenset(loc for loc in cls if not _loc_killed(loc, info, callee_saved))
        if len(kept) > 1:
            classes.append(kept)
    if src is not None and not _loc_killed(src, info, callee_saved):
        for n, cls in enumerate(classes):
            if src in cls:
                classes[n] = cls | {dst}
                break
        else:
            classes.append(frozenset((dst, src)))
    return frozenset(classes), False


def _copies_meet(a: frozenset, b: frozenset) -> frozenset:
    out = set()
    for x in a:
        for y in b:
            both = x & y
            if len(both) > 1:
                out.add(both)
    return frozenset(out)


def _remove_redundant_copies(graph, callee_saved=()) -> int:
    """Remove copies between locations that already hold the same value.  Returns the number removed."""
    fn = _Function(graph)
    blocks = fn.blocks
    entries = [b for b in blocks if graph.in_degree(b) == 0]
    if not entries:
        return 0
    out_state: Dict[object, frozenset] = {}
    order = list(blocks)

    def block_in(block):
        states = [out_state[p] for p in graph.predecessors(block) if p in out_state]
        if graph.in_degree(block) == 0:
            return frozenset()
        if not states:
            return None  # not reached yet
        state = states[0]
        for other in states[1:]:
            state = _copies_meet(state, other)
        return state

    def run(block, state, collect=None):
        for idx, (stmt, info) in enumerate(zip(block.statements, fn.infos[block])):
            state, redundant = _copies_transfer(state, stmt, info, fn, callee_saved)
            if redundant and collect is not None:
                collect.add(idx)
        return state

    changed = True
    rounds = 0
    while changed and rounds < 200:
        changed = False
        rounds += 1
        for block in order:
            state = block_in(block)
            if state is None:
                continue
            new_out = run(block, state)
            if out_state.get(block) != new_out:
                out_state[block] = new_out
                changed = True
    if changed:
        return 0  # no fixed point within the budget: touch nothing

    candidates: Dict[object, Set[int]] = {}
    for block in order:
        state = block_in(block)
        if state is None:
            continue
        redundant: Set[int] = set()
        run(block, state, redundant)
        if redundant:
            candidates[block] = redundant

    # an assignment to a register is one of several definitions of it, and variable recovery has given each
    # its own variable.  with the copy gone the reads behind it are reached by an earlier definition, so they
    # must carry that definition's variable -- otherwise that definition seems to have no more than its other
    # uses, gets folded into one of them, and the reads are left with a variable nothing assigns
    # (samples/blaster_vmp: ``v4 = v23 + 1`` with no ``v23 = ...`` anywhere).
    removed = 0
    for block, redundant in candidates.items():
        keep: Set[int] = set()
        for idx in sorted(redundant):
            stmt = block.statements[idx]
            is_register_copy = isinstance(stmt, Stmt.Assignment) and isinstance(stmt.dst, Expr.Register)
            if is_register_copy and getattr(stmt.dst, "variable", None) is not None:
                if not _relink_register_reads(graph, block, idx, stmt.dst, candidates):
                    keep.add(idx)
        redundant -= keep
        if redundant:
            block.statements = [st for i, st in enumerate(block.statements) if i not in redundant]
            removed += len(redundant)
    return removed


def _register_written(stmt) -> Optional[Expr.Register]:
    if isinstance(stmt, Stmt.Assignment) and isinstance(stmt.dst, Expr.Register):
        return stmt.dst
    if isinstance(stmt, Stmt.Call) and isinstance(stmt.ret_expr, Expr.Register):
        return stmt.ret_expr
    return None


def _reaching_register_definitions(graph, block, idx: int, reg: Expr.Register):
    """
    The assignments that may have written `reg` last when control arrives at statement `idx` of `block`
    (that statement itself not counted): a list of (block, index, destination expression), or None if the
    register may still hold what it held on entry to the function or was last written only in part.
    """
    me = (reg.reg_offset, reg.size)

    def scan(b, upto):
        for j in range(upto - 1, -1, -1):
            if b is block and j == idx:
                continue
            dst = _register_written(b.statements[j])
            if dst is None or not _regs_overlap((dst.reg_offset, dst.size), me):
                continue
            return (b, j, dst) if (dst.reg_offset, dst.size) == me else False
        return None

    first = scan(block, idx)
    if first is False:
        return None
    if first is not None:
        return [first]
    found = []
    seen = set()
    work = list(graph.predecessors(block))
    if not work:
        return None
    while work:
        b = work.pop()
        if b in seen:
            continue
        seen.add(b)
        hit = scan(b, len(b.statements))
        if hit is False:
            return None
        if hit is not None:
            found.append(hit)
            continue
        preds = list(graph.predecessors(b))
        if not preds:
            return None  # the entry of the function, and nothing has assigned the register
        work.extend(preds)
    return found or None


def _expressions(node, depth=0):
    """Every expression in a statement (or expression), the node itself included."""
    if depth > 200:
        return
    yield node
    for attr in ("operands", "args", "ret_exprs"):
        children = getattr(node, attr, None)
        if isinstance(children, (list, tuple)):
            for child in children:
                if isinstance(child, (Expr.Expression, Stmt.Statement)):
                    yield from _expressions(child, depth + 1)
    for attr in ("operand", "addr", "data", "src", "dst", "condition", "target", "ret_expr", "fp_ret_expr", "cond",
                 "iftrue", "iffalse", "guard", "alt", "dirty_expr"):
        child = getattr(node, attr, None)
        if isinstance(child, (Expr.Expression, Stmt.Statement)):
            yield from _expressions(child, depth + 1)


def _relink_register_reads(graph, block, idx: int, dst: Expr.Register, being_removed) -> bool:
    """
    Before the assignment to `dst` at statement `idx` of `block` is removed as a redundant copy: give every
    register expression that carries its variable the variable of the definition that reaches from now on.

    :return: False if that cannot be done -- no single earlier definition, or one that is being removed in the
             same round -- in which case the assignment has to stay.
    """
    definitions = _reaching_register_definitions(graph, block, idx, dst)
    if not definitions:
        return False
    variables = []
    for b, j, d in definitions:
        if j in being_removed.get(b, ()):
            return False
        var = getattr(d, "variable", None)
        if var is None:
            return False
        if not any(var is v for v in variables):
            variables.append(var)
    if len(variables) != 1:
        return False
    old, new = dst.variable, variables[0]
    if old is new:
        return True
    for b in graph.nodes():
        for stmt in getattr(b, "statements", None) or ():
            for node in _expressions(stmt):
                if isinstance(node, Expr.Register) and getattr(node, "variable", None) is old:
                    node.variable = new
    return True


def forward_stack_temps(graph, arch=None, callee_saved=()) -> int:
    """
    Rewrite the AIL graph in place (statement lists of its blocks are replaced, statements are not mutated).

    :param arch:         The architecture; when given, dead assignments to its flag registers are removed too.
    :param callee_saved: (offset, size) of the registers calls preserve, see `callee_saved_register_ranges`.
    :return:             The number of statements removed.
    """
    total = 0
    flag_regs = flag_register_ranges(arch) if arch is not None else ()
    try:
        for _ in range(MAX_ROUNDS):
            n = _remove_redundant_copies(graph, callee_saved)
            n += _sweep_dead(graph, flag_regs)
            n += _one_round(graph)
            if not n:
                break
            total += n
    except _GiveUp as ex:
        _l.debug("Stack temporaries were not forwarded: %s", ex)
    return total


def simplify_merged_logic(graph, project=None, kb=None, func_addr=None) -> None:
    """
    Forwarding joins expressions that were spread over several scratch slots, after the last round of
    peephole simplification has run.  Give the bitwise rules one more look at the result: a VM's
    NOR-encoded ``a ^ b`` only becomes one expression here.
    """
    # imported here: the peephole package imports the decompiler package
    from .peephole_optimizations.bitwise_canonicalization import BitwiseCanonicalization  # pylint:disable=import-outside-toplevel
    from .peephole_optimizations.remove_redundant_negations import RemoveRedundantNegations  # pylint:disable=import-outside-toplevel
    from .peephole_optimizations.remove_cascading_conversions import RemoveCascadingConversions  # pylint:disable=import-outside-toplevel
    from .peephole_optimizations.equality_with_offset import EqualityWithOffset  # pylint:disable=import-outside-toplevel
    from .utils import peephole_optimize_exprs  # pylint:disable=import-outside-toplevel

    opts = [cls(project, kb, func_addr)
            for cls in (BitwiseCanonicalization, RemoveRedundantNegations, RemoveCascadingConversions,
                        EqualityWithOffset)]
    for block in graph.nodes():
        if getattr(block, "statements", None):
            peephole_optimize_exprs(block, opts)

