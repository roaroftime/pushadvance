"""
Slots at static addresses that the function uses as its own variables become stack slots.

Themida keeps the registers of its virtual machine at fixed addresses in its own section.  A value the
program holds in a register across a call or around a loop therefore travels through global memory ::

    block 1:   STORE(0x5851ea) = eax              ; the handle FindFirstFileW returned
    block 5:   FindNextFileW(Load(0x5851ea), ...)

and the propagator, which carries values through registers and stack slots, does not look at global
memory: the output reads ``g_5851ea = v4; ... FindNextFileW(g_5851ea, &v0)``, and an address computed
from such a slot (``Load(0xeb8ea1) - 224`` for ``&sa``) never becomes the address of a local.  The
VMProtect builds of the same programs do not have the problem, because VMProtect's context is on the
stack.

So the slots are moved there.  A slot is moved only if the function, taken alone, could not tell the
difference:

* the sample says the function's stores to static addresses are its own business (the decompiler's
  ``allow_global_dead_ass_elim``; the caller checks that);
* every access that touches the slot's bytes is a plain load or store of exactly that address and
  size -- nothing reads half of it or two of them at once;
* the address is not used as a value anywhere (it could then be reached through a pointer);
* on every path from the entry the slot is written before it is read.  A slot that is read first holds
  something from before the call -- a real global, or context this function did not set up -- and stays
  where it is;
* it is not a slot that is only ever set to 0 or 1.  That is the flag the front end makes when it splits a
  branch the VM takes twice (``g = 0; if (c) g = 1; ... if (g == 0)``), and the pass that folds it back into
  one condition (Clinic.remove_redundant_conditional_check) looks for it at its static address.

What is lost is the store that is still in the slot when the function returns, which is exactly what
``allow_global_dead_ass_elim`` already says nobody looks at.  The new slots lie below everything the
function has on its stack, 16 bytes apart, so that they are ordinary private stack temporaries to every
later pass.
"""
from bisect import bisect_left
from typing import Dict, List, Optional, Set, Tuple
import logging

from ailment import Expr, Stmt

_l = logging.getLogger(name=__name__)

MAX_SLOT_SIZE = 16
SLOT_SPACING = 16
GAP_BELOW_FRAME = 0x1000
LARGEST_FRAME = 0x1000000  # a "stack offset" beyond this is the stack pointer inside some junk arithmetic

_LIST_ATTRS = ("operands", "args", "ret_exprs", "stmts")
_CHILD_ATTRS = ("operand", "addr", "data", "src", "dst", "condition", "target", "true_target", "false_target",
                "ret_expr", "fp_ret_expr", "cond", "iftrue", "iffalse", "guard", "alt", "dirty_expr", "expr")


def _children(node):
    """(child, is the address of this load or store) for every expression or statement directly inside `node`."""
    is_access = isinstance(node, (Expr.Load, Stmt.Store))
    for attr in _LIST_ATTRS:
        children = getattr(node, attr, None)
        if isinstance(children, (list, tuple)):
            for child in children:
                if isinstance(child, (Expr.Expression, Stmt.Statement)):
                    yield child, False
    for attr in _CHILD_ATTRS:
        child = getattr(node, attr, None)
        if isinstance(child, (Expr.Expression, Stmt.Statement)):
            yield child, is_access and attr == "addr"


def _is_static(addr) -> bool:
    return isinstance(addr, Expr.Const) and isinstance(addr.value, int)


class _Uses:
    """What one statement does with static addresses."""

    __slots__ = ("loads", "store", "store_is_flag", "values", "stack_offsets")

    def __init__(self, stmt):
        self.loads: List[Tuple[int, int, bool]] = []  # address, size, plain
        self.store: Optional[Tuple[int, int, bool]] = None  # address, size, plain (the statement itself)
        self.store_is_flag = False  # ... and it stores the constant 0 or 1
        self.values: Set[int] = set()  # constants that are not the address of a load or a store
        self.stack_offsets: Set[int] = set()
        if isinstance(stmt, Stmt.Store) and _is_static(stmt.addr):
            self.store = (stmt.addr.value, stmt.size, stmt.guard is None and isinstance(stmt.size, int))
            self.store_is_flag = isinstance(stmt.data, Expr.Const) and stmt.data.value in (0, 1)
        self._visit(stmt, False, 0)

    def _visit(self, node, is_addr: bool, depth: int):
        if depth > 300:
            raise RecursionError("expression too deep")
        if isinstance(node, Expr.Const):
            if not is_addr and isinstance(node.value, int):
                self.values.add(node.value)
            return
        if isinstance(node, Expr.StackBaseOffset):
            self.stack_offsets.add(node.offset)
            return
        if isinstance(node, Expr.Load) and _is_static(node.addr):
            plain = isinstance(node.size, int) and getattr(node, "guard", None) is None \
                and getattr(node, "alt", None) is None
            self.loads.append((node.addr.value, node.size if isinstance(node.size, int) else 1, plain))
        for child, child_is_addr in _children(node):
            self._visit(child, child_is_addr, depth + 1)


def _overlap(a: int, n: int, b: int, m: int) -> bool:
    return a < b + m and b < a + n


def _candidates(uses: Dict[Tuple[int, int], _Uses]) -> Set[Tuple[int, int]]:
    """The (address, size) slots that are only ever accessed whole and whose addresses are not values."""
    accesses: Dict[Tuple[int, int], bool] = {}
    values: Set[int] = set()
    for u in uses.values():
        values |= u.values
        for addr, size, plain in u.loads + ([u.store] if u.store is not None else []):
            accesses[(addr, size)] = accesses.get((addr, size), True) and plain
    ordered = sorted(accesses)
    widest = max((size for _, size in ordered), default=0)
    values_sorted = sorted(values)
    out = set()
    for i, (addr, size) in enumerate(ordered):
        if not accesses[(addr, size)] or not 0 < size <= MAX_SLOT_SIZE:
            continue
        clash = False
        j = i - 1
        while j >= 0 and ordered[j][0] + widest > addr:
            if _overlap(addr, size, *ordered[j]):
                clash = True
                break
            j -= 1
        j = i + 1
        while not clash and j < len(ordered) and ordered[j][0] < addr + size:
            clash = True
        if clash:
            continue
        k = bisect_left(values_sorted, addr)
        if k < len(values_sorted) and values_sorted[k] < addr + size:
            continue
        out.add((addr, size))
    return out


def _flags(uses: Dict[Tuple[int, int], _Uses]) -> Set[Tuple[int, int]]:
    """The slots every store to which stores the constant 0 or 1."""
    only_flags: Dict[Tuple[int, int], bool] = {}
    for u in uses.values():
        if u.store is not None:
            slot = (u.store[0], u.store[1])
            only_flags[slot] = only_flags.get(slot, True) and u.store_is_flag
    return {slot for slot, flag in only_flags.items() if flag}


def _written_before_read(graph, uses: Dict[Tuple[int, int], _Uses], slots: Set[Tuple[int, int]]) -> Set[Tuple[int, int]]:
    """The slots of `slots` that no path from an entry of the graph reads before it has written them."""
    entries = [b for b in graph.nodes() if graph.in_degree(b) == 0]
    if not entries:
        return set()
    stored_in: Dict[object, Set[Tuple[int, int]]] = {}
    for block in graph.nodes():
        s = set()
        for i in range(len(block.statements)):
            u = uses[(id(block), i)]
            if u.store is not None and u.store[2] and (u.store[0], u.store[1]) in slots:
                s.add((u.store[0], u.store[1]))
        stored_in[block] = s

    # which slots have certainly been written when a block is entered
    at_entry: Dict[object, Optional[Set[Tuple[int, int]]]] = {b: None for b in graph.nodes()}  # None: everything
    for b in entries:
        at_entry[b] = set()
    work = list(entries)
    while work:
        block = work.pop()
        out = at_entry[block] | stored_in[block]
        for succ in graph.successors(block):
            old = at_entry[succ]
            new = set(out) if old is None else old & out
            if old is None or new != old:
                at_entry[succ] = new
                work.append(succ)

    good = set(slots)
    for block in graph.nodes():
        written = at_entry[block]
        if written is None:
            # not reachable from an entry: nothing is known there
            written = set()
        written = set(written)
        for i in range(len(block.statements)):
            u = uses[(id(block), i)]
            for addr, size, _ in u.loads:
                if (addr, size) in good and (addr, size) not in written:
                    good.discard((addr, size))
            if u.store is not None and u.store[2]:
                written.add((u.store[0], u.store[1]))
    return good


def _first_access(node, offsets: Dict[Tuple[int, int], int], depth: int = 0):
    """The address expression of some load or store of a slot in `offsets` inside `node`, with its slot."""
    if depth > 300:
        return None
    if isinstance(node, (Expr.Load, Stmt.Store)) and _is_static(node.addr) and isinstance(node.size, int) \
            and (node.addr.value, node.size) in offsets:
        return node.addr, (node.addr.value, node.size)
    for child, _ in _children(node):
        found = _first_access(child, offsets, depth + 1)
        if found is not None:
            return found
    return None


def _redirect(stmt, offsets: Dict[Tuple[int, int], int]):
    """`stmt` with every access of a slot in `offsets` going to the stack, or None if that cannot be done."""
    for _ in range(10000):
        found = _first_access(stmt, offsets)
        if found is None:
            return stmt
        addr, slot = found
        new_addr = Expr.StackBaseOffset(addr.idx, addr.bits, offsets[slot], **addr.tags)
        if isinstance(stmt, Stmt.Store) and stmt.addr is addr:
            stmt = Stmt.Store(stmt.idx, new_addr, stmt.data, stmt.size, stmt.endness, guard=stmt.guard,
                              variable=stmt.variable, offset=stmt.offset, **stmt.tags)
            continue
        replaced, new_stmt = stmt.replace(addr, new_addr)
        if not replaced or new_stmt is None:
            return None
        stmt = new_stmt
    return None


def promote_static_slots(graph, report: Optional[dict] = None) -> Dict[int, Tuple[int, int]]:
    """
    Move the function's private static slots to the stack, in place.

    :param graph:   The AIL graph of the function (after call sites are made, so that what a call is given counts).
    :param report:  If given, filled with (address, size) -> why the slot stayed where it is.
    :return:        address -> (size, stack offset) of every slot that was moved.
    """
    uses: Dict[Tuple[int, int], _Uses] = {}
    lowest = 0
    for block in graph.nodes():
        for i, stmt in enumerate(block.statements):
            try:
                u = _Uses(stmt)
            except RecursionError:
                return {}
            uses[(id(block), i)] = u
            for off in u.stack_offsets:
                if -LARGEST_FRAME <= off < lowest:
                    lowest = off

    slots = _candidates(uses)
    flags = _flags(uses)
    if report is not None:
        for slot in slots & flags:
            report[slot] = "only ever set to 0 or 1"
    slots -= flags
    if report is not None:
        for u in uses.values():
            for addr, size, _ in u.loads + ([u.store] if u.store is not None else []):
                if (addr, size) not in slots:
                    report.setdefault((addr, size), "not accessed whole, or its address is a value")
    if not slots:
        return {}
    ordered = _written_before_read(graph, uses, slots)
    if report is not None:
        for slot in slots - ordered:
            report[slot] = "read before it is written"
    slots = ordered

    while slots:
        base = (lowest // SLOT_SPACING) * SLOT_SPACING - GAP_BELOW_FRAME
        offsets = {slot: base - SLOT_SPACING * (n + 1) for n, slot in enumerate(sorted(slots))}
        new_stmts: Dict[Tuple[int, int], object] = {}
        failed: Set[Tuple[int, int]] = set()
        for block in graph.nodes():
            for i, stmt in enumerate(block.statements):
                u = uses[(id(block), i)]
                touched = {(a, s) for a, s, _ in u.loads if (a, s) in offsets}
                if u.store is not None and (u.store[0], u.store[1]) in offsets:
                    touched.add((u.store[0], u.store[1]))
                if not touched:
                    continue
                new_stmt = _redirect(stmt, offsets)
                if new_stmt is None:
                    failed |= touched
                else:
                    new_stmts[(id(block), i)] = new_stmt
        if failed:
            # a statement that could not be rewritten: its slots stay, and the rest is done again without them
            slots -= failed
            continue
        for block in graph.nodes():
            for i in range(len(block.statements)):
                new_stmt = new_stmts.get((id(block), i))
                if new_stmt is not None:
                    block.statements[i] = new_stmt
        return {addr: (size, offsets[(addr, size)]) for addr, size in slots}
    return {}
