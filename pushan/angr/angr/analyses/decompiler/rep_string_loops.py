"""
Turn the loops that ``rep movs`` and ``rep stos`` are lifted to into ``memcpy`` and ``memset`` calls.

VEX models a ``rep``-prefixed string instruction as a block that jumps to itself::

    if (rcx == 0) goto next;  rcx = rcx - 1;  *rdi = *rsi;  rdi = rdi + 1;  rsi = rsi + 1;  goto self

Compilers use them to initialise local arrays (``char name[MAX_PATH] = "NOTEPAD.EXE";`` is one
``rep movsb`` for the string and one ``rep stosb`` for the zeroes behind it).  The decompiler does
badly with the loop form.  The store goes through a register, so nothing connects it to the array,
and the array is only ever read by a callee that is handed its address -- dead-store removal
deletes the store and the pseudocode is left with ::

    for (v26 = 11; v26; v26 -= 1);
    for (v27 = 247; v27; v27 -= 1);
    ...
    strcmp(strupr(&name), &v24)          /* v24 is never written */

As a call the same instruction keeps its meaning by construction: the destination is an argument,
so the array counts as handed out and the stores that initialise the rest of it survive as well.

    rep movs (element size s)    ==>   memcpy(rdi, rsi, rcx * s); rdi += rcx * s; rsi += rcx * s; rcx = 0
    rep stos, constant or byte   ==>   memset(rdi, value, rcx * s); rdi += rcx * s; rcx = 0

Only the forward direction is matched (the direction flag is clear in compiled code, and the lifted
block says which way the pointers move), and for elements wider than a byte ``rep stos`` only when
the constant is the same byte repeated.  A block that contains anything else is left alone.

The front end hands over the first iteration of such an instruction already executed -- a plain
store in front of a loop that does the rest -- so the string above arrives as
``name[0] = 'N'; memcpy(&name[1], "OTEPAD.EXE", 11); name[12] = 0; memset(&name[13], 0, 247);``.
Once the arguments are constants, :func:`absorb_peeled_iterations` puts a store that directly
precedes such a call, writes the element just below its destination and writes what the call would
have written there (the fill byte, or the bytes just below the source in the binary) back into the
call: ``memcpy(&name, "NOTEPAD.EXE", 12); memset(&name[12], 0, 248);``.
"""
from typing import Optional
import logging

from ailment.expression import BinaryOp, Const, Load, Register, StackBaseOffset
from ailment.statement import Assignment, Call, ConditionalJump, Jump, Label, Store

_l = logging.getLogger(name=__name__)

# set on the calls made here: they stand for an instruction, so no return address was pushed for them
INLINED_TAG = "inlined_string_op"


def _same_reg(a, b) -> bool:
    return isinstance(a, Register) and isinstance(b, Register) and a.reg_offset == b.reg_offset and a.size == b.size


def _overlap(a: Register, b: Register) -> bool:
    return a.reg_offset < b.reg_offset + b.size and b.reg_offset < a.reg_offset + a.size


def _step_of(stmt, reg: Register) -> Optional[int]:
    """n if `stmt` is ``reg = reg + n`` (n may be negative), else None."""
    if not (isinstance(stmt, Assignment) and _same_reg(stmt.dst, reg)):
        return None
    src = stmt.src
    if not (isinstance(src, BinaryOp) and src.op in ("Add", "Sub") and len(src.operands) == 2):
        return None
    a, b = src.operands
    if src.op == "Add" and isinstance(a, Const) and _same_reg(b, reg):
        a, b = b, a
    if not (_same_reg(a, reg) and isinstance(b, Const) and isinstance(b.value, int)):
        return None
    bits = reg.bits
    n = b.value & ((1 << bits) - 1)
    if n >> (bits - 1):
        n -= 1 << bits
    return n if src.op == "Add" else -n


def _libc_prototype(name: str, arch):
    try:
        from angr.procedures.definitions import SIM_LIBRARIES  # pylint:disable=import-outside-toplevel

        return SIM_LIBRARIES["libc.so.6"].get_prototype(name, arch=arch)
    except Exception:  # pylint:disable=broad-except
        return None


def _match(block, graph):
    """
    :return: (label statements, counter, dst, src or None, fill value or None, element size, exit node, tags)
             or None.
    """
    statements = list(getattr(block, "statements", None) or ())
    labels = []
    while statements and isinstance(statements[0], Label):
        labels.append(statements.pop(0))
    if len(statements) < 4 or len(statements) > 5:
        return None
    succs = list(graph.successors(block))
    if len(succs) != 2 or block not in succs:
        return None
    exit_node = succs[0] if succs[1] is block else succs[1]
    if exit_node is block:
        return None

    head = statements[0]
    if type(head) is not ConditionalJump:
        return None
    cond = head.condition
    if not (isinstance(cond, BinaryOp) and cond.op in ("CmpEQ", "CmpNE") and len(cond.operands) == 2):
        return None
    counter, zero = cond.operands
    if not (isinstance(counter, Register) and isinstance(zero, Const) and zero.value == 0):
        return None

    def names(target, node):
        return isinstance(target, Const) and target.value == node.addr

    # which branch leaves?  the targets must say so themselves
    if cond.op == "CmpEQ":
        leaves_when_zero = names(head.true_target, exit_node) or names(head.false_target, block)
        contradicts = names(head.true_target, block) or names(head.false_target, exit_node)
    else:
        leaves_when_zero = names(head.false_target, exit_node) or names(head.true_target, block)
        contradicts = names(head.false_target, block) or names(head.true_target, exit_node)
    if not leaves_when_zero or contradicts:
        return None

    store = None
    store_at = None
    decrements = 0
    steps = {}  # (reg_offset, size) -> (register, step, index)
    for i, stmt in enumerate(statements[1:]):
        if type(stmt) is Store:
            if store is not None or stmt.guard is not None or not isinstance(stmt.addr, Register) \
                    or not isinstance(stmt.size, int) or stmt.tags.get("volatile", False):
                return None
            store, store_at = stmt, i
            continue
        if not (isinstance(stmt, Assignment) and isinstance(stmt.dst, Register)):
            return None
        if _same_reg(stmt.dst, counter):
            if _step_of(stmt, counter) != -1:
                return None
            decrements += 1
            continue
        step = _step_of(stmt, stmt.dst)
        key = (stmt.dst.reg_offset, stmt.dst.size)
        if step is None or key in steps:
            return None
        steps[key] = (stmt.dst, step, i)
    if store is None or decrements != 1:
        return None

    size = store.size
    dst = store.addr
    if _overlap(dst, counter) or dst.bits != counter.bits:
        return None
    dst_step = steps.pop((dst.reg_offset, dst.size), None)
    if dst_step is None or dst_step[1] != size or dst_step[2] < store_at:
        return None

    src = fill = None
    data = store.data
    if isinstance(data, Load):
        if data.size != size or not isinstance(data.addr, Register) or getattr(data, "guard", None) is not None \
                or getattr(data, "alt", None) is not None:
            return None
        src = data.addr
        if _overlap(src, counter) or _overlap(src, dst) or src.bits != dst.bits:
            return None
        src_step = steps.pop((src.reg_offset, src.size), None)
        if src_step is None or src_step[1] != size or src_step[2] < store_at:
            return None
    elif isinstance(data, Const) and isinstance(data.value, int):
        raw = [(data.value >> (8 * k)) & 0xFF for k in range(size)]
        if len(set(raw)) != 1:
            return None
        fill = Const(None, None, raw[0], 32)
    elif isinstance(data, Register) and size == 1 and data.size == 1:
        if _overlap(data, counter) or _overlap(data, dst):
            return None
        fill = data
    else:
        return None
    if steps:
        return None  # some other register changes in the loop
    return labels, counter, dst, src, fill, size, exit_node, head.tags


def convert_rep_loops(graph, project=None) -> int:
    """
    Rewrite matching self-loops of the AIL graph in place.

    :return: The number of loops converted.
    """
    arch = getattr(project, "arch", None)
    cc = None
    if project is not None:
        try:
            cc = project.factory.cc()
        except Exception:  # pylint:disable=broad-except
            cc = None
    converted = 0
    for block in list(graph.nodes()):
        try:
            m = _match(block, graph)
        except Exception:  # pylint:disable=broad-except
            _l.warning("Matching a rep loop failed on block %#x; leaving it alone.", block.addr, exc_info=True)
            continue
        if m is None:
            continue
        labels, counter, dst, src, fill, size, exit_node, tags = m
        tags = {k: v for k, v in tags.items() if k in ("ins_addr", "vex_block_addr", "vex_stmt_idx")}
        bits = counter.bits

        def reg(r):
            return Register(None, None, r.reg_offset, r.bits, **r.tags)

        def count():
            if size == 1:
                return reg(counter)
            return BinaryOp(None, "Mul", [reg(counter), Const(None, None, size, bits)], False, bits=bits, **tags)

        name = "memcpy" if src is not None else "memset"
        args = [reg(dst), reg(src) if src is not None else fill, count()]
        call_tags = dict(tags)
        call_tags[INLINED_TAG] = True
        call = Call(None, name, calling_convention=cc, prototype=_libc_prototype(name, arch) if arch else None,
                    args=args, ret_expr=None, **call_tags)
        new = list(labels) + [call]
        new.append(Assignment(None, reg(dst), BinaryOp(None, "Add", [reg(dst), count()], False, bits=bits, **tags),
                              **tags))
        if src is not None:
            new.append(Assignment(None, reg(src), BinaryOp(None, "Add", [reg(src), count()], False, bits=bits,
                                                              **tags), **tags))
        new.append(Assignment(None, reg(counter), Const(None, None, 0, bits), **tags))
        new.append(Jump(None, Const(None, None, exit_node.addr, bits), getattr(exit_node, "idx", None), **tags))
        block.statements = new
        graph.remove_edge(block, block)
        converted += 1
    if converted:
        _l.debug("Converted %d rep-prefixed string loops to calls.", converted)
    return converted


def _address_minus(addr, n: int):
    """`addr - n` for a constant or stack address, as a new expression (or None)."""
    if isinstance(addr, StackBaseOffset) and isinstance(addr.offset, int):
        return StackBaseOffset(addr.idx, addr.bits, addr.offset - n, **addr.tags)
    if isinstance(addr, Const) and isinstance(addr.value, int) and addr.value >= n:
        return Const(addr.idx, None, addr.value - n, addr.bits, **addr.tags)
    return None


def _same_address(a, b) -> bool:
    if isinstance(a, StackBaseOffset) and isinstance(b, StackBaseOffset):
        return a.offset == b.offset
    if isinstance(a, Const) and isinstance(b, Const):
        return a.value == b.value
    return False


def _static_bytes(project, addr: int, size: int) -> Optional[bytes]:
    """Bytes of the loaded image at `addr`, if they are initialised data that the program cannot write."""
    try:
        section = project.loader.find_section_containing(addr)
        if section is not None and getattr(section, "is_writable", False):
            return None
        segment = project.loader.find_segment_containing(addr)
        if section is None and (segment is None or getattr(segment, "is_writable", False)):
            return None
        data = project.loader.memory.load(addr, size)
    except Exception:  # pylint:disable=broad-except
        return None
    return bytes(data) if len(data) == size else None


def _absorb(call: Call, store: Store, project) -> Optional[Call]:
    """The call that also does what `store`, the statement in front of it, does; or None."""
    if type(store) is not Store or store.guard is not None or not isinstance(store.size, int) \
            or store.tags.get("volatile", False):
        return None
    if not (isinstance(call, Call) and call.tags.get(INLINED_TAG) and call.args and len(call.args) == 3):
        return None
    dst, second, count = call.args
    size = store.size
    data = store.data
    if not (isinstance(count, Const) and isinstance(count.value, int) and isinstance(data, Const)
            and isinstance(data.value, int) and data.bits == size * 8):
        return None
    new_dst = _address_minus(dst, size)
    if new_dst is None or not _same_address(store.addr, new_dst):
        return None
    raw = [(data.value >> (8 * k)) & 0xFF for k in range(size)]
    if store.endness == "Iend_BE":
        raw.reverse()
    if call.target == "memset":
        if not (isinstance(second, Const) and all(b == second.value & 0xFF for b in raw)):
            return None
        new_second = second
    elif call.target == "memcpy":
        new_second = _address_minus(second, size) if isinstance(second, Const) else None
        if new_second is None or project is None or _static_bytes(project, new_second.value, size) != bytes(raw):
            return None
    else:
        return None
    new_count = Const(count.idx, None, count.value + size, count.bits, **count.tags)
    return Call(call.idx, call.target, calling_convention=call.calling_convention, prototype=call.prototype,
                args=[new_dst, new_second, new_count], ret_expr=call.ret_expr, fp_ret_expr=call.fp_ret_expr,
                **call.tags)


def _pure(expr, depth=0) -> bool:
    """No loads and no calls anywhere in `expr`."""
    if depth > 100 or isinstance(expr, (Load, Call)):
        return False
    if isinstance(expr, (Const, Register, StackBaseOffset)):
        return True
    children = []
    ops = getattr(expr, "operands", None)
    if isinstance(ops, (list, tuple)):
        children += list(ops)
    elif hasattr(expr, "operand"):
        children.append(expr.operand)
    else:
        return False  # a kind of expression this module does not know
    return all(_pure(c, depth + 1) for c in children)


def _transparent(stmt) -> bool:
    """A statement a constant store can be moved across: it sets a register from registers and constants."""
    if isinstance(stmt, Label):
        return True
    return isinstance(stmt, Assignment) and isinstance(stmt.dst, Register) and _pure(stmt.src)


def _statement_before(graph, block, index):
    """
    The nearest statement in front of `block.statements[index]` that is not transparent, as (block, index),
    following the only way in when the block starts there; or None.
    """
    statements = block.statements
    for j in range(index - 1, -1, -1):
        if not _transparent(statements[j]):
            return block, j
    preds = list(graph.predecessors(block))
    if len(preds) != 1 or preds[0] is block or graph.out_degree(preds[0]) != 1:
        return None
    pred = preds[0]
    pstmts = getattr(pred, "statements", None) or []
    j = len(pstmts) - 1
    while j >= 0 and (type(pstmts[j]) is Jump or _transparent(pstmts[j])):
        j -= 1
    return (pred, j) if j >= 0 else None


def absorb_peeled_iterations(graph, project=None) -> int:
    """
    Merge a constant store that directly precedes a memcpy/memset made by :func:`convert_rep_loops` and
    does the work of one more iteration into the call.  Assignments of constants to registers may stand
    between the two, and the store may be at the end of the only predecessor, when that block has no other
    successor.

    :return: The number of stores absorbed.
    """
    absorbed = 0
    for block in list(graph.nodes()):
        again = True
        while again:
            again = False
            statements = getattr(block, "statements", None) or []
            for i, stmt in enumerate(statements):
                if not (isinstance(stmt, Call) and stmt.tags.get(INLINED_TAG)):
                    continue
                where = _statement_before(graph, block, i)
                if where is None:
                    continue
                other, j = where
                new_call = _absorb(stmt, other.statements[j], project)
                if new_call is None:
                    continue
                if other is block:
                    block.statements = statements[:j] + statements[j + 1:i] + [new_call] + statements[i + 1:]
                else:
                    other.statements = other.statements[:j] + other.statements[j + 1:]
                    block.statements = statements[:i] + [new_call] + statements[i + 1:]
                absorbed += 1
                again = True
                break
    return absorbed
