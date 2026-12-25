# pylint:disable=too-many-return-statements,too-many-branches,too-many-boolean-expressions
"""
Block-local abstract evaluation of AIL, used to recover branch conditions that a
virtual machine computes on its own stack.

A virtualized ``if (a < b)`` is not one expression.  VMProtect, for instance,
emits a few dozen VM-stack statements: it computes ``~(~a + b)``, captures the
flags of both steps with ``calculate_rflags_all``, merges the two flag words
with NOR gates, isolates SF and OF with more NOR gates, takes the flags *of
those*, combines the resulting ZF bits into an XOR, turns that single bit into
an all-ones/all-zero mask, uses the mask to choose between two encrypted
handler addresses, and finally decrypts the chosen address and compares it with
a constant.  No expression-level peephole can see through that.

:class:`BlockEvaluator` executes the statements of one block in order over an
abstract domain in which every bit of every value is

* a known constant,
* a boolean function (a truth table) of at most ``MAX_VARS`` *atoms*, where an
  atom is an elementary predicate such as ``a == b`` or ``a <s b`` over values
  that are still readable where the condition is used, or
* unknown.

Bitwise operations act per bit; arithmetic, comparisons and loads from
read-only memory whose operands depend on only a few atoms are evaluated
exhaustively ("n-point evaluation": once per truth assignment).  Flag helper
calls introduce the atoms.  Because truth tables are canonical, the NOR/XOR
plumbing cancels by itself: ``SF ^ OF`` *is* the atom ``a <s b``.

Soundness.  The evaluator only ever claims what it can prove:

* Memory is modelled per byte for constant stack offsets only.  A store through
  any other pointer, a guarded store, or a store with unexpected endianness
  discards everything known about memory; a call, a dirty statement, or an
  expression containing a call discards the whole state.
* An atom refers to values (registers, temporaries, stack slots) as they were
  when read.  Before an atom may appear in a recovered condition, every such
  value is checked not to have been written between the read and the use.
* A value read through a pointer is assumed to be changed by *any* later store,
  with one exception: a load whose address is a static-data address of the
  binary plus an offset (``table[i]``, a global) is not considered overwritten
  by stores to constant offsets of the function's own stack frame.  It is still
  invalidated by stores through pointers, guarded stores and calls.
* Anything not modelled evaluates to "unknown", never to a guess.

Snapshots.  When a value an atom needs *has* been overwritten (or may have
been: any store may change what a pointer load read) the condition can still be
recovered by saving the value where it was read: ``to_expr(..., snapshots=[])``
returns, besides the condition, assignments ``tN = <the original read>`` to be
inserted in front of the statements that performed the reads, and uses ``tN``
in the condition.  The inserted expression is the very expression object the
block evaluated at that point, so the snapshot holds exactly the value read.
"""
from typing import Callable, Dict, FrozenSet, List, Optional, Tuple

from ailment.expression import (
    BinaryOp,
    UnaryOp,
    Convert,
    Const,
    DirtyExpression,
    VEXCCallExpression,
    Expression,
    Load,
    Register,
    Tmp,
    ITE,
    BasePointerOffset,
    StackBaseOffset,
)
from ailment.statement import Assignment, Store, Label, Statement

# A bit depends on at most this many atoms; beyond that it becomes unknown.
MAX_VARS = 4
# Only this many statements before the use are executed (earlier state is unknown).
MAX_STMTS = 512
# Symbolic operand expressions larger than this are not tracked.
MAX_SYM_NODES = 48
# Upper bound on distinct atoms per evaluation.
MAX_ATOMS = 64
# Upper bound on snapshot temporaries one recovered condition may introduce.
MAX_SNAPSHOTS = 4

CF_BIT, PF_BIT, AF_BIT, ZF_BIT, SF_BIT, OF_BIT = 0, 2, 4, 6, 7, 11
FLAG_BITS = (CF_BIT, PF_BIT, AF_BIT, ZF_BIT, SF_BIT, OF_BIT)
FLAG_MASK = 0x8D5

_FLAG_HELPERS = {
    "amd64g_calculate_rflags_all": "amd64",
    "x86g_calculate_eflags_all": "x86",
}
_COND_HELPERS = {
    "amd64g_calculate_condition": "amd64",
    "x86g_calculate_condition": "x86",
}
# In cc_op order.  UMUL / SMUL follow ROR but are not modelled.
_CC_FAMILY_ORDER = ("ADD", "SUB", "ADC", "SBB", "LOGIC", "INC", "DEC", "SHL", "SHR", "ROL", "ROR")
_WIDTHS = {0: 8, 1: 16, 2: 32, 3: 64}


def decode_cc_op(value: int, guest: str) -> Optional[Tuple[str, int]]:
    """``(family, width)`` of a VEX cc_op for the given guest ("amd64" numbers
    four widths per family, "x86" three), or None if not modelled."""
    if guest == "amd64":
        per_family, native = 4, 64
    elif guest == "x86":
        per_family, native = 3, 32
    else:
        return None
    if value == 0:
        return ("COPY", native)
    if value < 1:
        return None
    idx, off = divmod(value - 1, per_family)
    if idx >= len(_CC_FAMILY_ORDER):
        return None
    return (_CC_FAMILY_ORDER[idx], _WIDTHS[off])


def concrete_flags(family: str, width: int, dep1: int, dep2: int, ndep: int) -> int:
    """The value VEX's calculate_{r,e}flags_all returns for concrete operands."""
    if family == "COPY":
        return dep1 & FLAG_MASK
    mask = (1 << width) - 1
    sign = 1 << (width - 1)
    d1, d2 = dep1 & mask, dep2 & mask
    old_c = ndep & 1
    if family == "ADD":
        arg_l, arg_r = d1, d2
        res = (arg_l + arg_r) & mask
        cf = res < arg_l
        of = ((arg_l ^ arg_r ^ mask) & (arg_l ^ res)) & sign
    elif family == "SUB":
        arg_l, arg_r = d1, d2
        res = (arg_l - arg_r) & mask
        cf = arg_l < arg_r
        of = ((arg_l ^ arg_r) & (arg_l ^ res)) & sign
    elif family == "ADC":
        arg_l, arg_r = d1, d2 ^ old_c
        res = (arg_l + arg_r + old_c) & mask
        cf = (res <= arg_l) if old_c else (res < arg_l)
        of = ((arg_l ^ arg_r ^ mask) & (arg_l ^ res)) & sign
    elif family == "SBB":
        arg_l, arg_r = d1, d2 ^ old_c
        res = (arg_l - arg_r - old_c) & mask
        cf = (arg_l <= arg_r) if old_c else (arg_l < arg_r)
        of = ((arg_l ^ arg_r) & (arg_l ^ res)) & sign
    elif family == "LOGIC":
        res, arg_l, arg_r = d1, 0, d1  # arg_l ^ arg_r ^ res == 0 -> AF clear
        cf = False
        of = 0
    elif family == "INC":
        res = d1
        arg_l, arg_r = (res - 1) & mask, 1
        cf = bool(old_c)
        of = res == sign
    elif family == "DEC":
        res = d1
        arg_l, arg_r = (res + 1) & mask, 1
        cf = bool(old_c)
        of = res == sign - 1
    elif family in ("SHL", "SHR"):
        # dep1 is the result, dep2 the value shifted by one position less
        res, arg_l, arg_r = d1, 0, d1  # AF clear
        cf = bool(d2 & sign) if family == "SHL" else bool(d2 & 1)
        of = (d1 ^ d2) & sign
    elif family in ("ROL", "ROR"):
        # only C and O are recomputed; the other flags are carried in ndep
        if family == "ROL":
            cf = bool(d1 & 1)
            of = bool(d1 & sign) != bool(d1 & 1)
        else:
            cf = bool(d1 & sign)
            of = bool(d1 & sign) != bool(d1 & (sign >> 1))
        out = ndep & ((1 << PF_BIT) | (1 << AF_BIT) | (1 << ZF_BIT) | (1 << SF_BIT))
        if cf:
            out |= 1 << CF_BIT
        if of:
            out |= 1 << OF_BIT
        return out
    else:
        raise ValueError(family)
    out = 0
    if cf:
        out |= 1 << CF_BIT
    if bin(res & 0xFF).count("1") % 2 == 0:
        out |= 1 << PF_BIT
    out |= (res ^ arg_l ^ arg_r) & 0x10
    if res == 0:
        out |= 1 << ZF_BIT
    if res & sign:
        out |= 1 << SF_BIT
    if of:
        out |= 1 << OF_BIT
    return out


# ----------------------------------------------------------------------------
# Boolean functions of atoms.
#
# A bit is None (unknown) or (vars, table): ``vars`` is a sorted tuple of atom
# indices and ``table`` a truth table with one bit per assignment -- bit j is the
# value when atom vars[i] has the value of bit i of j.  Functions are kept
# reduced (no variable they do not depend on), so equal functions compare equal.
# ----------------------------------------------------------------------------
Bit = Optional[Tuple[Tuple[int, ...], int]]
ZERO: Bit = ((), 0)
ONE: Bit = ((), 1)


def _expand(f, vars_: Tuple[int, ...]) -> int:
    """Truth table of f over the superset ``vars_`` of its variables."""
    fv, ft = f
    if fv == vars_:
        return ft
    if not fv:
        return ((1 << (1 << len(vars_))) - 1) if ft else 0
    pos = [vars_.index(v) for v in fv]
    out = 0
    for j in range(1 << len(vars_)):
        k = 0
        for i, p in enumerate(pos):
            if (j >> p) & 1:
                k |= 1 << i
        if (ft >> k) & 1:
            out |= 1 << j
    return out


def _reduce(vars_: Tuple[int, ...], table: int) -> Bit:
    """Drop the variables the function does not depend on."""
    n = len(vars_)
    if n == 0:
        return (vars_, table & 1)
    size = 1 << n
    keep = []
    for i in range(n):
        step = 1 << i
        dep = False
        for j in range(size):
            if not j & step and ((table >> j) & 1) != ((table >> (j | step)) & 1):
                dep = True
                break
        keep.append(dep)
    if all(keep):
        return (vars_, table)
    idxs = [i for i, k in enumerate(keep) if k]
    out = 0
    for j in range(1 << len(idxs)):
        full = 0
        for bi, i in enumerate(idxs):
            if (j >> bi) & 1:
                full |= 1 << i
        if (table >> full) & 1:
            out |= 1 << j
    return (tuple(vars_[i] for i in idxs), out)


def b_not(f: Bit) -> Bit:
    if f is None:
        return None
    v, t = f
    return (v, t ^ ((1 << (1 << len(v))) - 1))


def _combine(f, g, op: int) -> Bit:
    fv, gv = f[0], g[0]
    if fv == gv:
        vars_ = fv
        ft, gt = f[1], g[1]
    else:
        vars_ = tuple(sorted(set(fv) | set(gv)))
        if len(vars_) > MAX_VARS:
            return None
        ft, gt = _expand(f, vars_), _expand(g, vars_)
    if op == 0:
        t = ft & gt
    elif op == 1:
        t = ft | gt
    else:
        t = ft ^ gt
    return _reduce(vars_, t)


def b_and(f: Bit, g: Bit) -> Bit:
    if f == ZERO or g == ZERO:
        return ZERO
    if f is None or g is None:
        return None
    if f == ONE:
        return g
    if g == ONE:
        return f
    return _combine(f, g, 0)


def b_or(f: Bit, g: Bit) -> Bit:
    if f == ONE or g == ONE:
        return ONE
    if f is None or g is None:
        return None
    if f == ZERO:
        return g
    if g == ZERO:
        return f
    return _combine(f, g, 1)


def b_xor(f: Bit, g: Bit) -> Bit:
    if f is None or g is None:
        return None
    if f == ZERO:
        return g
    if g == ZERO:
        return f
    return _combine(f, g, 2)


def _unknown(nbits: int) -> List[Bit]:
    return [None] * nbits


def _const_bits(value: int, nbits: int) -> List[Bit]:
    return [ONE if (value >> i) & 1 else ZERO for i in range(nbits)]


def _const_of(bits: List[Bit]) -> Optional[int]:
    """The integer value of a fully constant word, else None."""
    v = 0
    for i, b in enumerate(bits):
        if b is None or b[0]:
            return None
        if b[1]:
            v |= 1 << i
    return v


def _nonzero(bits: List[Bit]) -> Bit:
    acc: Bit = ZERO
    unknown = False
    for b in bits:
        if b is None:
            unknown = True
            continue
        if b == ONE:
            return ONE
        if b == ZERO:
            continue
        if acc is not None:
            acc = b_or(acc, b)
    if acc == ONE:
        return ONE
    if unknown:
        return None
    return acc


def _fit(bits: List[Bit], nbits: int) -> List[Bit]:
    """Truncate, or pad with unknown bits, to exactly ``nbits``."""
    if len(bits) == nbits:
        return bits
    if len(bits) > nbits:
        return bits[:nbits]
    return bits + [None] * (nbits - len(bits))


def _stack_range(addr, size) -> Optional[Tuple[int, int]]:
    if isinstance(addr, StackBaseOffset) and isinstance(addr.offset, int) and isinstance(size, int) and size > 0:
        return addr.offset, addr.offset + size
    return None


def _signed(v: int, w: int) -> int:
    return v - (1 << w) if (v >> (w - 1)) & 1 else v


def _concrete_binop(op: str, signed: bool, wa: int, wb: int, wout: int) -> Optional[Callable[[int, int], Optional[int]]]:
    """A concrete implementation of an AIL binary operator, or None if the
    operator is not modelled.  The implementation itself returns None for
    inputs whose result we do not want to commit to (division by zero,
    over-wide shifts)."""
    mo = (1 << wout) - 1
    ma = (1 << wa) - 1
    if op == "Add":
        return lambda a, b: (a + b) & mo
    if op == "Sub":
        return lambda a, b: (a - b) & mo
    if op == "Mul":
        return lambda a, b: (a * b) & mo
    if op == "And":
        return lambda a, b: a & b & mo
    if op == "Or":
        return lambda a, b: (a | b) & mo
    if op == "Xor":
        return lambda a, b: (a ^ b) & mo
    if op == "Shl":
        return lambda a, b: ((a << b) & ma) if b < wa else None
    if op == "Shr":
        return lambda a, b: (a >> b) if b < wa else None
    if op == "Sar":
        return lambda a, b: ((_signed(a, wa) >> b) & ma) if b < wa else None
    if op == "Rol":
        return lambda a, b: (((a << (b % wa)) | (a >> (wa - (b % wa)))) & ma) if b % wa else a
    if op == "Ror":
        return lambda a, b: (((a >> (b % wa)) | (a << (wa - (b % wa)))) & ma) if b % wa else a
    if op in ("Div", "Mod") and not signed:
        if op == "Div":
            return lambda a, b: (a // b) & mo if b else None
        return lambda a, b: (a % b) & mo if b else None
    if op in ("CmpEQ", "CmpNE", "CmpLT", "CmpLE", "CmpGT", "CmpGE"):
        if wa != wb:
            return None

        def _cmp(a, b):
            if signed:
                a, b = _signed(a, wa), _signed(b, wb)
            if op == "CmpEQ":
                r = a == b
            elif op == "CmpNE":
                r = a != b
            elif op == "CmpLT":
                r = a < b
            elif op == "CmpLE":
                r = a <= b
            elif op == "CmpGT":
                r = a > b
            else:
                r = a >= b
            return 1 if r else 0

        return _cmp
    return None


class Sym:
    """An AIL expression that denotes a value, together with the reads it
    depends on (``leaves``) so its validity at the use site can be checked."""

    __slots__ = ("expr", "leaves", "size")

    def __init__(self, expr: Expression, leaves: FrozenSet[tuple], size: int):
        self.expr = expr
        self.leaves = leaves
        self.size = size


_NO_LEAVES: FrozenSet[tuple] = frozenset()

# Atom kinds over an ordered operand pair (a, b) of some width.
K_EQ, K_ULT, K_SLT, K_NEG = "EQ", "ULT", "SLT", "NEG"
_KIND_ORDER = (K_EQ, K_ULT, K_SLT, K_NEG)


def _feasible(e: int, u: int, s: int, n: int) -> bool:
    """Can a == b, a <u b, a <s b and (a - b) <s 0 take these values together?"""
    if e:
        return not (u or s or n)
    if u == s:
        # same sign (or a signed/unsigned agreement): the subtraction cannot
        # overflow, so its sign is the signed comparison
        return n == s
    return True


_FEASIBLE = [j for j in range(16) if _feasible(j & 1, (j >> 1) & 1, (j >> 2) & 1, (j >> 3) & 1)]

# (op, signed, on_difference, predicate over (e, u, s, n)) in order of preference.
_CATALOG = (
    ("CmpEQ", False, False, lambda e, u, s, n: e),
    ("CmpNE", False, False, lambda e, u, s, n: not e),
    ("CmpLT", True, False, lambda e, u, s, n: s),
    ("CmpGE", True, False, lambda e, u, s, n: not s),
    ("CmpLE", True, False, lambda e, u, s, n: s or e),
    ("CmpGT", True, False, lambda e, u, s, n: not (s or e)),
    ("CmpLT", False, False, lambda e, u, s, n: u),
    ("CmpGE", False, False, lambda e, u, s, n: not u),
    ("CmpLE", False, False, lambda e, u, s, n: u or e),
    ("CmpGT", False, False, lambda e, u, s, n: not (u or e)),
    ("CmpLT", True, True, lambda e, u, s, n: n),
    ("CmpGE", True, True, lambda e, u, s, n: not n),
)


class BlockEvaluator:
    """Abstractly execute ``block.statements[:use_idx]`` and evaluate
    expressions of the statement at ``use_idx`` in the resulting state.

    :param read_ro: ``read_ro(addr, size, endness) -> Optional[int]`` returning
                    the value stored at a *read-only* address, or None.
    :param is_static_addr: ``is_static_addr(addr) -> bool`` telling whether a
                    constant is an address inside the binary's static image.
    :param little_endian_registers: The low bytes of a register live at the
                    register's own offset (``al`` is byte 0 of ``eax``, ``ah``
                    byte 1).  Lets a read of part of a register that the block
                    assigned as a whole see the assigned value.
    """

    def __init__(self, block, use_idx: int, read_ro: Optional[Callable[[int, int, str], Optional[int]]] = None,
                 is_static_addr: Optional[Callable[[int], bool]] = None, little_endian_registers: bool = False):
        self._stmts = block.statements
        self._le_regs = little_endian_registers
        self._use = max(0, min(use_idx, len(self._stmts)))
        self._start = max(0, self._use - MAX_STMTS)
        self._read_ro = read_ro
        self._is_static_addr = is_static_addr

        # atoms: (kind, a_expr, b_expr, width, leaves, family_id, from_flags)
        self.atoms: List[tuple] = []

        self._mem: Dict[int, Tuple[int, int]] = {}  # stack byte -> (store idx, byte index within the store)
        self._stores: Dict[int, tuple] = {}  # store idx -> (bits, sym, lo, size)
        self._regs: Dict[Tuple[int, int], tuple] = {}
        self._tmps: Dict[int, tuple] = {}

        # Write logs, used to validate the reads an atom depends on.
        self._mem_log: List[Tuple[int, Optional[int], Optional[int]]] = []
        self._reg_log: List[Tuple[int, Optional[int], Optional[int]]] = []
        self._tmp_log: List[Tuple[int, Optional[int]]] = []
        # First statement index since which nothing unmodelled happened.
        self._mem_epoch = self._start
        self._reg_epoch = self._start
        self._tmp_epoch = self._start
        self._anymem_epoch = self._start

        self._memo: Dict[int, tuple] = {}
        self._cur = self._start
        self._ran = False

        # id(leaf node) -> (node, leaf key, index of the statement that read it, the expression read).
        # Every read that yields a leaf gets a node object of its own, so a node identifies one read.
        self._leaf_info: Dict[int, tuple] = {}
        # state of one to_expr() call
        self._ops: Dict[int, tuple] = {}
        self._mat_memo: Dict[int, object] = {}
        self._mat_snaps: Optional[list] = None
        self._snap_by_read: Dict[tuple, list] = {}
        self._next_tmp: Optional[int] = None
        # did the evaluation of the use read anything defined inside the block?
        self.used_block_defs = False

    # ------------------------------------------------------------------
    # Driver
    # ------------------------------------------------------------------
    def run(self) -> None:
        if self._ran:
            return
        self._ran = True
        for i in range(self._start, self._use):
            self._cur = i
            self._memo = {}
            self._step(self._stmts[i])
        self._cur = self._use
        self._memo = {}
        self.used_block_defs = False

    def evaluate_bool(self, expr: Expression) -> Bit:
        """The truth value of ``expr`` at the use site as a function of atoms."""
        self.run()
        bits, _ = self.ev(expr)
        if not bits:
            return None
        return bits[0] if len(bits) == 1 else _nonzero(bits)

    def evaluate(self, expr: Expression) -> List[Bit]:
        self.run()
        return self.ev(expr)[0]

    # ------------------------------------------------------------------
    # Statements
    # ------------------------------------------------------------------
    def _step(self, stmt) -> None:
        i = self._cur
        if isinstance(stmt, Label):
            return
        if isinstance(stmt, Assignment):
            dst = stmt.dst
            if not isinstance(dst, (Register, Tmp)) or not self._pure(stmt.src, 0):
                self._reset(i)
                return
            bits, sym = self.ev(stmt.src)
            if len(bits) != dst.bits:
                bits, sym = _fit(bits, dst.bits), None
            if isinstance(dst, Register):
                lo, hi = dst.reg_offset, dst.reg_offset + max(dst.bits // 8, 1)
                rest = []
                for key in [k for k in self._regs if k[0] < hi and lo < k[1]]:
                    old = self._regs.pop(key)
                    if self._le_regs:
                        rest += self._rest_of_register(key, old, lo, hi)
                self._regs.update(rest)
                self._regs[(lo, hi)] = (bits, sym)
                self._reg_log.append((i, lo, hi))
            else:
                self._tmps[dst.tmp_idx] = (bits, sym)
                self._tmp_log.append((i, dst.tmp_idx))
            return
        if isinstance(stmt, Store):
            if not (self._pure(stmt.addr, 0) and self._pure(stmt.data, 0)):
                self._reset(i)
                return
            if stmt.guard is not None:
                if not self._pure(stmt.guard, 0):
                    self._reset(i)
                else:
                    self._clobber_mem(i)
                return
            rng = self._stack_range_of(stmt.addr, stmt.size)
            if rng is None:
                self._clobber_mem(i)
                return
            bits, sym = self.ev(stmt.data)
            nbits = stmt.size * 8
            if stmt.endness != "Iend_LE":
                bits, sym = _unknown(nbits), None
            elif len(bits) > nbits:
                bits, sym = bits[:nbits], self._s_trunc(sym, nbits, stmt.data)
            elif len(bits) < nbits:
                bits, sym = _fit(bits, nbits), None
            lo = rng[0]
            self._stores[i] = (bits, sym, lo, stmt.size)
            for j in range(stmt.size):
                self._mem[lo + j] = (i, j)
            self._mem_log.append((i, lo, lo + stmt.size))
            self._anymem_epoch = i + 1
            return
        self._reset(i)

    def _clobber_mem(self, i: int) -> None:
        self._mem.clear()
        self._mem_log.append((i, None, None))
        self._mem_epoch = i + 1
        self._anymem_epoch = i + 1

    def _reset(self, i: int) -> None:
        self._clobber_mem(i)
        self._regs.clear()
        self._reg_log.append((i, None, None))
        self._reg_epoch = i + 1
        self._tmps.clear()
        self._tmp_log.append((i, None))
        self._tmp_epoch = i + 1

    def _pure(self, expr, depth: int) -> bool:
        """True if evaluating ``expr`` cannot have a side effect."""
        if depth > 400:
            return False
        if isinstance(expr, (Const, Register, Tmp)):
            return True
        if isinstance(expr, BasePointerOffset):
            return isinstance(expr.offset, int) or self._pure(expr.offset, depth + 1)
        if isinstance(expr, Load):
            return expr.guard is None and expr.alt is None and self._pure(expr.addr, depth + 1)
        if isinstance(expr, UnaryOp):
            return self._pure(expr.operand, depth + 1)
        if isinstance(expr, BinaryOp):
            return all(self._pure(o, depth + 1) for o in expr.operands)
        if isinstance(expr, ITE):
            return all(self._pure(o, depth + 1) for o in (expr.cond, expr.iffalse, expr.iftrue))
        if isinstance(expr, DirtyExpression):
            return isinstance(expr.dirty_expr, VEXCCallExpression) and self._pure(expr.dirty_expr, depth + 1)
        if isinstance(expr, VEXCCallExpression):
            return all(isinstance(o, Expression) and self._pure(o, depth + 1) for o in expr.operands)
        return False

    # ------------------------------------------------------------------
    # Expressions
    # ------------------------------------------------------------------
    def ev(self, expr) -> tuple:
        key = id(expr)
        r = self._memo.get(key)
        if r is not None:
            return r
        bits, sym = self._ev(expr)
        nbits = getattr(expr, "bits", None)
        if isinstance(nbits, int) and nbits > 0 and len(bits) != nbits:
            bits, sym = _fit(bits, nbits), None
        # a fully constant value is its own best description
        if sym is None or not isinstance(sym.expr, Const):
            cv = _const_of(bits)
            if cv is not None and bits:
                sym = Sym(Const(None, None, cv, len(bits), **getattr(expr, "tags", {})), _NO_LEAVES, 1)
        r = (bits, sym)
        self._memo[key] = r
        return r

    def _ev(self, expr) -> tuple:
        if isinstance(expr, Const):
            if isinstance(expr.value, int) and isinstance(expr.bits, int):
                return _const_bits(expr.value, expr.bits), Sym(expr, _NO_LEAVES, 1)
            return _unknown(expr.bits if isinstance(expr.bits, int) else 64), None

        if isinstance(expr, Convert):
            return self._ev_convert(expr)

        if type(expr) is UnaryOp:  # pylint:disable=unidiomatic-typecheck
            a_bits, a_sym = self.ev(expr.operand)
            sym = self._s_unop(expr, a_sym)
            if expr.op == "BitwiseNeg":
                return [b_not(b) for b in a_bits], sym
            if expr.op == "Not" and len(a_bits) == 1:
                return [b_not(a_bits[0])], sym
            if expr.op == "Neg":
                n = len(a_bits)
                return self._npoint([a_bits], lambda a: (-a) & ((1 << n) - 1), n), sym
            return _unknown(expr.bits), sym

        if isinstance(expr, BinaryOp):
            return self._ev_binop(expr)

        if isinstance(expr, ITE):
            c_bits, c_sym = self.ev(expr.cond)
            t_bits, t_sym = self.ev(expr.iftrue)
            f_bits, f_sym = self.ev(expr.iffalse)
            if len(t_bits) != len(f_bits):
                return _unknown(expr.bits), None
            c = _nonzero(c_bits)
            if c is None:
                bits = [t if (t is not None and t == f) else None for t, f in zip(t_bits, f_bits)]
            else:
                nc = b_not(c)
                bits = [b_or(b_and(c, t), b_and(nc, f)) for t, f in zip(t_bits, f_bits)]
            sym = None
            if c_sym is not None and t_sym is not None and f_sym is not None:
                if c_sym.expr is expr.cond and t_sym.expr is expr.iftrue and f_sym.expr is expr.iffalse:
                    node = expr
                else:
                    node = ITE(expr.idx, c_sym.expr, f_sym.expr, t_sym.expr, **expr.tags)
                sym = self._mk(node, c_sym.leaves | t_sym.leaves | f_sym.leaves, c_sym.size + t_sym.size + f_sym.size + 1)
            return bits, sym

        if isinstance(expr, Load):
            return self._ev_load(expr)

        if isinstance(expr, Register):
            lo, hi = expr.reg_offset, expr.reg_offset + max(expr.bits // 8, 1)
            v = self._regs.get((lo, hi))
            if v is not None:
                self.used_block_defs = True
                return v
            if self._le_regs:
                part = self._part_of_assigned_register(expr, lo, hi)
                if part is None:
                    part = self._register_from_pieces(expr, lo, hi)
                if part is not None:
                    return part
            for idx, wlo, whi in reversed(self._reg_log):
                if idx < self._reg_epoch:
                    break
                if wlo is None or (wlo < hi and lo < whi):
                    return _unknown(expr.bits), None  # partially / differently written
            return _unknown(expr.bits), self._leaf(expr.copy(), ("reg", lo, hi, self._reg_epoch), expr)

        if isinstance(expr, Tmp):
            v = self._tmps.get(expr.tmp_idx)
            if v is not None:
                self.used_block_defs = True
                if len(v[0]) != expr.bits:
                    return _fit(v[0], expr.bits), None
                return v
            return _unknown(expr.bits), self._leaf(expr.copy(), ("tmp", expr.tmp_idx, self._tmp_epoch), expr)

        if isinstance(expr, DirtyExpression):
            if isinstance(expr.dirty_expr, VEXCCallExpression):
                bits, _ = self.ev(expr.dirty_expr)
                return _fit(bits, expr.bits), None
            return _unknown(expr.bits), None

        if isinstance(expr, VEXCCallExpression):
            guest = _FLAG_HELPERS.get(expr.cee_name)
            if guest is not None and len(expr.operands) >= 3:
                return self._ev_flags(expr, guest), None
            guest = _COND_HELPERS.get(expr.cee_name)
            if guest is not None and len(expr.operands) >= 5:
                return self._ev_condition(expr, guest), None
            return _unknown(expr.bits), None

        if isinstance(expr, BasePointerOffset):
            if isinstance(expr.offset, int):
                return _unknown(expr.bits), Sym(expr, _NO_LEAVES, 1)
            return _unknown(expr.bits), None

        nbits = getattr(expr, "bits", 64)
        return _unknown(nbits if isinstance(nbits, int) and nbits > 0 else 64), None

    def _ev_convert(self, expr: Convert) -> tuple:
        a_bits, a_sym = self.ev(expr.operand)
        if expr.from_type != Convert.TYPE_INT or expr.to_type != Convert.TYPE_INT:
            return _unknown(expr.to_bits), None
        a_bits = _fit(a_bits, expr.from_bits)
        if expr.to_bits <= expr.from_bits:
            bits = a_bits[: expr.to_bits]
        elif expr.is_signed:
            bits = a_bits + [a_bits[-1]] * (expr.to_bits - expr.from_bits)
        else:
            bits = a_bits + [ZERO] * (expr.to_bits - expr.from_bits)
        return bits, self._s_convert(expr, a_sym)

    def _ev_binop(self, expr: BinaryOp) -> tuple:
        op = expr.op
        a_bits, a_sym = self.ev(expr.operands[0])
        b_bits, b_sym = self.ev(expr.operands[1])
        sym = self._s_binop(expr, a_sym, b_sym)
        nbits = expr.bits
        if expr.floating_point or not isinstance(nbits, int):
            return _unknown(nbits if isinstance(nbits, int) else 64), None
        wa, wb = len(a_bits), len(b_bits)

        if op in ("And", "Or", "Xor"):
            if wa != wb:
                return _unknown(nbits), sym
            fn = b_and if op == "And" else (b_or if op == "Or" else b_xor)
            return [fn(x, y) for x, y in zip(a_bits, b_bits)], sym

        if op in ("Shl", "Shr", "Sar", "Rol", "Ror"):
            s = _const_of(b_bits)
            if s is not None:
                if op in ("Rol", "Ror"):
                    s %= wa
                    if op == "Rol":
                        return [a_bits[(i - s) % wa] for i in range(wa)], sym
                    return [a_bits[(i + s) % wa] for i in range(wa)], sym
                if s >= wa:
                    return _unknown(nbits), sym
                if op == "Shl":
                    return [ZERO] * s + a_bits[: wa - s], sym
                if op == "Shr":
                    return a_bits[s:] + [ZERO] * s, sym
                return a_bits[s:] + [a_bits[-1]] * s, sym

        if op == "Add" and wa == wb and all(x == ZERO or y == ZERO for x, y in zip(a_bits, b_bits)):
            # no position where both operands can be non-zero: no carries, so + is |
            return [y if x == ZERO else x for x, y in zip(a_bits, b_bits)], sym

        if op == "Concat":
            return b_bits + a_bits, sym

        if op in ("LogicalAnd", "LogicalOr"):
            x, y = _nonzero(a_bits), _nonzero(b_bits)
            r = b_and(x, y) if op == "LogicalAnd" else b_or(x, y)
            return [r] + [ZERO] * (nbits - 1), sym

        is_cmp = op in ("CmpEQ", "CmpNE", "CmpLT", "CmpLE", "CmpGT", "CmpGE")
        fn = _concrete_binop(op, bool(expr.signed), wa, wb, 1 if is_cmp else nbits)
        if fn is not None and self._evaluable([a_bits, b_bits]):
            out = self._npoint([a_bits, b_bits], fn, 1 if is_cmp else nbits)
            if is_cmp:
                out = out + [ZERO] * (nbits - 1)
            return out, sym

        if is_cmp and wa == wb:
            r = self._cmp_bit(op, bool(expr.signed), a_bits, b_bits, a_sym, b_sym, wa)
            return [r] + [ZERO] * (nbits - 1), sym

        return _unknown(nbits), sym

    def _cmp_bit(self, op, signed, a_bits, b_bits, a_sym, b_sym, width) -> Bit:
        if op in ("CmpEQ", "CmpNE"):
            # a pair of differing constant bits settles (in)equality
            for x, y in zip(a_bits, b_bits):
                if x is not None and y is not None and not x[0] and not y[0] and x != y:
                    return ZERO if op == "CmpEQ" else ONE
            # a comparison against zero of a word with few unknowns
            for x, zero in ((a_sym, b_sym), (b_sym, a_sym)):
                # p - q == 0  is  p == q
                if x is not None and zero is not None and isinstance(zero.expr, Const) and zero.expr.value == 0:
                    parts = self._split_sub(x)
                    if parts is not None:
                        a_sym, b_sym = parts
                        break
            eq = self._atom(K_EQ, a_sym, b_sym, width)
            return eq if op == "CmpEQ" else b_not(eq)
        lt = self._atom(K_SLT if signed else K_ULT, a_sym, b_sym, width)
        if op == "CmpLT":
            return lt
        if op == "CmpGE":
            return b_not(lt)
        eq = self._atom(K_EQ, a_sym, b_sym, width)
        le = b_or(lt, eq)
        if op == "CmpLE":
            return le
        return b_not(le)  # CmpGT

    def _ev_load(self, expr: Load) -> tuple:
        if not isinstance(expr.size, int) or expr.size <= 0:
            return _unknown(64), None
        nbits = expr.size * 8
        if expr.guard is not None or expr.alt is not None:
            return _unknown(nbits), None
        rng = self._stack_range_of(expr.addr, expr.size)
        if rng is not None:
            if expr.endness != "Iend_LE":
                return _unknown(nbits), None
            lo = rng[0]
            bits: List[Bit] = []
            keys = set()
            aligned = True
            for j in range(expr.size):
                ent = self._mem.get(lo + j)
                if ent is None:
                    bits.extend((None,) * 8)
                    keys.add(None)
                else:
                    sidx, bj = ent
                    bits.extend(self._stores[sidx][0][8 * bj : 8 * bj + 8])
                    keys.add(sidx)
                    if bj != j:
                        aligned = False
            sym = None
            if keys == {None}:
                addr = expr.addr
                if _stack_range(addr, expr.size) is None:  # reached through a pointer: name the slot itself
                    addr = StackBaseOffset(None, addr.bits, lo, **getattr(addr, "tags", {}))
                node = Load(expr.idx, addr, expr.size, expr.endness, **expr.tags)
                sym = self._leaf(node, ("mem", lo, lo + expr.size, self._mem_epoch), expr)
            else:
                self.used_block_defs = True
                if len(keys) == 1 and aligned:
                    (sidx,) = keys
                    _, ssym, slo, ssize = self._stores[sidx]
                    if ssym is not None and slo == lo:
                        if ssize == expr.size:
                            sym = ssym
                        elif ssize > expr.size:
                            sym = self._s_trunc(ssym, nbits, expr)
            return bits, sym

        a_bits, a_sym = self.ev(expr.addr)
        bits = _unknown(nbits)
        if self._read_ro is not None and self._evaluable([a_bits]):
            size, endness, read_ro = expr.size, expr.endness, self._read_ro
            mask = (1 << nbits) - 1

            def _read(addr):
                v = read_ro(addr, size, endness)
                return None if v is None else v & mask

            bits = self._npoint([a_bits], _read, nbits)
        sym = None
        if a_sym is not None:
            node = Load(expr.idx, a_sym.expr, expr.size, expr.endness, **expr.tags)
            if self._is_global_address(a_sym.expr):
                # static data: not overwritten by stores to this frame's stack slots
                leaf = ("gmem", self._mem_epoch)
            else:
                leaf = ("anymem", self._anymem_epoch)
            sym = self._mk(node, a_sym.leaves | {leaf}, a_sym.size + 1)
            if sym is not None:
                self._leaf_info[id(node)] = (node, leaf, self._cur, expr)
        return bits, sym

    def _stack_range_of(self, addr, size) -> Optional[Tuple[int, int]]:
        """
        The stack bytes an access through ``addr`` touches: ``addr`` is a stack address as written, or an
        expression whose value the block has fixed to one (a VM pushes the address of a slot of its own
        stack and loads through it to duplicate the slot).
        """
        rng = _stack_range(addr, size)
        if rng is not None or isinstance(addr, (Const, StackBaseOffset)):
            return rng
        _, sym = self.ev(addr)
        if sym is None:
            return None
        rng = _stack_range(sym.expr, size)
        if rng is not None:
            self.used_block_defs = True
        return rng

    def _part_of_assigned_register(self, expr, lo: int, hi: int) -> Optional[tuple]:
        """
        The value of a register read that lies inside a wider register the block assigned (``al`` after
        ``ax = ...``), or None.  An assignment removes every older entry it overlaps, so an entry that
        contains the read is the only thing the read can see.
        """
        for (wlo, whi), (bits, sym) in self._regs.items():
            if wlo <= lo and hi <= whi:
                break
        else:
            return None
        if len(bits) != (whi - wlo) * 8 or expr.bits != (hi - lo) * 8:
            return None
        first = (lo - wlo) * 8
        self.used_block_defs = True
        return bits[first:first + expr.bits], (self._s_trunc(sym, expr.bits, expr) if first == 0 else None)

    def _rest_of_register(self, key, value, lo: int, hi: int) -> list:
        """
        What stays of an assigned register when bytes [lo, hi) of it are assigned anew: ``dh`` after
        ``dx = ...; dl = ...``.  Entries, to be put back.
        """
        (wlo, whi), (bits, sym) = key, value
        if len(bits) != (whi - wlo) * 8:
            return []
        rest = []
        if wlo < lo:
            n = (lo - wlo) * 8
            rest.append(((wlo, lo), (bits[:n], self._s_trunc(sym, n, None))))
        if hi < whi:
            rest.append(((hi, whi), (bits[(hi - wlo) * 8:], None)))
        return rest

    def _register_from_pieces(self, expr, lo: int, hi: int) -> Optional[tuple]:
        """
        The value of a register read that is made of several assigned pieces, or None: ``dx`` after
        ``dx = zext(b); dl = dl + 47``, which is how a VM handler adds to the low byte of a 16-bit slot it holds
        in a register.  The entries are disjoint and current, so the one that holds a byte is all a read of
        that byte can see.  As an expression the value is known when the lowest piece is, and everything above
        it is zero.
        """
        bits: List[Bit] = []
        low = None
        for byte in range(lo, hi):
            for (wlo, whi), (piece, piece_sym) in self._regs.items():
                if wlo <= byte < whi:
                    break
            else:
                return None
            if len(piece) != (whi - wlo) * 8:
                return None
            bits += piece[(byte - wlo) * 8:(byte - wlo + 1) * 8]
            if byte == lo and wlo == lo and whi < hi:
                low = piece, piece_sym
        if len(bits) != expr.bits:
            return None
        self.used_block_defs = True
        sym = None
        if low is not None:
            low_bits, low_sym = low
            if (low_sym is not None and getattr(low_sym.expr, "bits", None) == len(low_bits)
                    and all(b == ZERO for b in bits[len(low_bits):])):
                sym = self._mk(Convert(None, len(low_bits), expr.bits, False, low_sym.expr, **expr.tags),
                               low_sym.leaves, low_sym.size + 1)
        return bits, sym

    def _leaf(self, node: Expression, key: tuple, orig: Expression) -> Sym:
        """A symbolic value that is one read of a register, temporary or stack slot."""
        self._leaf_info[id(node)] = (node, key, self._cur, orig)
        return Sym(node, frozenset((key,)), 1)

    def _is_global_address(self, addr: Expression) -> bool:
        """Is ``addr`` a static-data address of the binary plus an offset, with
        no stack address taking part in the computation?"""
        if self._is_static_addr is None:
            return False
        # a stack address used as a value anywhere (but not the *contents* of
        # stack slots, which are just data) disqualifies the expression
        stack = [addr]
        seen = 0
        while stack:
            e = stack.pop()
            seen += 1
            if seen > 4 * MAX_SYM_NODES:
                return False
            if isinstance(e, BasePointerOffset):
                return False
            if isinstance(e, (Const, Register, Tmp, Load)):
                continue
            if isinstance(e, UnaryOp):
                stack.append(e.operand)
            elif isinstance(e, BinaryOp):
                stack.extend(e.operands)
            elif isinstance(e, ITE):
                stack.extend((e.cond, e.iffalse, e.iftrue))
            else:
                return False
        return self._has_static_base(addr, 0)

    def _has_static_base(self, e: Expression, depth: int) -> bool:
        if depth > 16:
            return False
        if isinstance(e, Const):
            try:
                return isinstance(e.value, int) and bool(self._is_static_addr(e.value))
            except Exception:  # pylint:disable=broad-except
                return False
        if isinstance(e, BinaryOp) and not e.floating_point:
            if e.op == "Add":
                return any(self._has_static_base(o, depth + 1) for o in e.operands)
            if e.op == "Sub":
                return self._has_static_base(e.operands[0], depth + 1)
        return False

    # ------------------------------------------------------------------
    # n-point evaluation
    # ------------------------------------------------------------------
    @staticmethod
    def _evaluable(words: List[List[Bit]]) -> bool:
        vars_ = set()
        for w in words:
            for b in w:
                if b is None:
                    return False
                if b[0]:
                    vars_.update(b[0])
        return len(vars_) <= MAX_VARS

    @staticmethod
    def _npoint(words: List[List[Bit]], fn, out_bits: int) -> List[Bit]:
        """Apply the concrete function ``fn`` to words that depend on a few
        atoms by evaluating it once per truth assignment."""
        vars_set = set()
        for w in words:
            for b in w:
                if b is None:
                    return _unknown(out_bits)
                if b[0]:
                    vars_set.update(b[0])
        if len(vars_set) > MAX_VARS:
            return _unknown(out_bits)
        vars_ = tuple(sorted(vars_set))
        n = len(vars_)
        expanded = [[_expand(b, vars_) for b in w] for w in words]
        outs = []
        for j in range(1 << n):
            args = []
            for ew in expanded:
                v = 0
                for i, t in enumerate(ew):
                    if (t >> j) & 1:
                        v |= 1 << i
                args.append(v)
            r = fn(*args)
            if r is None:
                return _unknown(out_bits)
            outs.append(r)
        res: List[Bit] = []
        for i in range(out_bits):
            t = 0
            for j, r in enumerate(outs):
                if (r >> i) & 1:
                    t |= 1 << j
            res.append(_reduce(vars_, t))
        return res

    # ------------------------------------------------------------------
    # Flag helpers
    # ------------------------------------------------------------------
    def _flag_operands(self, ops, guest: str):
        """Decode (cc_op, dep1, dep2, ndep) operands into the six flag bits."""
        opv = _const_of(self.ev(ops[0])[0])
        if opv is None:
            return None
        decoded = decode_cc_op(opv, guest)
        if decoded is None:
            return None
        family, width = decoded
        d1 = self.ev(ops[1])
        d2 = self.ev(ops[2])
        nd = self.ev(ops[3]) if len(ops) > 3 else ([ZERO], None)
        return self._flag_bits(family, width, d1, d2, nd, ops[1])

    def _ev_flags(self, ccall: VEXCCallExpression, guest: str) -> List[Bit]:
        nbits = ccall.bits
        flags = self._flag_operands(ccall.operands, guest)
        if flags is None:
            return _unknown(nbits)
        out: List[Bit] = [ZERO] * nbits  # the helper returns only O|S|Z|A|C|P
        for k, b in flags.items():
            if k < nbits:
                out[k] = b
        return out

    def _ev_condition(self, ccall: VEXCCallExpression, guest: str) -> List[Bit]:
        nbits = ccall.bits
        cond = _const_of(self.ev(ccall.operands[0])[0])
        if cond is None or not 0 <= cond <= 15:
            return _unknown(nbits)
        flags = self._flag_operands(ccall.operands[1:], guest)
        if flags is None:
            return _unknown(nbits)
        cf, pf, zf, sf, of = flags[CF_BIT], flags[PF_BIT], flags[ZF_BIT], flags[SF_BIT], flags[OF_BIT]
        base = cond >> 1
        if base == 0:
            r = of
        elif base == 1:
            r = cf
        elif base == 2:
            r = zf
        elif base == 3:
            r = b_or(cf, zf)
        elif base == 4:
            r = sf
        elif base == 5:
            r = pf
        elif base == 6:
            r = b_xor(sf, of)
        else:
            r = b_or(b_xor(sf, of), zf)
        if cond & 1:
            r = b_not(r)
        return [r] + [ZERO] * (nbits - 1)

    def _flag_bits(self, family: str, width: int, d1, d2, nd, tag_src) -> Dict[int, Bit]:
        d1_bits, d1_sym = d1
        d2_bits, d2_sym = d2
        nd_bits, _ = nd
        if family == "COPY":
            return {k: (d1_bits[k] if k < len(d1_bits) else ZERO) for k in FLAG_BITS}

        w1 = _fit(d1_bits, width)
        w2 = _fit(d2_bits, width)
        carry = nd_bits[0] if nd_bits else None

        # 1. operands that depend on only a few atoms: evaluate the helper itself
        nd_low = _fit(nd_bits, 8)  # the rotates carry P, A, Z and S over in ndep
        if family in ("ADD", "SUB", "SHL", "SHR"):
            words = [w1, w2]
        elif family == "LOGIC":
            words = [w1]
        elif family in ("INC", "DEC"):
            words = [w1, [carry]]
        elif family in ("ROL", "ROR"):
            words = [w1, nd_low]
        else:
            words = [w1, w2, [carry]]
        if self._evaluable(words):
            if family in ("ADD", "SUB", "SHL", "SHR"):
                fn = lambda a, b: concrete_flags(family, width, a, b, 0)  # noqa: E731
            elif family == "LOGIC":
                fn = lambda a: concrete_flags(family, width, a, 0, 0)  # noqa: E731
            elif family in ("INC", "DEC", "ROL", "ROR"):
                fn = lambda a, c: concrete_flags(family, width, a, 0, c)  # noqa: E731
            else:
                fn = lambda a, b, c: concrete_flags(family, width, a, b, c)  # noqa: E731
            word = self._npoint(words, fn, 12)
            return {k: word[k] for k in FLAG_BITS}

        # 2. otherwise describe the flags with atoms over the operand values
        out: Dict[int, Bit] = {k: None for k in FLAG_BITS}
        if family == "ADC" and carry == ZERO:
            family = "ADD"
        elif family == "SBB" and carry == ZERO:
            family = "SUB"
        a = self._s_trunc(d1_sym, width, tag_src)
        b = self._s_trunc(d2_sym, width, tag_src)

        if family == "SUB":
            neg = self._atom(K_NEG, a, b, width, True)
            out[ZF_BIT] = self._atom(K_EQ, a, b, width, True)
            out[CF_BIT] = self._atom(K_ULT, a, b, width, True)
            out[SF_BIT] = neg
            # a <s b  <=>  SF != OF
            out[OF_BIT] = b_xor(neg, self._atom(K_SLT, a, b, width, True))
        elif family == "LOGIC":
            out[CF_BIT] = out[OF_BIT] = out[AF_BIT] = ZERO
            out[ZF_BIT] = self._eq_zero(a, width)
            out[SF_BIT] = self._is_neg(a, width)
        elif family == "ADD":
            res = self._s_add(a, b, tag_src)
            out[ZF_BIT] = self._eq_zero(res, width)
            out[SF_BIT] = self._is_neg(res, width)
            # VMProtect computes a - b as ~(~a + b).  The carry and overflow of
            # that addition are exactly the borrow and overflow of a - b.
            p, q = self._strip_not(a), b
            if p is None:
                p, q = self._strip_not(b), a
            if p is not None and q is not None:
                out[CF_BIT] = self._atom(K_ULT, p, q, width, True)
                out[OF_BIT] = b_xor(self._atom(K_NEG, p, q, width, True), self._atom(K_SLT, p, q, width, True))
            else:
                out[CF_BIT] = self._atom(K_ULT, res, a, width, True)  # carry <=> sum <u addend
        elif family in ("INC", "DEC"):
            out[CF_BIT] = carry
            out[ZF_BIT] = self._eq_zero(a, width)
            out[SF_BIT] = self._is_neg(a, width)
            if a is not None:
                edge = (1 << (width - 1)) - (0 if family == "INC" else 1)
                edge_sym = Sym(Const(None, None, edge, width, **a.expr.tags), _NO_LEAVES, 1)
                out[OF_BIT] = self._atom(K_EQ, a, edge_sym, width, True)
        elif family in ("SHL", "SHR"):
            # dep1 is the result; dep2 the value shifted by one position less
            out[AF_BIT] = ZERO
            out[ZF_BIT] = self._eq_zero(a, width)
            sf = self._is_neg(a, width)
            out[SF_BIT] = sf
            out[CF_BIT] = w2[width - 1] if family == "SHL" else w2[0]
            out[OF_BIT] = b_xor(sf, w2[width - 1])
        elif family in ("ROL", "ROR"):
            if family == "ROL":
                out[CF_BIT] = w1[0]
                out[OF_BIT] = b_xor(w1[width - 1], w1[0])
            else:
                out[CF_BIT] = w1[width - 1]
                out[OF_BIT] = b_xor(w1[width - 1], w1[width - 2])
            for k in (PF_BIT, AF_BIT, ZF_BIT, SF_BIT):
                out[k] = nd_low[k]
        return out

    def _strip_not(self, s: Optional[Sym]) -> Optional[Sym]:
        if s is not None and type(s.expr) is UnaryOp and s.expr.op == "BitwiseNeg":  # pylint:disable=unidiomatic-typecheck
            return Sym(s.expr.operand, s.leaves, max(s.size - 1, 1))
        return None

    def _split_sub(self, s: Sym):
        e = s.expr
        if isinstance(e, BinaryOp) and e.op == "Sub" and not e.floating_point \
                and e.operands[0].bits == e.bits and e.operands[1].bits == e.bits:
            return Sym(e.operands[0], s.leaves, s.size), Sym(e.operands[1], s.leaves, s.size)
        return None

    def _eq_zero(self, x: Optional[Sym], width: int) -> Bit:
        if x is None:
            return None
        parts = self._split_sub(x)
        if parts is not None:
            return self._atom(K_EQ, parts[0], parts[1], width, True)
        zero = Sym(Const(None, None, 0, width, **x.expr.tags), _NO_LEAVES, 1)
        return self._atom(K_EQ, x, zero, width, True)

    def _is_neg(self, x: Optional[Sym], width: int) -> Bit:
        if x is None:
            return None
        parts = self._split_sub(x)
        if parts is not None:
            return self._atom(K_NEG, parts[0], parts[1], width, True)
        zero = Sym(Const(None, None, 0, width, **x.expr.tags), _NO_LEAVES, 1)
        return self._atom(K_SLT, x, zero, width, True)

    # ------------------------------------------------------------------
    # Atoms
    # ------------------------------------------------------------------
    def _atom(self, kind: str, a: Optional[Sym], b: Optional[Sym], width: int, from_flags: bool = False) -> Bit:
        if a is None or b is None:
            return None
        ae, be = a.expr, b.expr
        if getattr(ae, "bits", None) != width or getattr(be, "bits", None) != width:
            return None
        b_zero = isinstance(be, Const) and be.value == 0
        if kind == K_ULT and b_zero:
            return ZERO  # nothing is below zero
        if kind == K_NEG and b_zero:
            kind = K_SLT  # (a - 0) <s 0  is  a <s 0
        if isinstance(ae, Const) and isinstance(be, Const):
            av, bv = ae.value, be.value
            if kind == K_EQ:
                r = av == bv
            elif kind == K_ULT:
                r = av < bv
            elif kind == K_SLT:
                r = _signed(av, width) < _signed(bv, width)
            else:
                r = bool(((av - bv) >> (width - 1)) & 1)
            return ONE if r else ZERO
        leaves = a.leaves | b.leaves
        family = None
        for idx, (k, xe, ye, w, lv, fam, _) in enumerate(self.atoms):
            if w != width or lv != leaves:
                continue
            if xe.likes(ae) and ye.likes(be):
                if k == kind:
                    if from_flags and not self.atoms[idx][6]:
                        self.atoms[idx] = self.atoms[idx][:6] + (True,)
                    return ((idx,), 0b10)
                family = fam
            elif kind == K_EQ and k == K_EQ and xe.likes(be) and ye.likes(ae):
                return ((idx,), 0b10)  # equality is symmetric
        if len(self.atoms) >= MAX_ATOMS:
            return None
        idx = len(self.atoms)
        self.atoms.append((kind, ae, be, width, leaves, idx if family is None else family, from_flags))
        return ((idx,), 0b10)

    def _leaves_valid(self, leaves) -> bool:
        """Do the values an atom reads still hold when the use executes?"""
        for leaf in leaves:
            kind = leaf[0]
            if kind == "mem":
                _, lo, hi, p = leaf
                for idx, wlo, whi in self._mem_log:
                    if idx >= p and (wlo is None or (wlo < hi and lo < whi)):
                        return False
            elif kind == "reg":
                _, lo, hi, p = leaf
                for idx, wlo, whi in self._reg_log:
                    if idx >= p and (wlo is None or (wlo < hi and lo < whi)):
                        return False
            elif kind == "tmp":
                _, t, p = leaf
                for idx, wt in self._tmp_log:
                    if idx >= p and (wt is None or wt == t):
                        return False
            elif kind == "anymem":
                p = leaf[1]
                for idx, _, _ in self._mem_log:
                    if idx >= p:
                        return False
            elif kind == "gmem":
                p = leaf[1]
                for idx, wlo, _ in self._mem_log:
                    if idx >= p and wlo is None:
                        return False
            else:
                return False
        return True

    # ------------------------------------------------------------------
    # Turning a boolean function back into an AIL condition
    # ------------------------------------------------------------------
    def uses_flag_atoms(self, bit: Bit) -> bool:
        return bit is not None and any(self.atoms[v][6] for v in bit[0])

    def to_expr(self, bit: Bit, tags: dict, snapshots: Optional[list] = None) -> Optional[Expression]:
        """An AIL boolean expression equal to ``bit`` at the use site.

        Without ``snapshots`` the result is None if the function is unknown or
        depends on a value that is no longer available at the use.  With a
        list, such values are saved instead: ``(stmt_idx, Assignment)`` pairs
        are appended, each to be inserted in front of statement ``stmt_idx`` of
        the block as it was evaluated, and the expression refers to the
        temporaries they assign.  None is still returned if that is not
        possible."""
        if bit is None:
            return None
        self._ops = {}
        self._mat_memo = {}
        self._mat_snaps = [] if snapshots is not None else None
        self._snap_by_read = {}
        for v in bit[0]:
            _, a, b, _, leaves, _, _ = self.atoms[v]
            if snapshots is None:
                if not self._leaves_valid(leaves):
                    return None
                self._ops[v] = (a, b)
            else:
                ma = self._mat(a, 0)
                mb = self._mat(b, 0) if ma is not None else None
                if ma is None or mb is None:
                    return None
                self._ops[v] = (ma, mb)
        expr = self._synth(bit[0], bit[1], tags)
        if snapshots is not None:
            snapshots.extend(self._mat_snaps)
        return expr

    # ------------------------------------------------------------------
    # Making operand expressions valid at the use (snapshots)
    # ------------------------------------------------------------------
    def _mat(self, e: Expression, depth: int) -> Optional[Expression]:
        """``e`` rewritten so that it evaluates at the use to what it denoted
        when its leaves were read, saving overwritten leaves in temporaries."""
        if depth > 4 * MAX_SYM_NODES:
            return None
        key = id(e)
        if key in self._mat_memo:
            return self._mat_memo[key]
        out: Optional[Expression]
        info = self._leaf_info.get(key)
        if info is not None and info[0] is e:
            _, leaf, read_idx, _ = info
            if read_idx >= self._use or self._leaves_valid((leaf,)):
                out = e
                if isinstance(e, Load) and leaf[0] in ("anymem", "gmem"):
                    # the memory is unchanged; the pointer it was read through must be, too
                    addr = self._mat(e.addr, depth + 1)
                    if addr is None:
                        out = self._snapshot(info)
                    elif addr is not e.addr:
                        out = Load(e.idx, addr, e.size, e.endness, **e.tags)
            else:
                out = self._snapshot(info)
        elif isinstance(e, Const) or (isinstance(e, BasePointerOffset) and isinstance(e.offset, int)):
            out = e
        elif isinstance(e, Convert):
            op = self._mat(e.operand, depth + 1)
            if op is None:
                out = None
            elif op is e.operand:
                out = e
            else:
                out = Convert(e.idx, e.from_bits, e.to_bits, e.is_signed, op, from_type=e.from_type,
                              to_type=e.to_type, rounding_mode=e.rounding_mode, **e.tags)
        elif type(e) is UnaryOp:  # pylint:disable=unidiomatic-typecheck
            op = self._mat(e.operand, depth + 1)
            if op is None:
                out = None
            elif op is e.operand:
                out = e
            else:
                out = UnaryOp(e.idx, e.op, op, **e.tags)
        elif isinstance(e, BinaryOp):
            x = self._mat(e.operands[0], depth + 1)
            y = self._mat(e.operands[1], depth + 1) if x is not None else None
            if x is None or y is None:
                out = None
            elif x is e.operands[0] and y is e.operands[1]:
                out = e
            else:
                out = BinaryOp(e.idx, e.op, [x, y], e.signed, bits=e.bits, floating_point=e.floating_point,
                               rounding_mode=e.rounding_mode, **e.tags)
        elif isinstance(e, ITE):
            c = self._mat(e.cond, depth + 1)
            f = self._mat(e.iffalse, depth + 1) if c is not None else None
            t = self._mat(e.iftrue, depth + 1) if f is not None else None
            if c is None or f is None or t is None:
                out = None
            elif c is e.cond and f is e.iffalse and t is e.iftrue:
                out = e
            else:
                out = ITE(e.idx, c, f, t, **e.tags)
        else:
            out = None  # a read that is not a tracked leaf, or a node we do not rebuild
        self._mat_memo[key] = out
        return out

    def _snapshot(self, info: tuple) -> Optional[Expression]:
        """A fresh temporary holding the value of a leaf, assigned where it was read."""
        if self._mat_snaps is None:
            return None
        node, leaf, read_idx, orig = info
        if not self._start <= read_idx < self._use:
            return None
        bits = getattr(node, "bits", None)
        if not isinstance(bits, int) or bits <= 0 or getattr(orig, "bits", None) != bits:
            return None
        # The same value read twice by one statement needs one temporary.  A "mem", "reg" or "tmp" key names
        # the location; a pointer-load key does not, so there the address expressions are compared as well.
        for other, tmp in self._snap_by_read.get((leaf, read_idx), ()):
            if tmp.bits == bits and (leaf[0] in ("mem", "reg", "tmp") or other.likes(node)):
                return tmp
        if len(self._mat_snaps) >= MAX_SNAPSHOTS:
            return None
        idx = self._fresh_tmp_idx()
        if idx is None:
            return None
        stmt = self._stmts[read_idx]
        tmp = Tmp(None, None, idx, bits, **getattr(orig, "tags", {}))
        self._mat_snaps.append((read_idx, Assignment(None, tmp, orig, **getattr(stmt, "tags", {}))))
        self._snap_by_read.setdefault((leaf, read_idx), []).append((node, tmp))
        return tmp

    def _fresh_tmp_idx(self) -> Optional[int]:
        """A temporary index no statement of the block uses."""
        if self._next_tmp is None:
            highest = -1
            seen = set()
            stack: list = list(self._stmts)
            budget = 2_000_000
            while stack:
                o = stack.pop()
                budget -= 1
                if budget < 0:
                    return None
                if isinstance(o, (list, tuple)):
                    stack.extend(o)
                    continue
                if not isinstance(o, (Expression, Statement)) or id(o) in seen:
                    continue
                seen.add(id(o))
                if isinstance(o, Tmp):
                    if isinstance(o.tmp_idx, int) and o.tmp_idx > highest:
                        highest = o.tmp_idx
                    continue
                for cls in type(o).__mro__:
                    for name in getattr(cls, "__slots__", ()):
                        child = getattr(o, name, None)
                        if isinstance(child, (Expression, Statement, list, tuple)):
                            stack.append(child)
            self._next_tmp = highest + 1
        idx = self._next_tmp
        self._next_tmp += 1
        return idx

    def _atom_expr(self, v: int, negate: bool, tags: dict) -> Expression:
        kind, _, _, width, _, _, _ = self.atoms[v]
        a, b = self._ops[v]
        if kind == K_EQ:
            return BinaryOp(None, "CmpNE" if negate else "CmpEQ", [a, b], False, bits=1, **tags)
        if kind == K_ULT:
            return BinaryOp(None, "CmpGE" if negate else "CmpLT", [a, b], False, bits=1, **tags)
        if kind == K_SLT:
            return BinaryOp(None, "CmpGE" if negate else "CmpLT", [a, b], True, bits=1, **tags)
        diff = BinaryOp(None, "Sub", [a, b], False, **tags)
        return BinaryOp(None, "CmpGE" if negate else "CmpLT", [diff, Const(None, None, 0, width, **tags)], True,
                        bits=1, **tags)

    def _catalog(self, vars_: Tuple[int, ...], table: int, tags: dict) -> Optional[Expression]:
        """If all atoms compare the same operand pair, find the single
        comparison the function is equal to (on every feasible assignment)."""
        fam = self.atoms[vars_[0]][5]
        pos = {}
        for i, v in enumerate(vars_):
            kind, _, _, _, _, f, _ = self.atoms[v]
            if f != fam or kind not in _KIND_ORDER or kind in pos:
                return None
            pos[kind] = i
        width = self.atoms[vars_[0]][3]
        a, b = self._ops[vars_[0]]

        def _value(j4: int) -> int:
            j = 0
            for ki, kind in enumerate(_KIND_ORDER):
                if kind in pos and (j4 >> ki) & 1:
                    j |= 1 << pos[kind]
            return (table >> j) & 1

        wanted = [_value(j4) for j4 in _FEASIBLE]
        if not any(wanted):
            return Const(None, None, 0, 1, **tags)
        if all(wanted):
            return Const(None, None, 1, 1, **tags)
        for op, signed, on_diff, pred in _CATALOG:
            if all(bool(pred(j4 & 1, (j4 >> 1) & 1, (j4 >> 2) & 1, (j4 >> 3) & 1)) == bool(w)
                   for j4, w in zip(_FEASIBLE, wanted)):
                if on_diff:
                    diff = BinaryOp(None, "Sub", [a, b], False, **tags)
                    return BinaryOp(None, op, [diff, Const(None, None, 0, width, **tags)], True, bits=1, **tags)
                return BinaryOp(None, op, [a, b], signed, bits=1, **tags)
        return None

    def _synth(self, vars_: Tuple[int, ...], table: int, tags: dict) -> Expression:
        if not vars_:
            return Const(None, None, table & 1, 1, **tags)
        r = self._catalog(vars_, table, tags)
        if r is not None:
            return r
        # Shannon expansion on a variable from the smallest operand family, so
        # each family ends up in one sub-function the catalog can name.
        fams: Dict[int, int] = {}
        for v in vars_:
            fams[self.atoms[v][5]] = fams.get(self.atoms[v][5], 0) + 1
        i = min(range(len(vars_)), key=lambda k: (fams[self.atoms[vars_[k]][5]], k))
        v = vars_[i]
        rest = vars_[:i] + vars_[i + 1:]
        t0 = t1 = 0
        for j in range(1 << len(rest)):
            low = j & ((1 << i) - 1)
            high = (j >> i) << (i + 1)
            if (table >> (high | low)) & 1:
                t0 |= 1 << j
            if (table >> (high | low | (1 << i))) & 1:
                t1 |= 1 << j
        f0, f1 = _reduce(rest, t0), _reduce(rest, t1)
        if f0 == ZERO and f1 == ONE:
            return self._atom_expr(v, False, tags)
        if f0 == ONE and f1 == ZERO:
            return self._atom_expr(v, True, tags)
        pos, neg = self._atom_expr(v, False, tags), self._atom_expr(v, True, tags)
        if f1 == ONE:
            return BinaryOp(None, "LogicalOr", [pos, self._synth(f0[0], f0[1], tags)], False, bits=1, **tags)
        if f0 == ONE:
            return BinaryOp(None, "LogicalOr", [neg, self._synth(f1[0], f1[1], tags)], False, bits=1, **tags)
        if f1 == ZERO:
            return BinaryOp(None, "LogicalAnd", [neg, self._synth(f0[0], f0[1], tags)], False, bits=1, **tags)
        if f0 == ZERO:
            return BinaryOp(None, "LogicalAnd", [pos, self._synth(f1[0], f1[1], tags)], False, bits=1, **tags)
        hi = BinaryOp(None, "LogicalAnd", [pos, self._synth(f1[0], f1[1], tags)], False, bits=1, **tags)
        lo = BinaryOp(None, "LogicalAnd", [neg, self._synth(f0[0], f0[1], tags)], False, bits=1, **tags)
        return BinaryOp(None, "LogicalOr", [hi, lo], False, bits=1, **tags)

    # ------------------------------------------------------------------
    # Symbolic operand expressions (with light simplification)
    # ------------------------------------------------------------------
    @staticmethod
    def _mk(expr: Expression, leaves, size: int) -> Optional[Sym]:
        if size > MAX_SYM_NODES:
            return None
        return Sym(expr, frozenset(leaves), size)

    def _s_unop(self, expr: UnaryOp, a: Optional[Sym]) -> Optional[Sym]:
        if a is None:
            return None
        if expr.op == "BitwiseNeg":
            inner = a.expr
            if type(inner) is UnaryOp and inner.op == "BitwiseNeg":  # pylint:disable=unidiomatic-typecheck
                return Sym(inner.operand, a.leaves, max(a.size - 1, 1))  # ~~x
            if isinstance(inner, BinaryOp) and inner.op == "Add" and not inner.floating_point:
                # ~(~p + q)  ==  p - q
                x, y = inner.operands
                for p, q in ((x, y), (y, x)):
                    if type(p) is UnaryOp and p.op == "BitwiseNeg" \
                            and p.operand.bits == inner.bits and q.bits == inner.bits:  # pylint:disable=unidiomatic-typecheck
                        return self._mk(BinaryOp(None, "Sub", [p.operand, q], False, **inner.tags), a.leaves, a.size)
        node = expr if a.expr is expr.operand else UnaryOp(expr.idx, expr.op, a.expr, **expr.tags)
        return self._mk(node, a.leaves, a.size + 1)

    def _s_convert(self, expr: Convert, a: Optional[Sym]) -> Optional[Sym]:
        if a is None:
            return None
        if expr.from_type != Convert.TYPE_INT or expr.to_type != Convert.TYPE_INT:
            return None
        if getattr(a.expr, "bits", None) != expr.from_bits:
            return None
        if expr.from_bits == expr.to_bits:
            return a
        if expr.to_bits < expr.from_bits:
            return self._s_trunc(a, expr.to_bits, expr)
        node = expr if a.expr is expr.operand else Convert(
            expr.idx, expr.from_bits, expr.to_bits, expr.is_signed, a.expr, **expr.tags)
        return self._mk(node, a.leaves, a.size + 1)

    def _s_trunc(self, a: Optional[Sym], width: int, tag_src) -> Optional[Sym]:
        """``a`` narrowed to its low ``width`` bits."""
        if a is None:
            return None
        e = a.expr
        bits = getattr(e, "bits", None)
        if not isinstance(bits, int) or bits < width:
            return None
        if bits == width:
            return a
        if isinstance(e, Const) and isinstance(e.value, int):
            return Sym(Const(None, None, e.value & ((1 << width) - 1), width, **e.tags), _NO_LEAVES, 1)
        if isinstance(e, Convert) and e.from_type == Convert.TYPE_INT and e.to_type == Convert.TYPE_INT \
                and e.to_bits > e.from_bits and e.operand.bits == e.from_bits:
            if e.from_bits == width:
                return Sym(e.operand, a.leaves, max(a.size - 1, 1))  # trunc(ext(x)) == x
            if e.from_bits > width:
                return self._s_trunc(Sym(e.operand, a.leaves, max(a.size - 1, 1)), width, tag_src)
        tags = getattr(tag_src, "tags", {})
        return self._mk(Convert(None, bits, width, False, e, **tags), a.leaves, a.size + 1)

    def _s_add(self, a: Optional[Sym], b: Optional[Sym], tag_src) -> Optional[Sym]:
        if a is None or b is None:
            return None
        if isinstance(b.expr, Const) and b.expr.value == 0:
            return a
        if isinstance(a.expr, Const) and a.expr.value == 0:
            return b
        tags = getattr(tag_src, "tags", {})
        return self._mk(BinaryOp(None, "Add", [a.expr, b.expr], False, **tags), a.leaves | b.leaves, a.size + b.size + 1)

    def _s_binop(self, expr: BinaryOp, a: Optional[Sym], b: Optional[Sym]) -> Optional[Sym]:
        if a is None or b is None or expr.floating_point:
            return None
        op = expr.op
        ae, be = a.expr, b.expr
        same_width = getattr(ae, "bits", None) == expr.bits and getattr(be, "bits", None) == expr.bits
        if same_width:
            if op in ("And", "Or") and ae.likes(be):
                return a  # x & x, x | x
            b_zero = isinstance(be, Const) and be.value == 0
            a_zero = isinstance(ae, Const) and ae.value == 0
            if b_zero and op in ("Add", "Sub", "Or", "Xor"):
                return a
            if a_zero and op in ("Add", "Or", "Xor"):
                return b
            ones = (1 << expr.bits) - 1
            if op == "And":
                if isinstance(be, Const) and be.value == ones:
                    return a
                if isinstance(ae, Const) and ae.value == ones:
                    return b
        if ae is expr.operands[0] and be is expr.operands[1]:
            node = expr
        else:
            node = BinaryOp(expr.idx, op, [ae, be], expr.signed, bits=expr.bits, **expr.tags)
        return self._mk(node, a.leaves | b.leaves, a.size + b.size + 1)
