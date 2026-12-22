# pylint:disable=too-many-boolean-expressions,too-many-return-statements
"""
Recover readable comparisons from VEX x86/amd64 condition-flag helper calls.

Virtualization obfuscators (VMProtect, Themida, ...) frequently rematerialize a
source-level comparison such as ``input == 5`` as a bit extracted from the full
rflags/eflags word produced by the VEX helper
``amd64g_calculate_rflags_all`` / ``x86g_calculate_eflags_all`` and then bury
that bit inside opaque mixed boolean-arithmetic (MBA).  The decompiler has no
model of those helpers, so the recovered condition stays as a ~1500-character
blob of ``amd64g_calculate_rflags_all(...)`` calls, masks and shifts.

This pass recognises the *single flag bit* being extracted and rewrites it to
the clean predicate it represents (ZF -> ``a == b``, CF -> ``a <u b``, ...).  It
is deliberately conservative: for any flag / cc_op combination it cannot model
exactly it returns ``None`` and performs no rewrite, so it can never introduce a
semantically wrong simplification.

Bit extraction shapes handled (``k`` = flag bit index):

    Shr(And(E, 1<<k), k)      # (E & (1<<k)) >> k
    And(Shr(E, k), 1)         # (E >> k) & 1
    And(E, 1)                 # k == 0

``E`` is then resolved bit-by-bit through And/Or/Xor/Not/Shl/Shr/Convert down to
the flag helper call(s).  Mask ANDs correctly drop decoy terms whose mask does
not cover bit ``k`` -- exactly the trick VMProtect uses to pair the real flag
with an opaque second helper call.

Block-local forwarding.  VMProtect "ultra" keeps the flags word in a VM stack
slot (or a temporary / register) and re-reads it for every use, so the helper
call is not syntactically inside the condition.  When resolution reaches such a
read it looks backwards *within the same block* for the definition that reaches
it and continues through the stored value.  This is only done when it is
provably safe: every statement in between is a side-effect-free assignment, a
label, or an unguarded store to a constant stack offset; nothing in between
overwrites the slot or any input of the forwarded value; and any call, dirty
statement or store through an unknown pointer aborts the search.
"""
import logging
from typing import List, Optional, Set, Tuple, Union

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
from ailment.statement import Assignment, Store, Label

from .base import PeepholeOptimizationExprBase
from ._block_eval import decode_cc_op, _FLAG_HELPERS

l = logging.getLogger(name=__name__)

# Set by the tests, so that a bug surfaces instead of being logged and swallowed.
RAISE_ERRORS = False


# Flag bit positions in the x86/amd64 (r/e)flags word -- identical layouts.
CF_BIT = 0
PF_BIT = 2
AF_BIT = 4
ZF_BIT = 6
SF_BIT = 7
OF_BIT = 11
# The helpers only ever return the six arithmetic flags; every other bit is 0.
_HELPER_FLAG_BITS = frozenset((CF_BIT, PF_BIT, AF_BIT, ZF_BIT, SF_BIT, OF_BIT))

# How far back (in statements) block-local forwarding will look for a definition.
_FORWARD_SCAN_LIMIT = 256
# Maximum chain of forwarded definitions followed for one bit.
_FORWARD_DEPTH_LIMIT = 8

_RFLAGS_HELPERS = {"amd64g_calculate_rflags_all", "x86g_calculate_eflags_all"}

def _decode_cc_op(value: int, helper: str = "amd64g_calculate_rflags_all") -> Optional[Tuple[str, int]]:
    """Map a cc_op constant of the given helper to ``(family, width_in_bits)``,
    or ``None`` if it is not an operation we model.  amd64 and x86 number their
    cc_ops differently (four vs. three widths per family), so the helper name
    matters."""
    guest = _FLAG_HELPERS.get(helper)
    if guest is None:
        return None
    return decode_cc_op(value, guest)


# A resolved bit is one of:
#   None                 -> could not be determined (bail; no rewrite)
#   ("const", 0 | 1)     -> the bit is a compile-time constant
#   ("expr", Expression) -> a 1-bit boolean predicate equal to the bit
_Resolved = Optional[Tuple[str, Union[int, Expression]]]


class FlagConditionRecovery(PeepholeOptimizationExprBase):
    """Rewrite extracted (r/e)flags bits into clean comparisons."""

    # _ctx is (block, scan_idx, use_idx) while optimize() runs with block
    # context, else None.  scan_idx: definitions are searched strictly before
    # this statement.  use_idx: the statement being rewritten; a forwarded value
    # must be unchanged all the way up to it.
    __slots__ = ("_ctx", "_fwd_depth")

    NAME = "Recover comparisons from x86/amd64 flag helper calls"
    expr_classes = (BinaryOp,)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._ctx = None
        self._fwd_depth = 0

    def optimize(self, expr: BinaryOp, stmt_idx: Optional[int] = None, block=None, **kwargs):
        if block is not None and stmt_idx is not None and 0 <= stmt_idx <= len(block.statements):
            self._ctx = (block, stmt_idx, stmt_idx)
        else:
            self._ctx = None
        self._fwd_depth = 0
        try:
            return self._optimize(expr)
        except Exception:  # pylint:disable=broad-except
            if RAISE_ERRORS:
                raise
            # an optional readability pass must never take a multi-hour run down with it
            l.warning("FlagConditionRecovery failed on an expression; leaving it as it is.", exc_info=True)
            return None
        finally:
            self._ctx = None

    def _optimize(self, expr: BinaryOp):
        # Path C: signed comparison via the SF/OF flag pair, e.g.
        #   (rflags_SUB(a,b) & 0x80)>>7  ==  (rflags_SUB(a,b) & 0x800)>>11
        r = self._match_signed_compare(expr)
        if r is not None:
            return r

        # Path A: a flag bit compared to zero, e.g. (rflags & 0x40) == 0.
        r = self._match_flag_zero_compare(expr)
        if r is not None:
            return r

        # Path B: a flag bit extracted to a 0/1 value, e.g. (rflags & 0x40) >> 6.
        site = self._match_bit_extraction(expr)
        if site is None:
            return None
        inner, bit = site
        resolved = self._resolve_bit(inner, bit, expr.tags)
        if resolved is None or resolved[0] != "expr":
            # Only rewrite when the bit grounds out in a real flag predicate.
            return None
        pred = resolved[1]
        # Zero-extend the 0/1 predicate back to the width of the extraction site
        # so surrounding arithmetic is unchanged.
        if expr.bits == 1:
            return pred
        return Convert(None, 1, expr.bits, False, pred, **expr.tags)

    # ------------------------------------------------------------------
    # Path A: Cmp[EQ|NE](And(E, 1<<k), 0)  ->  bit-k predicate (negated for EQ)
    # ------------------------------------------------------------------
    def _match_flag_zero_compare(self, expr: BinaryOp):
        if expr.op not in ("CmpEQ", "CmpNE"):
            return None
        co = self._as_const_other(expr)
        if co is None or co[0] != 0:
            return None
        other = co[1]
        # Tolerate a Convert wrapping the And, but only if it does not narrow
        # away the flag bit we are about to test (a cast to char can drop a
        # high flag bit such as OF at bit 11).
        narrow_floor = None
        while isinstance(other, Convert):
            narrow_floor = other.to_bits if narrow_floor is None else min(narrow_floor, other.to_bits)
            other = other.operand
        if not (isinstance(other, BinaryOp) and other.op == "And"):
            return None
        mco = self._as_const_other(other)
        if mco is None:
            return None
        mask = mco[0]
        if mask == 0 or (mask & (mask - 1)) != 0:
            return None  # not a single-bit mask
        bit = mask.bit_length() - 1
        if narrow_floor is not None and bit >= narrow_floor:
            return None  # a Convert narrowed away the bit we would test
        resolved = self._resolve_bit(mco[1], bit, expr.tags)
        if resolved is None or resolved[0] != "expr":
            return None
        pred = resolved[1]
        # (E & bit) != 0  <=>  bit set  <=>  pred
        # (E & bit) == 0  <=>  bit clear <=> !pred
        if expr.op == "CmpNE":
            return pred
        return self._negate_pred(pred)

    # ------------------------------------------------------------------
    # Path C: SF/OF flag pair -> signed comparison
    #   SF != OF  <=>  a <s b        SF == OF  <=>  a >=s b
    # (also with ZF for <= / >, handled below)
    # ------------------------------------------------------------------
    def _match_signed_compare(self, expr: BinaryOp):
        if expr.op not in ("CmpEQ", "CmpNE"):
            return None
        fl = self._extract_single_flag_bit(expr.operands[0])
        fr = self._extract_single_flag_bit(expr.operands[1])
        if fl is None or fr is None:
            return None
        ccall_l, kl = fl
        ccall_r, kr = fr
        if not ccall_l.likes(ccall_r):
            return None
        if {kl, kr} != {SF_BIT, OF_BIT}:
            return None
        cc_op = ccall_l.operands[0]
        if not isinstance(cc_op, Const):
            return None
        decoded = _decode_cc_op(cc_op.value, ccall_l.cee_name)
        if decoded is None or decoded[0] != "SUB":
            return None
        width = decoded[1]
        a = self._trunc(ccall_l.operands[1], width, expr.tags)
        b = self._trunc(ccall_l.operands[2], width, expr.tags)
        # SF != OF  <=>  a <s b ;  SF == OF  <=>  a >=s b
        op = "CmpLT" if expr.op == "CmpNE" else "CmpGE"
        return BinaryOp(None, op, [a, b], True, bits=1, **expr.tags)

    @staticmethod
    def _peel_converts(e: Expression) -> Expression:
        while isinstance(e, Convert):
            e = e.operand
        return e

    def _extract_single_flag_bit(self, expr: Expression):
        """If expr computes exactly bit k of an rflags/eflags helper call as a
        0/1 value (via mask-and-shift, through any Converts), return
        (ccall, k); else None."""
        e = self._peel_converts(expr)
        if not (isinstance(e, BinaryOp) and e.op == "Shr" and isinstance(e.operands[1], Const)):
            return None
        k = e.operands[1].value
        inner = self._peel_converts(e.operands[0])
        if not (isinstance(inner, BinaryOp) and inner.op == "And"):
            return None
        co = self._as_const_other(inner)
        if co is None or co[0] != (1 << k):
            return None  # mask must isolate exactly the bit shifted to position 0
        # Walk down to the helper call, tracking the narrowest width the value
        # passes through so a truncation that drops bit k is never ignored.
        base = co[1]
        saved = self._ctx
        hops = []  # (def_idx, scan_idx, is_mem) for every forwarded definition followed
        try:
            for _ in range(_FORWARD_DEPTH_LIMIT + 1):
                while isinstance(base, Convert):
                    if k >= min(base.from_bits, base.to_bits):
                        return None
                    base = base.operand
                if isinstance(base, (Load, Register, Tmp)):
                    scan_before = self._ctx[1] if self._ctx is not None else 0
                    fwd = self._forward_whole(base)
                    if fwd is None:
                        return None
                    hops.append((fwd[0], scan_before, isinstance(base, Load)))
                    base = fwd[1]
                    continue
                break
            if not (isinstance(base, DirtyExpression) and isinstance(base.dirty_expr, VEXCCallExpression)
                    and base.dirty_expr.cee_name in _RFLAGS_HELPERS and len(base.dirty_expr.operands) >= 3):
                return None
            for def_idx, scan_before, is_mem in hops:
                if not self._range_clean(def_idx, scan_before, is_mem):
                    return None
            # self._ctx now points at the statement holding the helper call
            if not self._operands_valid_at_use(base.dirty_expr):
                return None
            return base.dirty_expr, k
        finally:
            self._ctx = saved

    @staticmethod
    def _negate_pred(cond: Expression) -> Expression:
        if isinstance(cond, UnaryOp) and cond.op == "Not":
            return cond.operand
        if isinstance(cond, BinaryOp) and cond.op in BinaryOp.COMPARISON_NEGATION:
            return BinaryOp(cond.idx, BinaryOp.COMPARISON_NEGATION[cond.op],
                            list(cond.operands), cond.signed, bits=1, **cond.tags)
        return UnaryOp(None, "Not", cond, **cond.tags)

    # ------------------------------------------------------------------
    # Bit-extraction site matching
    # ------------------------------------------------------------------
    @staticmethod
    def _as_const_other(binop: BinaryOp) -> Optional[Tuple[int, Expression]]:
        a, b = binop.operands
        if isinstance(a, Const):
            return a.value, b
        if isinstance(b, Const):
            return b.value, a
        return None

    def _match_bit_extraction(self, expr: BinaryOp) -> Optional[Tuple[Expression, int]]:
        # (E & (1<<k)) >> k
        if expr.op == "Shr" and isinstance(expr.operands[1], Const):
            k = expr.operands[1].value
            left = expr.operands[0]
            if isinstance(left, BinaryOp) and left.op == "And":
                co = self._as_const_other(left)
                if co is not None and co[0] == (1 << k):
                    return co[1], k
        if expr.op == "And":
            co = self._as_const_other(expr)
            if co is None:
                return None
            mask, other = co
            # (E >> k) & 1
            if mask == 1 and isinstance(other, BinaryOp) and other.op == "Shr" and isinstance(other.operands[1], Const):
                return other.operands[0], other.operands[1].value
            # E & 1  -> bit 0
            if mask == 1:
                return other, 0
        return None

    # ------------------------------------------------------------------
    # Bit resolution
    # ------------------------------------------------------------------
    def _resolve_bit(self, expr: Expression, bit: int, tags: dict) -> _Resolved:
        if bit < 0:
            return ("const", 0)

        if isinstance(expr, Const):
            return ("const", (expr.value >> bit) & 1)

        if isinstance(expr, DirtyExpression) and isinstance(expr.dirty_expr, VEXCCallExpression):
            expr = expr.dirty_expr

        if isinstance(expr, VEXCCallExpression):
            if expr.cee_name in _RFLAGS_HELPERS and len(expr.operands) >= 3:
                resolved = self._flag_predicate(expr, bit, tags)
                if resolved is not None and resolved[0] == "expr" and not self._operands_valid_at_use(expr):
                    return None
                return resolved
            return None

        if isinstance(expr, UnaryOp) and expr.op in ("BitwiseNeg", "Not"):
            return self._logical_not(self._resolve_bit(expr.operand, bit, tags))

        if isinstance(expr, Convert):
            # Truncation / zero-extension keeps low bits intact.
            if bit < expr.from_bits and bit < expr.to_bits:
                return self._resolve_bit(expr.operand, bit, tags)
            if bit >= expr.from_bits and not expr.is_signed:
                return ("const", 0)
            return None

        if isinstance(expr, BinaryOp):
            op = expr.op
            if op == "And":
                return self._resolve_and(expr, bit, tags)
            if op == "Or":
                return self._logical_or(
                    self._resolve_bit(expr.operands[0], bit, tags),
                    self._resolve_bit(expr.operands[1], bit, tags),
                )
            if op == "Xor":
                return self._logical_xor(
                    self._resolve_bit(expr.operands[0], bit, tags),
                    self._resolve_bit(expr.operands[1], bit, tags),
                )
            if op == "Shl" and isinstance(expr.operands[1], Const):
                s = expr.operands[1].value
                if bit < s:
                    return ("const", 0)
                return self._resolve_bit(expr.operands[0], bit - s, tags)
            if op == "Shr" and isinstance(expr.operands[1], Const):
                return self._resolve_bit(expr.operands[0], bit + expr.operands[1].value, tags)
            # Add/Sub/Mul/Sar/etc: not bit-decomposable in general -> bail.
            return None

        if isinstance(expr, (Load, Register, Tmp)):
            return self._resolve_forwarded_bit(expr, bit, tags)

        return None

    # ------------------------------------------------------------------
    # Block-local forwarding of a stored / assigned value into its reads
    # ------------------------------------------------------------------
    @staticmethod
    def _stack_range(addr, size) -> Optional[Tuple[int, int]]:
        """Byte range [lo, hi) of an access at a constant stack offset."""
        if isinstance(addr, StackBaseOffset) and isinstance(addr.offset, int) \
                and isinstance(size, int) and size > 0:
            return addr.offset, addr.offset + size
        return None

    def _collect_inputs(self, expr, regs: List[Tuple[int, int]], tmps: Set[int],
                        loads: List[Tuple[int, int]], _depth: int = 0) -> bool:
        """Gather everything ``expr`` reads.  Returns False if ``expr`` is not a
        pure expression over registers, temporaries and constant-offset
        little-endian stack loads (calls, dirty helpers other than VEX ccalls,
        loads through pointers and unknown node types all make it False)."""
        if _depth > 200:
            return False
        if isinstance(expr, Const):
            return True
        if isinstance(expr, BasePointerOffset):
            return isinstance(expr.offset, int)
        if isinstance(expr, Register):
            regs.append((expr.reg_offset, expr.reg_offset + max(expr.bits // 8, 1)))
            return True
        if isinstance(expr, Tmp):
            tmps.add(expr.tmp_idx)
            return True
        if isinstance(expr, Load):
            if expr.guard is not None or expr.alt is not None or expr.endness != "Iend_LE":
                return False
            rng = self._stack_range(expr.addr, expr.size)
            if rng is None:
                return False
            loads.append(rng)
            return True
        if isinstance(expr, UnaryOp):  # includes Convert / Reinterpret
            return self._collect_inputs(expr.operand, regs, tmps, loads, _depth + 1)
        if isinstance(expr, BinaryOp):
            return all(self._collect_inputs(o, regs, tmps, loads, _depth + 1) for o in expr.operands)
        if isinstance(expr, ITE):
            return all(self._collect_inputs(o, regs, tmps, loads, _depth + 1)
                       for o in (expr.cond, expr.iffalse, expr.iftrue))
        if isinstance(expr, DirtyExpression):
            if not isinstance(expr.dirty_expr, VEXCCallExpression):
                return False
            return self._collect_inputs(expr.dirty_expr, regs, tmps, loads, _depth + 1)
        if isinstance(expr, VEXCCallExpression):
            return all(isinstance(o, Expression) and self._collect_inputs(o, regs, tmps, loads, _depth + 1)
                       for o in expr.operands)
        return False

    def _is_pure(self, expr) -> bool:
        """True if evaluating ``expr`` has no side effects (it may read
        anything, including memory through pointers)."""
        return self._pure(expr, 0)

    def _pure(self, expr, depth: int) -> bool:
        if depth > 200:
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

    def _find_reaching_def(self, target):
        """Search backwards from the current scan position for the statement
        that defines ``target``.

        ``target`` is ("mem", byte_offset), ("reg", lo, hi) or ("tmp", idx).
        Returns (stmt_idx, stmt) or None.  Any statement that could define the
        target in a way we cannot see (a call, a dirty statement, a guarded
        store, a store through a non-constant-stack address when looking for
        memory, a partially overlapping register write) aborts the search.

        This is the cheap, shape-only half of the safety argument: it does not
        look inside expressions.  A result must still pass _stable_until_use
        (which rejects side effects nested in expressions) before it is used.
        """
        block, scan_idx, _ = self._ctx
        stmts = block.statements
        stop = max(-1, scan_idx - 1 - _FORWARD_SCAN_LIMIT)
        kind = target[0]
        for i in range(min(scan_idx, len(stmts)) - 1, stop, -1):
            stmt = stmts[i]
            if isinstance(stmt, Label):
                continue
            if isinstance(stmt, Assignment):
                dst = stmt.dst
                if isinstance(dst, Register):
                    if kind == "reg":
                        lo, hi = dst.reg_offset, dst.reg_offset + max(dst.bits // 8, 1)
                        if (lo, hi) == (target[1], target[2]):
                            return i, stmt
                        if lo < target[2] and target[1] < hi:
                            return None  # partial overlap: not modeled
                    continue
                if isinstance(dst, Tmp):
                    if kind == "tmp" and dst.tmp_idx == target[1]:
                        return i, stmt
                    continue
                return None  # unknown destination kind
            if isinstance(stmt, Store):
                if stmt.guard is not None:
                    return None
                rng = self._stack_range(stmt.addr, stmt.size)
                if rng is None:
                    if kind == "mem":
                        return None  # store through an unknown pointer may alias the slot
                    continue
                if kind == "mem" and rng[0] <= target[1] < rng[1]:
                    return i, stmt
                continue
            return None  # Call, DirtyStatement, jumps, anything else
        return None

    def _stmt_writes(self, stmt):
        """Summarize what a statement writes: ("reg", lo, hi), ("tmp", idx),
        ("mem", lo, hi) for a constant stack range, ("mem", None, None) for a
        store through an unknown pointer, ("none",) for a label -- or None if
        the statement is not a plain side-effect-free assignment / unguarded
        store (calls, dirty statements, jumps, calls nested in an expression,
        guarded stores, ...)."""
        if isinstance(stmt, Label):
            return ("none",)
        if isinstance(stmt, Assignment):
            if not self._is_pure(stmt.src):
                return None
            dst = stmt.dst
            if isinstance(dst, Register):
                return ("reg", dst.reg_offset, dst.reg_offset + max(dst.bits // 8, 1))
            if isinstance(dst, Tmp):
                return ("tmp", dst.tmp_idx)
            return None
        if isinstance(stmt, Store):
            if stmt.guard is not None:
                return None
            if not (self._is_pure(stmt.addr) and self._is_pure(stmt.data)):
                return None
            rng = self._stack_range(stmt.addr, stmt.size)
            if rng is None:
                return ("mem", None, None)
            return ("mem", rng[0], rng[1])
        return None

    def _range_clean(self, lo: int, hi: int, mem_read: bool) -> bool:
        """True if every statement in [lo, hi) is a plain assignment / store
        with no hidden side effects, so the shape-only reaching-definition scan
        over that range can be trusted.  With ``mem_read`` a store through an
        unknown pointer is also rejected."""
        stmts = self._ctx[0].statements
        for i in range(lo, min(hi, len(stmts))):
            w = self._stmt_writes(stmts[i])
            if w is None:
                return False
            if mem_read and w[0] == "mem" and w[1] is None:
                return False
        return True

    def _stable_until_use(self, value: Expression, def_idx: int) -> bool:
        """True if ``value``, as evaluated by the statement at ``def_idx``, is
        guaranteed to evaluate to the same thing at the use site: every
        statement from ``def_idx`` up to the use is free of hidden side effects,
        and nothing ``value`` reads is written by ``def_idx`` itself or by any
        later statement before the use."""
        block, _, use_idx = self._ctx
        regs: List[Tuple[int, int]] = []
        tmps: Set[int] = set()
        loads: List[Tuple[int, int]] = []
        if not self._collect_inputs(value, regs, tmps, loads):
            return False
        stmts = block.statements
        for i in range(def_idx, min(use_idx, len(stmts))):
            w = self._stmt_writes(stmts[i])
            if w is None:
                return False
            kind = w[0]
            if kind == "reg":
                if any(w[1] < rhi and rlo < w[2] for rlo, rhi in regs):
                    return False
            elif kind == "tmp":
                if w[1] in tmps:
                    return False
            elif kind == "mem":
                if w[1] is None:
                    if loads:
                        return False  # unknown pointer may overwrite a slot we read
                elif any(w[1] < lhi and llo < w[2] for llo, lhi in loads):
                    return False
        return True

    def _operands_valid_at_use(self, ccall: VEXCCallExpression) -> bool:
        """A predicate is built from the helper's operands and placed at the
        use site.  If the helper call was reached through forwarding it lives in
        an earlier statement, so its operands must still have the same values
        when the use executes."""
        if self._ctx is None:
            return True
        _, scan_idx, use_idx = self._ctx
        if scan_idx >= use_idx:
            return True  # the call is part of the statement being rewritten
        return self._stable_until_use(ccall, scan_idx)

    def _locate_def(self, expr: Expression, bit: int):
        """Find the in-block definition providing bit ``bit`` of the read
        ``expr``.  Returns (def_idx, value, value_bit) or None.  The result is
        unverified: callers must check _stable_until_use before relying on it."""
        if self._ctx is None or self._fwd_depth >= _FORWARD_DEPTH_LIMIT or bit < 0:
            return None
        if isinstance(expr, Load):
            if expr.guard is not None or expr.alt is not None or expr.endness != "Iend_LE":
                return None
            rng = self._stack_range(expr.addr, expr.size)
            if rng is None or bit >= expr.size * 8:
                return None
            byte_off = rng[0] + bit // 8
            found = self._find_reaching_def(("mem", byte_off))
            if found is None:
                return None
            idx, store = found
            if store.endness != "Iend_LE":
                return None
            value = store.data
            value_bit = (byte_off - store.addr.offset) * 8 + (bit % 8)
        elif isinstance(expr, Register):
            found = self._find_reaching_def(
                ("reg", expr.reg_offset, expr.reg_offset + max(expr.bits // 8, 1)))
            if found is None:
                return None
            idx, value, value_bit = found[0], found[1].src, bit
        elif isinstance(expr, Tmp):
            found = self._find_reaching_def(("tmp", expr.tmp_idx))
            if found is None:
                return None
            idx, value, value_bit = found[0], found[1].src, bit
        else:
            return None
        if not isinstance(expr, Load) and bit >= expr.bits:
            return None
        if not isinstance(value, Expression) or value_bit >= value.bits:
            return None
        return idx, value, value_bit

    def _resolve_forwarded_bit(self, expr: Expression, bit: int, tags: dict) -> _Resolved:
        located = self._locate_def(expr, bit)
        if located is None:
            return None
        idx, value, value_bit = located
        saved = self._ctx
        self._ctx = (saved[0], idx, saved[2])
        self._fwd_depth += 1
        try:
            resolved = self._resolve_bit(value, value_bit, tags)
        finally:
            self._ctx = saved
            self._fwd_depth -= 1
        if resolved is None:
            return None
        # Resolve first, verify second: the (comparatively expensive) check that
        # the shape-only scan was right to skip [idx, scan) only runs when the
        # value really does ground out in a flag.
        if not self._range_clean(idx, saved[1], isinstance(expr, Load)):
            return None
        return resolved

    def _forward_whole(self, expr: Expression):
        """If the read ``expr`` is defined in this block by a single statement
        writing exactly the bytes read, return (def_idx, value); else None.
        Unverified -- the caller must check _stable_until_use.  Advances the
        scan position so a chain of copies can be followed."""
        if self._ctx is None:
            return None
        located = self._locate_def(expr, 0)
        if located is None:
            return None
        idx, value, value_bit = located
        if value_bit != 0 or value.bits != expr.bits:
            return None
        if isinstance(expr, Load):
            store = self._ctx[0].statements[idx]
            if store.size != expr.size or store.addr.offset != expr.addr.offset:
                return None
        self._ctx = (self._ctx[0], idx, self._ctx[2])
        return idx, value

    def _resolve_and(self, expr: BinaryOp, bit: int, tags: dict) -> _Resolved:
        co = self._as_const_other(expr)
        if co is not None:
            mask, other = co
            if ((mask >> bit) & 1) == 0:
                return ("const", 0)
            return self._resolve_bit(other, bit, tags)
        # bitwise AND of two non-constant terms at bit `bit`
        ra = self._resolve_bit(expr.operands[0], bit, tags)
        rb = self._resolve_bit(expr.operands[1], bit, tags)
        return self._logical_and(ra, rb)

    # ------------------------------------------------------------------
    # Logical combinators over resolved bits
    # ------------------------------------------------------------------
    @staticmethod
    def _logical_not(x: _Resolved) -> _Resolved:
        if x is None:
            return None
        if x[0] == "const":
            return ("const", 1 - x[1])
        return ("expr", UnaryOp(None, "Not", x[1], **x[1].tags))

    @staticmethod
    def _logical_or(x: _Resolved, y: _Resolved) -> _Resolved:
        if x is None or y is None:
            return None
        if x[0] == "const":
            return y if x[1] == 0 else ("const", 1)
        if y[0] == "const":
            return x if y[1] == 0 else ("const", 1)
        return ("expr", BinaryOp(None, "LogicalOr", [x[1], y[1]], False, bits=1, **x[1].tags))

    @staticmethod
    def _logical_and(x: _Resolved, y: _Resolved) -> _Resolved:
        if x is None or y is None:
            return None
        if x[0] == "const":
            return ("const", 0) if x[1] == 0 else y
        if y[0] == "const":
            return ("const", 0) if y[1] == 0 else x
        return ("expr", BinaryOp(None, "LogicalAnd", [x[1], y[1]], False, bits=1, **x[1].tags))

    def _logical_xor(self, x: _Resolved, y: _Resolved) -> _Resolved:
        if x is None or y is None:
            return None
        if x[0] == "const":
            return y if x[1] == 0 else self._logical_not(y)
        if y[0] == "const":
            return x if y[1] == 0 else self._logical_not(x)
        return ("expr", BinaryOp(None, "Xor", [x[1], y[1]], False, bits=1, **x[1].tags))

    # ------------------------------------------------------------------
    # Flag model: (cc_op, dep1, dep2, ndep), flag bit -> predicate
    # ------------------------------------------------------------------
    def _flag_predicate(self, ccall: VEXCCallExpression, bit: int, tags: dict) -> _Resolved:
        cc_op = ccall.operands[0]
        if not isinstance(cc_op, Const):
            return None
        decoded = _decode_cc_op(cc_op.value, ccall.cee_name)
        if decoded is None:
            return None
        family, width = decoded
        dep1 = ccall.operands[1]
        dep2 = ccall.operands[2]
        ndep = ccall.operands[3] if len(ccall.operands) > 3 else None

        if bit not in _HELPER_FLAG_BITS:
            # calculate_{r,e}flags_all masks its result to O|S|Z|A|C|P (also
            # for COPY), so every other bit of the helper's value is zero.
            return ("const", 0)

        if family == "COPY":
            # dep1 holds the raw flags word; bit k is just (dep1 >> k) & 1.
            return ("expr", self._bit_is_set(dep1, bit, tags))

        # ADC/SBB with a known-zero carry-in collapse to ADD/SUB.
        if family == "ADC" and isinstance(ndep, Const) and ndep.value == 0:
            family = "ADD"
        elif family == "SBB" and isinstance(ndep, Const) and ndep.value == 0:
            family = "SUB"

        t1 = self._trunc(dep1, width, tags)

        if family == "LOGIC":
            if bit == ZF_BIT:
                return ("expr", self._cmp("CmpEQ", t1, self._zero(width), False, tags))
            if bit == SF_BIT:
                return ("expr", self._cmp("CmpLT", t1, self._zero(width), True, tags))
            if bit in (CF_BIT, OF_BIT):
                return ("const", 0)  # logic ops clear CF and OF
            return None

        if family in ("SUB", "ADD"):
            t2 = self._trunc(dep2, width, tags)
            if family == "SUB":
                if bit == ZF_BIT:
                    return ("expr", self._cmp("CmpEQ", t1, t2, False, tags))
                if bit == CF_BIT:
                    return ("expr", self._cmp("CmpLT", t1, t2, False, tags))  # a <u b
                if bit == SF_BIT:
                    res = BinaryOp(None, "Sub", [t1, t2], False, **tags)
                    return ("expr", self._cmp("CmpLT", res, self._zero(width), True, tags))
                return None
            else:  # ADD
                res = BinaryOp(None, "Add", [t1, t2], False, **tags)
                if bit == ZF_BIT:
                    return ("expr", self._cmp("CmpEQ", res, self._zero(width), False, tags))
                if bit == CF_BIT:
                    return ("expr", self._cmp("CmpLT", res, t1, False, tags))  # sum <u a == carry
                if bit == SF_BIT:
                    return ("expr", self._cmp("CmpLT", res, self._zero(width), True, tags))
                return None

        if family in ("INC", "DEC"):
            # dep1 is the result value.
            if bit == ZF_BIT:
                return ("expr", self._cmp("CmpEQ", t1, self._zero(width), False, tags))
            if bit == SF_BIT:
                return ("expr", self._cmp("CmpLT", t1, self._zero(width), True, tags))
            return None

        return None

    # ------------------------------------------------------------------
    # Small AIL builders
    # ------------------------------------------------------------------
    @staticmethod
    def _zero(width: int) -> Const:
        return Const(None, None, 0, width)

    @staticmethod
    def _cmp(op: str, a: Expression, b: Expression, signed: bool, tags: dict) -> BinaryOp:
        return BinaryOp(None, op, [a, b], signed, bits=1, **tags)

    def _bit_is_set(self, expr: Expression, bit: int, tags: dict) -> BinaryOp:
        masked = BinaryOp(None, "And", [expr, Const(None, None, 1 << bit, expr.bits)], False, **tags)
        return BinaryOp(None, "CmpNE", [masked, Const(None, None, 0, expr.bits)], False, bits=1, **tags)

    @staticmethod
    def _trunc(expr: Expression, width: int, tags: dict) -> Expression:
        """Return ``expr`` narrowed to ``width`` bits, unwrapping a widening
        Convert when possible so the result reads cleanly."""
        if isinstance(expr, Convert) and expr.to_bits == expr.bits and expr.from_bits == width:
            # e.g. Conv(32->64, X) narrowed back to 32 -> X
            return expr.operand
        if expr.bits == width:
            return expr
        return Convert(None, expr.bits, width, False, expr, **tags)
