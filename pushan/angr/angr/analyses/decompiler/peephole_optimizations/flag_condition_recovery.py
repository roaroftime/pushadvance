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
"""
from typing import Optional, Tuple, Union

from ailment.expression import (
    BinaryOp,
    UnaryOp,
    Convert,
    Const,
    DirtyExpression,
    VEXCCallExpression,
    Expression,
)

from .base import PeepholeOptimizationExprBase


# Flag bit positions in the x86/amd64 (r/e)flags word -- identical layouts.
CF_BIT = 0
PF_BIT = 2
AF_BIT = 4
ZF_BIT = 6
SF_BIT = 7
OF_BIT = 11

_RFLAGS_HELPERS = {"amd64g_calculate_rflags_all", "x86g_calculate_eflags_all"}

# VEX guest condition-code operations we model, keyed by cc_op value.
# Both x86 and amd64 share the same enum layout; amd64 adds the Q (64-bit)
# width at offset 3 of each family.  Width is in bits.
_CC_FAMILIES = {
    "ADD": 1,
    "SUB": 5,
    "ADC": 9,
    "SBB": 13,
    "LOGIC": 17,
    "INC": 21,
    "DEC": 25,
}
_WIDTHS = {0: 8, 1: 16, 2: 32, 3: 64}


def _decode_cc_op(value: int) -> Optional[Tuple[str, int]]:
    """Map a cc_op constant to ``(family, width_in_bits)`` or ``None``."""
    if value == 0:
        return ("COPY", 64)
    for name, base in _CC_FAMILIES.items():
        off = value - base
        if 0 <= off <= 3:
            return (name, _WIDTHS[off])
    return None


# A resolved bit is one of:
#   None                 -> could not be determined (bail; no rewrite)
#   ("const", 0 | 1)     -> the bit is a compile-time constant
#   ("expr", Expression) -> a 1-bit boolean predicate equal to the bit
_Resolved = Optional[Tuple[str, Union[int, Expression]]]


class FlagConditionRecovery(PeepholeOptimizationExprBase):
    """Rewrite extracted (r/e)flags bits into clean comparisons."""

    __slots__ = ()

    NAME = "Recover comparisons from x86/amd64 flag helper calls"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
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
        decoded = _decode_cc_op(cc_op.value)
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
        base = self._peel_converts(co[1])
        if isinstance(base, DirtyExpression) and isinstance(base.dirty_expr, VEXCCallExpression) \
                and base.dirty_expr.cee_name in _RFLAGS_HELPERS and len(base.dirty_expr.operands) >= 3:
            return base.dirty_expr, k
        return None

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
            ccall = expr.dirty_expr
            if ccall.cee_name in _RFLAGS_HELPERS and len(ccall.operands) >= 3:
                return self._flag_predicate(ccall, bit, tags)
            return None

        if isinstance(expr, VEXCCallExpression):
            if expr.cee_name in _RFLAGS_HELPERS and len(expr.operands) >= 3:
                return self._flag_predicate(expr, bit, tags)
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

        return None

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
        decoded = _decode_cc_op(cc_op.value)
        if decoded is None:
            return None
        family, width = decoded
        dep1 = ccall.operands[1]
        dep2 = ccall.operands[2]
        ndep = ccall.operands[3] if len(ccall.operands) > 3 else None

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
