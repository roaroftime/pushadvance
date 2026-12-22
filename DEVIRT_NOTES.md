# VM condition recovery — fork notes

This fork adds decompiler peephole passes that recover source-level branch
conditions from the arithmetic that VMProtect and Themida emit when they
virtualize a comparison. Upstream Pushan recovers the control-flow graph
correctly, but a condition like `input == 5` comes out as a ~1500-character
expression of VEX flag-helper calls, masks, shifts and XORs. These passes fold
that back to a readable predicate.

All passes are in
`pushan/angr/angr/analyses/decompiler/peephole_optimizations/` and auto-register
via that package's `__init__.py`. Each is sound by construction: it rewrites
only patterns it can prove equivalent and returns `None` otherwise, so it can
never introduce a wrong simplification. Binary-free regression tests live in
`pushan/angr/tests/`.

## The passes

1. **`flag_condition_recovery.py` — `FlagConditionRecovery`**
   Recognizes a single condition-flag bit extracted from
   `amd64g_calculate_rflags_all` / `x86g_calculate_eflags_all` and rewrites it
   to the comparison it represents (ZF→`a == b`, CF→`a <u b`, SF→sign, over
   LOGIC/SUB/ADD/INC/DEC, and ADC/SBB with zero carry-in; COPY for raw flags).
   Three shapes:
   - value form: `(E & (1<<k)) >> k`, `(E >> k) & 1`, `E & 1`
   - boolean form: `Cmp[EQ|NE](E & (1<<k), 0)`  (Themida)
   - signed-compare form: `Cmp[EQ|NE](SF-bit, OF-bit)` of the same `SUB(a,b)`
     → `a <s b` / `a >=s b` (the `jl`/`jge` flag identity; no OF model needed).
   Bit resolution walks And/Or/Xor/Not/Shl/Shr/Convert down to the helper
   call(s); mask ANDs drop decoy terms whose mask does not cover the target
   bit — exactly the VMProtect trick of pairing the real flag with an opaque
   second helper call.

2. **`masked_select_to_ite.py` — `MaskedSelectToITE`**
   Rewrites the branchless select `(mask & A) | (~mask & B)` to `ITE(cond, A, B)`
   when `mask` is provably a boolean mask (0 or all-ones), including the
   VMProtect `mask = (b - 1)` idiom and sign-extended booleans.

3. **`ite_hoist.py` — `ITEHoisting`**
   Pulls an `ITE` toward the root through Load / Convert / unary ops and through
   binary ops whose other operand is a constant (or a same-condition ITE),
   duplicating only constants. Once the select reaches the comparison, each
   branch is constant (the VM key tables are initialized data, so Load folds),
   and the pass collapses `ITE(c, 1, 0)→c`, `ITE(c, 0, 1)→!c`, `ITE(c, k, k)→k`
   (guarded on a 1-bit condition).

4. **`eager_eval.py` — `EagerEvaluation` (extended)**
   Added constant folding for comparison ops (signed-aware), `BitwiseNeg`,
   logical `Not`, and widening `Convert` (sign/zero extension); fixed `Neg` to
   be arithmetic negation (was bitwise `~`); removed two
   `import ipdb; ipdb.set_trace()` debug statements that would hang a headless
   run.

## Pipeline, by example (`samples/just_if_vmp`)

```
raw:   if (… ~((*((int*)(-1 + ((64 & ~(-2070 & rflags(LOGICL,v0-5) | 2069 & rflags(ADDL,~v0,5))) >> 6) & &g0 | …)) ^ …) == K)
(1):   flag bit  ->  (v0 - 5) != 0                     ; decoy rflags(ADDL,…) dropped
(2):   select    ->  (v0 == 5) ? &g0 : &g1
(3):   hoist+fold ->  ITE((v0==5), K==c_true, K==c_false) -> if ((int)v0 - 5)   ; i.e. v0 != 5
```

## Verified results

| sample | obfuscator / VM | recovered condition |
| --- | --- | --- |
| just_if_vmp | VMProtect | `if ((int)v0 - 5)`  (`v0 != 5`) |
| just_if_themida | Themida Fish | `if (v0 == 5)` |
| just_if_tiger_themida | Themida Tiger | `if (v0 != 5)` |
| just_if_dolphin_themida | Themida Dolphin | `if (v0 == 5)` |
| loop_themida | Themida Fish | `for (v0 = 0; v0 < 5; …)`  (signed, from SF/OF) |
| loop_vmp | VMProtect | unchanged (no regression) |

Each matches the original `if (input == 5) … else …` source. All rewrites are
semantics-preserving identities; truth values are unchanged from upstream.

## Known frontier

`*_ultra_vmp` samples do not collapse yet. There the real flag
`rflags(LOGICL, v0-5)` is stored to a stack slot and read many times in the
condition, so the decompiler keeps it as a common-subexpression variable rather
than inlining it (inlining would duplicate the helper call ~8x), and
`FlagConditionRecovery` cannot see through the variable to the helper. The
condition is otherwise the same shape as `just_if_vmp`. Finishing it needs
store-to-load forwarding of the flag value into the condition before flag
recovery runs.

The signed-compare path currently handles the pure `SF`/`OF` pair (`<`, `>=`).
The `<=` / `>` forms additionally OR in `ZF` (`jle` = `ZF | (SF!=OF)`,
`jg` = `!ZF & (SF==OF)`), and the unsigned `<=` / `>` forms OR `CF` with `ZF`;
those combined shapes are not recognized yet.
