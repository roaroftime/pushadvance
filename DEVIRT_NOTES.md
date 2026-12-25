# VM condition recovery — fork notes

Upstream Pushan recovers the control-flow graph of a virtualized function
correctly, but the *conditions* on its branches come out as the arithmetic the
virtual machine used to compute them: a ~1500-character expression of VEX
flag-helper calls, masks, shifts and XORs for a one-statement `if`, and — for
VMProtect loops — a hundred lines of VM-stack statements feeding an encrypted
handler-address comparison. This fork recovers the source-level condition.

| sample | obfuscator / VM | upstream | this fork |
| --- | --- | --- | --- |
| just_if_vmp | VMProtect | ~1500-char flag blob | `if ((int)v0 != 5)` |
| just_if_ultra_vmp | VMProtect "ultra" | 169 lines, ~1500-char flag blob | 12 lines, `if ((int)v0 != 5)` |
| just_if_themida | Themida Fish | flag blob, string address computed through a VM-context global | `if (v0 != 5) printf(…) else printf(…)` |
| just_if_tiger_themida | Themida Tiger | flag blob | `if (v0 != 5)` |
| just_if_dolphin_themida | Themida Dolphin | flag blob | `if (v0 != 5)` |
| loop_themida | Themida Fish | flag blob, loop body and `printf` argument missing | `for (v0 = 0; v0 < 5; v0 += 1) { v1 += 1; }` |
| loop_vmp | VMProtect | 108 lines, `while (true)` + opaque `break` | 16 lines, `for (v3 = 0; v3 < 5; v3 += 1) { v2 += 1; }` |
| loop_ultra_vmp | VMProtect "ultra" | 111 lines, `while (true)` + opaque `break` | 16 lines, `for (v6 = 0; v6 < 5; v6 += 1) { v5 += 1; }` |
| newstar_backdoor_vmp (real malware, 32-bit) | VMProtect | 46 lines, ~900-char condition, `sockaddr` and `STARTUPINFO` initialisation missing | `sa` and `si` fields assigned as in the source (`v12 = 2; v13 = htons(1234); … v2 = 68; v5 = 257; …`), `if (!strcmp(…))` |
| smt_no_solve_vmp | VMProtect | 133 lines; the hash loop is ~60 statements of NOR gates and flag words, its test reads an uninitialised slot | 26 lines, `for (; v4; v4 /= 10) { v5 = v3 * 32 + v3; v3 = v5 + v4 % 10; v3 ^= v3 >> 3; }` |
| smt_no_solve_themida | Themida | 40 lines; the loop test and the final comparison are flag-helper expressions, the hash goes through a global | 20 lines, `for (; v2; v2 /= 10) { v0 = v1 * 32 + v1 + v2 % 10; v1 = v0 ^ v0 >> 3; }`, `if (v1 != 226292709949525)` |
| newstar_infect_vmp (real malware, 32-bit) | VMProtect | 82 lines, two ~600-char conditions, flag words re-assembled around every call | 25 lines, `if (v12 == -1) { …; return 1; }`, `while (true) { CopyFileW(…); v14 = FindNextFileW(v0, &v7); if (!v14) break; … } return 0;` |
| newstar_infect_ultra_vmp (real malware, 32-bit) | VMProtect "ultra" | 81 lines, as above | the same 25 lines as the non-ultra build |
| hunatcha_vmp (real malware, 32-bit) | VMProtect | 104 lines, `while (true)` + two opaque conditions | 36 lines, `for (v1 = 0; table[v1]; v1 += 1) { …; if (v7) {…} }` |
| newstar_backdoor_themida (real malware, 32-bit) | Themida | 72 lines, the password test is a flag-helper expression, strings are bare addresses, every local is reached through a global of the VM | 70 lines, the VMProtect build's program: `v15 = 2; v16 = htons(1234); v17 = htonl(0); bind(v21, &v15, 16); … v27 = strcmp(&v18, "123"); if (!v27) { send(…, "Hai there! =)", 13, …); v5 = 68; … CreateProcessA(…, "cmd", …, &v5, &v4); } else { send(…, "Invalid Password", 16, …); closesocket(…); }`, no global left |
| newstar_infect_themida (real malware, 32-bit) | Themida | 35 lines, both conditions flag-helper expressions, `v8 = security_check_cookie(…); return v8;` | 25 lines, `if (v5 == -1) return 1;`, `v0 = v5; … while (true) { CopyFileW(…); v6 = FindNextFileW(v0, &v1); if (!v6) break; … } return 0;`, no global left |
| hunatcha_themida (real malware, 32-bit) | Themida | 38 lines, loop test and `if` are flag-helper expressions, strings are bare addresses | 32 lines, `for (v2 = 0; table[v2]; v2 += 1) { …; if (v6) {…} }`, `strcat(&v1, "\\updater.exe")` |

Each matches the original source (`if (input == 5) … else …`,
`for (i = 0; i < 5; i++) k = k + 1;`). `loop_vmp` in full:

```c
    v2 = 0;
    for (v3 = 0; v3 < 5; v3 += 1)
    {
        v2 += 1;
    }
    printf(&g_14001ad08, v2);
```

`hunatcha_vmp` is the `InfectDrives()` routine of a worm, protected with
VMProtect. Its source is

```c
for (i = 0; Inf_Drives[i]; i++) {
    memset(NewFile, 0, sizeof(NewFile)); memset(Autorun, 0, sizeof(Autorun)); memset(InfFile, 0, sizeof(InfFile));
    strcpy(NewFile, Inf_Drives[i]);      strcpy(Autorun, Inf_Drives[i]);
    strcat(NewFile, "\\allow.exe");    strcat(Autorun, "\\autorun.inf");
    if (CopyFile(IFile, NewFile, FALSE)) {
        sprintf(InfFile, "[autorun]…");
        SetFileAttributes(NewFile, …);   SetFileAttributes(Autorun, …);
    }
}
```

and the fork's output for the virtualized binary is

```c
    for (v1 = 0; *((int *)((char *)&g_405000 + 0x4 * v1)); v1 += 1)
    {
        memset(&v5, NULL, 0x100);
        memset(&v4, NULL, 0x100);
        memset(&v2, NULL, 0x100);
        strcpy(&v5, *((int *)((char *)&g_405000 + 0x4 * v1)));
        strcpy(&v4, *((int *)((char *)&g_405000 + 0x4 * v1)));
        strcat(&v5, &g_403434);
        strcat(&v4, &g_403440);
        v7 = CopyFileA(&v3, &v5, 0);
        if (v7)
        {
            sprintf(&v2, &g_403450);
            SetFileAttributesA(&v5, 8194);
            SetFileAttributesA(&v4, 8194);
        }
    }
```

Everything here is sound by construction: a pass rewrites only what it can
prove equivalent and otherwise leaves the code alone. Binary-free tests live in
`pushan/angr/tests/` (run them with `tools/dev.sh test`).

## Numbers

`tools/results_table.sh` compares every reference output this fork has
regenerated with upstream's (lines of pseudocode, and lines that still contain
a VEX flag-helper call):

| sample | lines upstream | lines now | flag-helper lines upstream | flag-helper lines now |
| --- | ---: | ---: | ---: | ---: |
| blaster_vmp | 223 | 88 | 19 | 0 |
| cairuh_vmp | 421 | 165 | 28 | 3 |
| hunatcha_themida | 38 | 32 | 2 | 0 |
| huffman_vmp | 440 | 126 | 18 | 0 |
| hunatcha_vmp | 104 | 32 | 3 | 0 |
| just_if_dolphin_themida | 16 | 11 | 1 | 0 |
| just_if_themida | 19 | 11 | 1 | 0 |
| just_if_tiger_themida | 16 | 11 | 1 | 0 |
| just_if_ultra_vmp | 169 | 16 | 5 | 1 |
| just_if_vmp | 20 | 16 | 2 | 1 |
| loop_themida | 15 | 13 | 1 | 0 |
| loop_ultra_vmp | 111 | 14 | 4 | 0 |
| loop_vmp | 108 | 14 | 4 | 0 |
| netsky1_ultra_vmp | 267 | 153 | 9 | 3 |
| netsky1_vmp | 222 | 97 | 8 | 0 |
| newstar_backdoor_themida | 72 | 70 | 1 | 0 |
| newstar_backdoor_ultra_vmp | 48 | 65 | 1 | 0 |
| newstar_backdoor_vmp | 46 | 63 | 1 | 0 |
| newstar_infect_themida | 35 | 25 | 2 | 0 |
| newstar_infect_ultra_vmp | 81 | 25 | 7 | 0 |
| newstar_infect_vmp | 82 | 25 | 7 | 0 |
| sample_vm_x-mas-ctf | 87 | 70 | 0 | 0 |
| simple_vm_RCTF2018 | 112 | 114 | 0 | 0 |
| smt_no_solve_themida | 40 | 20 | 2 | 0 |
| smt_no_solve_ultra_vmp | 144 | 21 | 4 | 0 |
| smt_no_solve_vmp | 133 | 21 | 4 | 0 |
| uoftctf_2025-highlyoptimized | 166 | 164 | 0 | 0 |

`newstar_backdoor_vmp` is longer than upstream's because it now contains the
twelve assignments that initialise the `sockaddr` and `STARTUPINFO`
structures, which upstream's output had dropped. Two of the flag-helper lines
that remain are one store each in `just_if_vmp` and `just_if_ultra_vmp` (see
the frontier list). `cairuh_vmp` needs 3.3 GB and an hour; its three are
flags the VM saves and restores around the native calls it leaves the VM
for (`rand`, `strcat`), stored into the context it rebuilds on the way back
in, where part of that context is not recognised as dead yet. `huffman_vmp`
(37 minutes, 2.0 GB) is the tree builder as written — `memcpy`/`memset` of
the two tables, the loop that puts every used symbol on the heap,
`while (h->n > 1) { a = _heap_remove(h); b = _heap_remove(h); freq[n] =
freq[a] + freq[b]; … }` — with the address arithmetic of its last third still
spelled out step by step. The byte comparisons of `cairuh_vmp`
read as in the source,

```c
            if (v17)
            {
                v39 = strlen(&v17);
                ...
                if (*((char *)(&v16 + v39)) == 47)
                {
                    v41 = strlen(&v17);
                    *((char *)(&v16 + v41)) = 92;
                }
                ...
                if (tmp_1087 != 92)
                {
                    ...
                    v46 = strcat(&v17, "\\");
```

for `if (kaza[0] == 0) return; if (kaza[strlen(kaza)-1] == '/')
kaza[strlen(kaza)-1] = '\\'; if (kaza[strlen(kaza)-1] != '\\') strcat(kaza,
"\\");`. Until the reaching-definitions fix below they compared with the
wrong constant or not at all.

`netsky1_vmp` (a process killer: enumerate processes, compare the module name,
terminate) is the first of the larger samples; all eight of its branch
conditions, which upstream printed as flag-helper expressions up to 4,000
characters long, are now `if (v13 >= v17)`, `if (!v36)`, `if (!(int)v2)` and
so on, its five `return` statements are five `return` statements again, and
the strings it passes around are strings (`LoadLibraryA("Psapi.dll")`,
`strcpy(&v23, "Unknown")`). It needs 68 minutes and more than 2.7 GB.

The larger samples used to need more memory than the 8 GB VM they were run in
here: with a 7 GB cap, `newstar_backdoor_ultra_vmp` was killed after 11 minutes
while the VM-aware CFG recovery had 3,200 blocks, `smt_no_solve_themida` and
`hunatcha_themida` were killed in the symbolizer after 73 and 141 minutes, and
`huffman_themida` was still in the symbolizer when its 3.5 hour limit ran out.
Most of that memory was one quadratic cache in claripy (see "Memory quadratic
in the length of the traced path" below). With it fixed,
`newstar_backdoor_ultra_vmp` runs through in 45 minutes with a peak of 3.7 GB,
and its output is the same program as the non-ultra build's.
`hunatcha_themida` (21,000 traced blocks) needed a second round of that, in
the symbolizer (see "The symbolizer remembered far more per node than it
reads"): it runs through in five and a half hours with a peak of 5.1 GB, and
its 32 lines are the routine as it was written, loop, condition and strings.
`newstar_infect_themida` takes 85 minutes and 3.0 GB, `newstar_backdoor_themida`
two hours and ten minutes and 4.8 GB, `smt_no_solve_themida` three hours and
twenty-five minutes and 3.9 GB. `netsky1_ultra_vmp` is the largest that runs
through here: an hour and 53 minutes with a peak of 6.7 GB, nearly all of it
reached a quarter of an hour in, during CFG recovery (with a 6.2 GB cap it was
killed in the first whole-CFG pass after it).
The three CTF
virtual machines in the table are not VMProtect or Themida at all — they are
hand-written interpreters, and what is decompiled is the bytecode program they
run.

## The pieces

All passes are in
`pushan/angr/angr/analyses/decompiler/peephole_optimizations/` and register
themselves through that package's `__init__.py`.

### 1. `vm_condition_evaluation.py` + `_block_eval.py` — block evaluator

The general mechanism, and the one that handles the loop samples.

A virtualized `i < 5` is not one expression. VMProtect computes `~(~i + 5)`,
captures the flags of both steps with `calculate_rflags_all`, merges the two
flag words with NOR gates, isolates SF and OF with more NOR gates, takes the
flags *of those*, combines the resulting ZF bits into an XOR, turns that bit
into an all-ones/all-zero mask, uses the mask to choose between two encrypted
handler addresses, decrypts the chosen one and compares it with a constant —
about sixty statements over overlapping, misaligned VM-stack slots.

`BlockEvaluator` executes the statements of the block in order over an abstract
domain in which every **bit** of every value is

* a known constant,
* a boolean function — a truth table — of at most four *atoms*, where an atom
  is an elementary comparison (`a == b`, `a <u b`, `a <s b`, `(a - b) <s 0`)
  over values still readable at the branch, or
* unknown.

Bitwise operations act per bit. Arithmetic, comparisons, rotates and loads from
read-only memory whose operands depend on only a few atoms are evaluated
exhaustively, once per truth assignment ("n-point evaluation") — which is how
the mask-select, the table lookup and the address decryption are followed
without any pattern for them. Flag helper calls introduce the atoms; a helper
whose operands are themselves known up to a few atoms (flags of flags) is
simply evaluated. Memory is modelled per byte at constant stack offsets, so
partially overlapping stores and reads at odd offsets work. An access through
a pointer whose value the block has fixed to a stack address is an access to
that slot (a VM duplicates the top of its stack by pushing the slot's address
and loading through it), and a read of part of a register the block assigned
as a whole (`al` after `ax = …`) sees the assigned bytes where registers are
laid out little-endian.

Truth tables are canonical, so the NOR/XOR plumbing cancels by itself: the
overflow flag is represented as `NEG ^ SLT`, hence `SF ^ OF` *is* the atom
`a <s b`, and `ZF | (SF ^ OF)` is recognized as `a <=s b` by matching the table
against a catalog of single comparisons on the assignments that can actually
occur (`a == b` excludes `a < b`, and so on; the feasible set is checked
exhaustively in the tests).

`VMConditionEvaluation` runs the evaluator on a block ending in a conditional
jump and replaces the condition when the result is smaller. A condition can
be short only because it names temporaries: `0x547bec == 0x539cb9 + t832` is
nine nodes as written and stands for the decryption of a handler address that
was picked by `c ? 0x575881 : 0x5757ef`. When the old condition (through the
temporaries and registers of the block) selects between two constants like
that, it is measured by what it computes instead, and a recovered condition
of up to 48 nodes that is at least four times smaller replaces it. The bounds
matter: without them a three-node jump in `blaster_vmp` was replaced, rounds
too early, by sixty-seven nodes of half-evaluated VM arithmetic, and the
five-node comparison a later round finds was lost. Once the condition
no longer reads the VM scratch slots, the decompiler's own dead-store
elimination removes the sixty statements.

**Snapshots.** The recovered comparison has to be evaluated at the jump, but
its operands were read earlier. Usually they are still there (a local, a
register the VM does not touch). When one is not — it was overwritten, or it
was read through a pointer and something has been stored since, which is
always the case in VM code — `VMConditionSnapshot` saves it: it inserts
`tN = <read>` in front of the statement that performed the read and compares
`tN`. The inserted expression is the very expression object the block evaluated
at that point, so the temporary holds exactly the value read, with no aliasing
assumption at all; whether `tN` is later folded back into `*p == 5` is then the
decompiler's ordinary propagation decision. This is what makes `if (*p == 5)`,
`while (s[i])` or `if (f() != 0)` recoverable when the VM clobbers the operand's
home before branching. At most four snapshots are taken per condition.

Soundness rules of the evaluator:

* A store through a pointer that is not known to be one stack slot, a guarded
  store, or a store with unexpected endianness discards everything known about
  memory. A call, a dirty statement, or an expression containing a call
  discards the whole state.
* An atom refers to registers, temporaries and stack slots as they were when
  read. Before an atom may appear in a recovered condition, each of them is
  checked not to have been written between that read and the branch.
* A value read through a pointer is taken to be changed by *any* later store
  (and is then snapshotted, see above). The one exception is the usual
  decompiler assumption for static data: a load whose address is an address
  inside the binary image plus an offset (`table[i]`, a global) is not
  considered overwritten by stores to constant offsets of the function's own
  stack frame, so `while (table[i] != 0)` needs no temporary. It is still
  invalidated by stores through pointers, guarded stores and calls.
* Anything not modelled evaluates to "unknown".

Two checks back this up (`tests/test_block_eval.py`): `concrete_flags` is
compared with angr's own implementation of the VEX helpers for every modelled
`cc_op` of both guests, and a differential fuzzer builds random blocks
(overlapping slots, copies, flag helpers, calls, pointer stores that really
alias the slots or the globals, reads and writes through pointers to slots,
parts of registers, guarded stores), runs them in a small concrete
interpreter from random states, and requires every recovered condition — with
and without snapshot statements inserted — to agree with the original. The last long run was 60,000 programs / 578,000 comparisons without a
mismatch (an earlier one caught a real bug in the snapshot code);
`BLOCK_EVAL_FUZZ_PROGRAMS` / `BLOCK_EVAL_FUZZ_SEED` control it.

### 2. `flag_condition_recovery.py` — `FlagConditionRecovery`

Expression-level recovery of a single flag bit extracted from
`amd64g_calculate_rflags_all` / `x86g_calculate_eflags_all`
(ZF→`a == b`, CF→`a <u b`, SF→sign, over LOGIC/SUB/ADD/INC/DEC, ADC/SBB with
zero carry-in, COPY), in three shapes:

* value form: `(E & (1<<k)) >> k`, `(E >> k) & 1`, `E & 1`
* boolean form: `Cmp[EQ|NE](E & (1<<k), 0)`  (Themida)
* signed-compare form: `Cmp[EQ|NE](SF-bit, OF-bit)` of one `SUB(a, b)`

Bit resolution walks And/Or/Xor/Not/Shl/Shr/Convert down to the helper call(s)
and drops terms a mask excludes. It also follows a read of a stack slot,
register or temporary back to its definition **inside the same block** (the
"ultra" VMProtect keeps the flags word in a VM slot and re-reads it for every
use), under the same safety conditions as above: nothing in between may
overwrite the slot or any input of the forwarded value, and calls, dirty
statements, guarded stores and stores through unknown pointers stop the search.
Unlike pass 1 this works on any expression, not just branch conditions.

### 3. `masked_select_to_ite.py`, `ite_hoist.py`

`(mask & A) | (~mask & B)` → `ITE(cond, A, B)` when `mask` is provably 0 or
all-ones; then the `ITE` is pulled up through Load / Convert / unary ops and
binary ops with a constant, and `ITE(c, 1, 0)` → `c`. This is the syntactic
route by which the single-expression `just_if_*` conditions collapse.

### 4. `eager_eval.py` (extended)

Constant folding for comparisons (signed-aware), `BitwiseNeg`, logical `Not`
and widening `Convert`; `Neg` fixed to be arithmetic negation (was bitwise
`~`); two `import ipdb; ipdb.set_trace()` statements that hang a headless run
removed.

### 5. `stack_temp_forwarding.py` — the VM's scratch slots

A devirtualised function keeps the virtual machine's scratch slots as ordinary
stack variables: `k = k + 1` comes out as `v0 = v2 + 1; v2 = v0;` and a loop
counter as `for (v3 = 0; v3 < 5; v3 = v1) { …; v1 = v3 + 1; }`. The
decompiler's own simplifications do not remove stores to memory they cannot
prove dead. This pass runs on the final AIL graph, where the whole function is
visible, and does four things:

* a value stored in a slot that has exactly one reader, an identical load
  later in the same block: the load is replaced by the stored expression and
  the store removed. "Exactly one reader" is decided in one of two ways. If
  the block overwrites the slot further down, only the reads up to (and in)
  the overwriting statement can see the value — a VM reuses one scratch slot
  for every intermediate result, `v5 = ~p; v5 = ~(c & v5); v5 = …`.
  Otherwise the value may leave the block, and the load has to be the only
  read of the slot *in the entire function*. Temporaries are forwarded the
  same way;
* the same where the read and the store differ in width: a read of the low
  part of what was stored (the stored expression is truncated), or a wider
  load immediately truncated back to the stored width (`v0 = x; v1 = 0; …
  (int)*(long long *)&v0`), or a wider load whose upper part was stored as
  zero just before — a VM widens a 32-bit value by pushing it and a zero and
  popping 64 bits, so `aiPID[i]` in `netsky1_vmp` read
  `v5 = v13; v6 = 0; … *((int *)&(&v22)[4 * *((long long *)&v5)])` and is now
  `*((int *)&(&v22)[4 * v13])`;
* "exactly one reader" does not count a read that its own block has already
  supplied: a load whose every byte was stored earlier in the same block
  cannot see another block's store. A VM uses the same few scratch slots in
  every block — `v1 = n - 35; if (v1) …` here, `v1 = c - table[i]; if (v1) …`
  there — and without this each of those stores has "two readers" and none is
  forwarded. (`sample_vm_x-mas-ctf` went from 80 lines to 70: `if (g_6027a0 !=
  35)`, `g_6027a1 = ~(152 + v3)`, and its `strlen` loop is one line.)
* a copy between two locations that already hold the same value. A VM saves
  the native registers into its context before a call and restores them
  afterwards; in a loop the chain of copies closes,
  `v13 = v0; …; v2 = v13; …; v0 = v2`, and `v0 = v2` assigns `v0` what it
  already holds. Which locations are equal is a forward available-copies
  analysis over the function: the state is a partition of private slots,
  registers and temporaries; a plain copy moves its destination into the
  source's class, any other write makes the written location a class of its
  own, a call does that to every register that is not callee-saved, and where
  paths meet only what holds on all of them survives;
* storage whose value never reaches a statement with an effect: stores to
  private slots, assignments to temporaries, and assignments to the flag
  registers (direction, ID and AC flags, the flag thunk). This is a
  mark-and-sweep over the whole function, so values that only feed each other
  go too. A VM restores a saved flags word before every native call and saves
  it again afterwards, which leaves a chain like
  `v16 = (v0 >> 10 == 1 ? -1 : 1); … v3 = flags | v16 & 0x400 | …; v0 = v3`
  circling through every loop long after the condition those flags were
  computed for has been recovered. Liveness is flow-insensitive: a kept
  statement keeps every writer of what it reads, wherever that writer is.
  General-purpose registers are never touched.
  When the copy that goes is an assignment to a register, the reads behind it
  are reached by an earlier assignment of that register from then on — and
  variable recovery, which has already run, gave each assignment its own
  variable. The reads are handed the earlier assignment's variable; where no
  single earlier assignment can take them, the copy stays. (Without this the
  earlier assignment looked single-use, was folded into its other use, and
  `blaster_vmp` computed its loop counter from a variable nothing assigned:
  `v4 = v23 + 1`.)

A slot qualifies only if it is private to the function: a local, strictly
below every stack address that is used as a value anywhere in the function (an
escaped address can reach what is at or above it, not what is below), in a
function whose call sites are all resolved, so that whatever a callee takes
from the stack is visible in the call. At an unresolved call site a "dead"
store may be an outgoing stack argument, and the whole function is left
alone. The stored expression is moved down to its use only if nothing in
between can change what it reads: no store to a slot it loads, no call or
store through a pointer if it loads memory that is not private, no store to
an address-taken slot if it loads through a pointer, no call or assignment if
it reads a register. Statements are replaced, never mutated;
anything the pass does not model (guarded stores, unknown statement kinds)
makes it give up for the function. `decompiler.FORWARD_STACK_TEMPS = False`
turns it off.

`tests/test_stack_temp_forwarding.py` contains a differential fuzzer for it:
random three-block functions (stores to private and escaped slots, loads
through pointers, calls that read and write behind the pointers they are
given, register and temporary assignments) are executed by a small interpreter
before and after the pass, and everything observable from outside — call
arguments and the memory behind them, stores through pointers, branch
conditions, returned values, registers at the return — must be identical.
Planting any of nine bugs in the pass (ignoring an intervening write, moving
an expression past something that changes it, ignoring escapes, a wrong
overlap test, sweeping general-purpose registers, counting reads by object
identity, treating every register as callee-saved, taking the union where
paths meet, keeping a copy alive across a write to its source) makes it fail. It has also
earned its keep: it found that a load through a pointer was being moved past
a direct store to an address-taken slot the pointer could refer to. What it
missed at first is instructive too. The propagator re-uses expression objects,
so one `Load` object can stand in several statements; the pass told reads
apart by object identity, saw one reader where there were two, and dropped a
store in `smt_no_solve_vmp`. The fuzzer built a fresh object for every load
and could not see that. Reads are now counted per occurrence, and the fuzzer
hands out shared objects (and fails if the identity-based count is put back).

`loop_vmp` becomes

```c
    v2 = 0;
    for (v3 = 0; v3 < 5; v3 += 1)
    {
        v2 += 1;
    }
    printf(&g_14001ad08, v2);
```

### 6. `static_store_load_forwarding.py` — values through global memory

Themida keeps its VM context in the data section, so a block that needs the
address of a string computes it as

```
STORE(0x7ff75452ef16) = 0x7d67
printf(Load(0x7ff75452ef16) + 0x7ff7544f42a9)
```

and `k = k + 1; i = i + 1` in a loop body is

```
STORE(G) = k;  STORE(G) = Load(G) + 1;  k = Load(G);
STORE(G) = i;  STORE(G) = Load(G) + 1;  i = Load(G);
```

The propagator forwards values through registers and stack slots but not
through global memory, and the output read
`g_7ff75452ef16 = 32103; printf(g_7ff75452ef16 + sub_7ff7544f42a9);` and
`g = v1; g = g + 1; v1 = g; g = v0; g = g + 1;`. Inside one block only
straight-line order has to hold, and the rule uses exactly that:

* a load whose bytes were all written with constants earlier in the block
  reads those constants (tracked per byte, so partial reads and reads spanning
  two stores work, in either endianness);
* a load of exactly what an earlier store wrote reads the stored expression,
  as long as nothing the expression depends on — a register, a temporary, a
  stack slot, another static address — has been assigned in between;
* a store that a later store in the block overwrites completely, with nothing
  in between that could have read it, is dropped.

A call or an unknown statement forgets everything; a store through a pointer
forgets every known value and a load through a pointer counts as a read of
every pending store; stack stores cannot alias a static address. The last
store to an address in a block always stays: whether global memory is dead
at the end of the block is not a peephole's call. The rule has its own
differential fuzzer (random blocks in which calls read and scramble the
globals and pointers may point at them; ten planted bugs are each caught).

With the variadic `printf` fix below, `loop_themida` goes from an empty loop
body to

```c
    v1 = 0;
    for (v0 = 0; v0 < 5; v0 += 1)
    {
        v1 += 1;
    }
    printf(&g_7ff71d86cf20, v1);
```

### 7. `bitwise_canonicalization.py` — NOR networks

VMProtect's VM has one logic handler, NOR (some builds: NAND); every `&`,
`|`, `^` and `~` of the protected code becomes a network of it, in whatever
shape that build's compiler produced. Rules for individual shapes never end,
so this rule ignores the shape: it takes a maximal tree of
And/Or/Xor/BitwiseNeg nodes, treats whatever hangs below it as opaque inputs
(at most three distinct ones), and computes the tree's truth table over them
— bitwise operators act on each bit position independently, so the table of
one bit is the table of the word. If the table depends on at most two inputs,
the tree is replaced by the direct expression of that table (a constant, an
input, its complement, or one operator with at most one complement), provided
that takes fewer operators. `0` and all-ones are constants of the table; any
other constant is just an input. Three-input functions are left alone on
purpose: their shortest forms are less readable than what is there (a
multiplexer would become `b ^ (c & (a ^ b))`), and other rules match the
readable ones. An input containing a call is never dropped or duplicated.

The rule runs with the other expression peepholes, and once more after the
scratch-slot forwarding of section 5, which is where a NOR-encoded expression
that the VM spread over several slots first becomes a single expression.

### 8. `equality_with_offset.py`, `vm_protect_sub_as_not.py` — compare with the value

A compare is a subtraction tested for zero, and that is how a condition looks
once its flags are resolved: `if ((int)v0 - 5)`, `if (!(handle + 1))`.
Equality is the one comparison for which moving a term to the other side is
exact modulo 2^n, so `x ± C == K` becomes `x == K ∓ C` and `x - y == 0`
becomes `x == y`; the ordered comparisons are left alone. Upstream's rule for
VMProtect's subtraction, `~(~a + b) = a - b`, missed the two other shapes the
same identity takes after an earlier rule has reordered the sum or turned
`+ 0xffffffff` into `- 1`: `~(b + ~a)` and `~(~a - b) = a + b`. Together they
turn the `INVALID_HANDLE_VALUE` test of `newstar_infect_vmp` from
`~(~h - 1) == 0` into `h == 0xffffffff`.

### 9. `divmod_of_zero_extended.py` — `/` and `%`

x86 divides a double-width dividend and VEX models that faithfully, so
`n / 10` and `n % 10` both come out of one `DivModU128to64(0:n, 10)`, quotient
in the low half and remainder in the high half; the pseudocode read
`(0 CONCAT v4) /m 10` and `(0 CONCAT v4) /m 10 >> 64`. With a zero high half
the double width never matters, and the two halves are the ordinary
single-width `n / 10` and `n % 10`. Only the unsigned form with a provably
zero high half is rewritten.

Compiled code often wants fewer bits than the division has:
`cProcesses = iCbneeded / sizeof(DWORD)` in `netsky1_vmp` is a 64-bit `div` on
zero-extended 32-bit operands whose result is truncated again, printed as
`(0 CONCAT *((int *)&v16)) /m 4`. When the dividend is the zero extension of
an M-bit value and the divisor fits in M bits, so do quotient and remainder,
and the whole thing is the M-bit operation.

### 10. `rep_string_loops.py` — `rep movs` / `rep stos`

VEX lifts a `rep`-prefixed string instruction to a block that jumps to itself:
`if (rcx == 0) goto next; rcx -= 1; *rdi = *rsi; rdi += 1; rsi += 1`. Compilers
use them to initialise local arrays — `char szToTermUpper[MAX_PATH] =
"NOTEPAD.EXE";` in `netsky1_vmp` is one `rep movsb` for the string and one
`rep stosb` for the zeroes behind it. The loop form does not survive the
decompiler: the store goes through a register, the array is only ever read by
the callee it is handed to, dead-store removal deletes the store, and the
output (upstream's reference too) had

```c
for (v26 = 11; v26; v26 -= 1);
for (v27 = 247; v27; v27 -= 1);
...
v37 = strcmp(v36, &v24);          /* v24 is never written */
```

The clinic now rewrites such a block, right after call sites are made, into
`memcpy(rdi, rsi, rcx * size)` or `memset(rdi, value, rcx * size)` followed by
the final values of the three registers. As a call the instruction keeps its
meaning by construction: the destination is an argument, so the array counts
as handed out, and the stores that initialise the rest of it are kept by the
rule described under "dead-store removal" below. Only the forward direction is
matched, `rep stos` of wider elements only for a repeated byte, and a block
containing anything else is left alone. The test runs every conversion and its
loop on a small machine and compares memory and registers; fourteen planted
bugs in the matcher are all caught (a fifteenth is an equivalent mutant).

The front end hands the first iteration over already executed — a plain store
in front of a loop that does the rest — so the array initialisation arrived as
`v24 = 78; memcpy(&v25, &g_14000e311, 11); v26 = 0; memset(&v27, 0, 247);`.
Just before variables are recovered, when the arguments have become
constants, a constant store that directly precedes such a call, writes the
element right below its destination, and writes what the call would have
written there (the fill byte; for a copy, the bytes right below the source in
a read-only part of the image) is put back into the call:

```c
memcpy(&v24, "NOTEPAD.EXE", 12);
memset(&v25, 0, 248);
```

### 11. `string_literals.py` — strings without a CFG

The code generator prints a pointer as a string literal when the CFG has
classified the bytes it points to. A devirtualised function is decompiled
without one — there is no recovered program around it — so every string in
every sample came out as the address of an anonymous global:
`printf(&g_7ff73d609310); scanf(&g_7ff73d609324, &v4);`. `string_at` reads the
loaded image instead and accepts NUL-terminated printable ASCII and UTF-16LE
(the `W` half of the Windows API). It is deliberately hard to please, because a
wrong literal is worse than an address: the bytes must be data the program
cannot write (a non-writable section; a raw memory dump has no sections and is
accepted on content alone), and unless the callee's prototype says `char *`
there must be at least four characters — in a 32-bit image based at 0x400000
every pointer in a table is three printable bytes and a NUL.

### 12. `return_duplication.py` — a `return` where the source has one

Compilers emit one epilogue and jump to it from every `return`; in the AIL
graph that is one block `return eax` with a predecessor per `return`
statement, each ending in `eax = <value>; goto <return block>`. Structured as
it stands, everything has to be funnelled to that block, which gives the
deepest nesting possible. `netsky1_vmp` was six levels deep:

```c
if (!v29) { v39 = -1; }
else {
    ...
    if (!v18 || !v19) { FreeLibrary(v15); v39 = -1; }
    else {
        ...
                while (true) {
                    if (v13 >= v17) { FreeLibrary(v15); v39 = 0; break; }
                    else { ... }
                }
    }
}
return v39;
```

The decompiler has a pass for this (`EagerReturnsSimplifier`), but it works on
the fresh AIL graph, where the return block of a devirtualised function is
still the VM's whole exit sequence, and it does not run for functions without
recorded end points — which a function assembled from a VM trace does not
have. This pass runs on the final graph instead: a block that is nothing but a
`return` is copied into each of its predecessors, and where the statement in
front assigns the very register that is returned the two become
`return <value>`. The same function is now flat, as in the source:

```c
v27 = LoadLibraryA("Psapi.dll");
v15 = v27;
if (!v27)
    return -1;
...
if (!(v18 && v19))
{
    FreeLibrary(v15);
    return -1;
}
```

### 13. `stack_cookie.py` — the `/GS` check

MSVC stores `__security_cookie ^ <frame address>` in the frame on entry and
passes it to `__security_check_cookie` in front of every `ret`; the check
preserves all registers, so the function's return value is already in `eax`
when it is called. The decompiler's own pass for this looks for the load of
the cookie in the first block and a fixed statement sequence in front of the
call; in a devirtualised function the VM executed that half, the pass finds
nothing, and the check stayed in the output as a call that seems to *produce*
the return value:

```c
v10 = 3141592654 ^ &v6;
...
v15 = security_check_cookie(3141592654);
return v15;
```

The call itself is never virtualised, so it is simply deleted. The value `eax`
had before it reaches the `return` by the ordinary route, and the store of the
cookie, which nothing reads any more, is removed as dead.

That was not enough for `return 0;`. The `xor eax, eax` sits *in front of* the
check, and to everything that looked at the call the check was an ordinary
function that returns something in `eax`, so the zero was dead twice over:

* in the VM front end, whose reaching definitions let every call redefine the
  caller-saved registers (`analyses/reaching_definitions/function_handler.py`)
  — its dead-assignment elimination removed the `PUT(eax)`. A callee hooked
  under the name of the check changes no register now;
* in the decompiler, where a call statement fresh from the lifter says
  `ret: eax` until call sites are made, and the first function-level
  simplification runs before that. The check is deleted before anything is
  simplified, and since the callee is only an address at that point, a check
  the sample has hooked is recognised by the name its hook is displayed
  under.

With the zero gone the function returned whatever `eax` held before:
`newstar_infect_vmp` ended in `return v1;`, the result of the last
`FindNextFileW` (which happens to be 0 there), and `newstar_infect_themida` in
the scratch value of the last VM handler. Both end in `return 0;` now, as the
source does.

Early exits out of loops are a different matter. `blaster_vmp` leaves two of
its loops with `if (sock == -1) goto LABEL;`, `LABEL: return;` being the end of
the function. Giving those jumps their own return block before structuring was
tried and made things worse: the structurer took one of the new blocks for the
loop's successor and nested the rest of the function — the next two loops —
inside the first. They are replaced after structuring instead: a `goto` whose
label stands in front of nothing but a `return` becomes that `return`, and the
label goes when nothing jumps to it any more.

### 14. `static_slot_promotion.py` — the VM's registers as locals

Themida keeps the registers of its VM at fixed addresses in its own section.
What the program holds in a register across a call or around a loop therefore
travels through global memory, and nothing in the decompiler carries a value
through global memory from one block to the next (rule 6 above works inside a
block). `newstar_infect_themida` kept its search handle that way:

```c
    v4 = FindFirstFileW(L"*.exe", &v0);
    g_5851ea = v4;
    ...
        v5 = FindNextFileW(g_5851ea, &v0);
```

The VMProtect build of the same program has no such global, because
VMProtect's context is on the stack. So the slots are moved to the stack,
below everything the function has there and 16 bytes apart, and from then on
they are private stack temporaries like VMProtect's to every later pass. A
slot is moved only if the function, taken alone, could not tell:

* the sample says that the function's stores to static addresses are its own
  business (`allow_global_dead_ass_elim`, the same switch that already lets
  such stores be deleted when nothing reads them);
* every access that touches the slot is a plain load or store of exactly that
  address and size;
* its address is not used as a value anywhere;
* on every path from the entry it is written before it is read. A slot that is
  read first holds something from before the call — a real global (the drive
  table of `hunatcha_themida` stays `g_404000`), or context the function did
  not set up;
* it is not only ever set to 0 or 1: that is the flag the front end makes
  when it splits a branch the VM takes twice, and upstream's
  `remove_redundant_conditional_check` folds it back while it is at its static
  address.

The addresses of the slots are also operands of Themida's junk arithmetic
(`… & 0xeb8e7d) & 0xeb8eb0) + …`), which counts as "used as a value" until the
junk is gone, so the pass runs at the start of every function-level
simplification after call sites are made; in `newstar_infect_themida` 19
slots go on the first round and the handle's slot six rounds later. The
output is then the VMProtect build's, `v0 = v5; … FindNextFileW(v0, &v1)`, with
no `extern` left. The 22 samples without such slots replay unchanged.

The tests run random functions before and after the pass, with different
random contents in static memory and on the stack, and compare what every
call is given; each of the rules above, removed in turn, is caught.

## Fixes to upstream behaviour found on the way

* **Propagator inlined loads past the store that overwrites them**
  (`analyses/propagator/stack_load_staleness.py`, `engine_ail.py`). Early in
  the pipeline a VM stack pointer is still an ordinary register, so in

  ```
  t343 = ~Load(r10 + 0x8c) & ~Load(r10 + 0x90)
  STORE(r10 + 0x90) = …
  flags = rflags(LOGICL, t343)
  ```

  the existing staleness check — which only understands addresses already
  resolved to stack offsets — saw no stack load and no stack store, and `t343`
  was inlined into the third statement, where `Load(r10 + 0x90)` reads the new
  value. The decompiled flag operand in `*_ultra_vmp` was therefore wrong
  (`(x - 5) | ~(x - 5)`, i.e. always -1). The check now also compares
  base-relative loads with stores through the same base, with stores to
  resolved stack addresses when the propagator knows the base's stack offset,
  and treats a base it cannot place as possibly overlapping (the temporary just
  survives until a later pass that can tell). It also looks inside flag-helper
  calls and `ITE`s when collecting loads.
* **Every block was assumed to start at `stack_base+0`**
  (`analyses/decompiler/block_entry_sp.py`, `clinic.py`). Block-level
  simplification propagates each block on its own from an initial state whose
  stack pointer is `stack_base+0`, and relies on the stack pointer tracker to
  correct that for every block but the first. In a VMProtect "ultra" function
  the tracker gives up at the first VM exit, where the native stack pointer is
  reloaded from the VM context as `~((~sp | ~sp) + 0x38)`; from then on it
  knows nothing, and each later block was silently simplified as if it began
  at the function's entry stack pointer. The blocks then disagreed about where
  the frame is: `scanf("%d", &x)` got `&x = stack_base-0x18`, the comparison in
  the next block read `stack_base+0x20`, and VM-private pushes landed on top
  of real locals, which is where the 150 lines of "VM-exit junk" in
  `just_if_ultra_vmp` came from. A function-level propagation does carry the
  stack pointer (and the stack slots it is reloaded from) across blocks, as an
  unfolded expression over `stack_base`. That expression is now folded by
  evaluating it for several concrete stack bases (accepted only if the distance
  to the base is the same for all of them) and handed to the block-level
  propagation as its initial stack pointer. It applies only to blocks the
  tracker cannot resolve, and only when all predecessors agree; otherwise
  nothing changes. `just_if_ultra_vmp` goes from 170 lines to the same 12 as
  the non-ultra build.
* **Format functions of the Windows C runtime were not variadic**
  (`procedures/definitions/msvcr.py`, `analyses/decompiler/callsite_maker.py`).
  The `msvcr*.dll` definitions take their prototypes from the stub procedures,
  which know the fixed arguments only: `printf`, `scanf` and `sprintf` were
  `(char*) -> char*`. A sample that hooks `printf` through `msvcr100.dll` (most
  of the Themida ones do) therefore had no formatted arguments at the call,
  and everything that computed them was removed as dead, by the pipeline's own
  dead-assignment elimination and again by the decompiler. `loop_themida`
  printed `printf("%d")` with an empty loop body, upstream and here: the
  `k = k + 1` of the source was gone. The runtime's format functions now use
  the C library's variadic declarations, and the call-site maker does the same
  for a printf- or scanf-like callee whose prototype (for instance one stored
  in an older dump) is not variadic.
* **The AIL propagator had no handler for `LogicalOr`**
  (`analyses/propagator/engine_ail.py`). It has one for `LogicalAnd`; an
  expression containing `a || b` evaluated to `None`, and the handler of
  whatever enclosed it — here a `Convert` — dereferenced that.
  `newstar_infect_vmp` died there with an `AttributeError` as soon as the
  condition passes produced `(x == 0) || (y == 0)` inside an assignment.
* **Narrowing a comparison through a sign extension kept the wide constant**
  (`peephole_optimizations/remove_redundant_conversions.py`).
  `Conv(32->s64, x) == 0xfffffffffffb1458` was rewritten to `x == C` with `C` a
  32-bit constant still holding the 64-bit value, which nothing equals, so the
  branch became `if (0)`. The constant is now truncated to the narrow width.
  The equality rule of section 8 exposed it by moving a (larger) table base
  across a comparison in `just_if_vmp`; the replay sweep caught it.
* **A variable passed to a call by address had no definition at the call**
  (`analyses/propagator/engine_ail.py`). `smt_no_solve_vmp` is
  `scanf("%llu", &n); while (n != 0) { …; t = n / 10; n = t; }`. On the path
  from `scanf` the propagator's state had no `n` at all; at the loop header it
  met the back edge's `n == t`, the merge kept that for both paths, and the
  loop test became `t != 0`, where `t` is an uninitialised VM scratch slot the
  first time round. Upstream's reference output for the sample has exactly
  that test. A call now gives every stack variable whose address it receives
  an explicit unknown value.
* **Dead-store removal deleted the fields of structs passed by address**
  (`analyses/decompiler/ail_simplifier.py`). A stack store with no use *in the
  function* was removed, and reaching definitions do not see what a callee
  reads through a pointer. In `newstar_backdoor_vmp` the source's
  `sa.sin_family = AF_INET; sa.sin_port = htons(1234); sa.sin_addr.s_addr =
  htonl(INADDR_ANY); bind(s, &sa, 16);` came out as
  `htons(1234); htonl(0); bind(v7, &v3, 16);`, and the nine assignments that
  fill the `STARTUPINFO` for `CreateProcessA` were gone as well. (An existing
  guard only protected the exact address that escapes, not the rest of the
  object.) How far an object extends is not known, but it ends before the next
  address that is handed out, so stores lying between two stack addresses that
  leave the function — as call arguments, through a pointer or static address,
  or as the return value — are now kept. Two wider rules were tried and made
  the output worse: counting addresses the VM merely parks in its own context
  made its scratch slots untouchable, and protecting everything above the
  lowest escaped address kept the flag words the VM pushes onto the frame's
  overhead area while the frame is set up and torn down (`hunatcha_vmp` went
  from 36 lines to 135). That leaves the highest object handed out without an
  end. Of that one, the run of fields the function stores right above its
  address and does not read back is protected: in `blaster_vmp` the
  `sockaddr` for `connect(s, &sa, 16)` is the highest object passed to a
  call. The run ends at the next object the function indexes into (the socket
  array of that sample, used as `*(&v18 + 4 * i)` but never passed, starts 16
  bytes above `sa`), at the first slot the function reads directly, and after
  64 bytes without a store (a struct has fields nobody sets; `STARTUPINFO`
  has 44 such bytes between `cb` and `dwFlags`). The first version of this
  took the object to reach all the way to the next indexed address, and
  `huffman_vmp`, the first sample to put that to the test, came out at 1,682
  lines: its highest object handed out is an array at -1032, the next indexed
  address is at -56, and from -256 up lies the scratch area of the VM, 592
  stores that all had to stay. Found by bisecting the fork's own commits on
  that sample's dump; before the commit the dump gave 125 lines, with the
  rule as it is now 126 (upstream: 440).
  One thing that looked like an address leaving was not one: Themida saves
  the flags in its context, at a static address, and the flags of
  `add esp, 8` are computed from the stack pointer. Counted as a stack
  address stored outside the frame, that one word put every scratch slot of
  `hunatcha_themida` under protection, and the output was 267 lines of flag
  words assigned to two slots nobody reads. A flag word or the outcome of a
  comparison says something about its operands but is none of them; with
  that, the same run gives 32 lines. Themida also saves the stack pointer
  itself there, at every turn, and the first run of `newstar_infect_themida`
  printed 1,792 lines for it. Whether a static address is the program's or
  the VM's cannot be told from the address (these dumps are loaded as one
  blob), but the sample says so: with `allow_global_dead_ass_elim` the
  function's stores to static addresses are its own business — they are
  deleted when nothing in the function reads them — and then a stack address
  stored at one has not left either. (171 lines with that; what is left of
  that sample is not this rule's.) The same rule lets two copies through a VM
  slot go in `blaster_vmp` (`v7 = v24; ioctlsocket(v7, …)` is
  `ioctlsocket(v24, …)`) and one in `newstar_infect_vmp`.
* **Adjacent conversions were folded even when they are a mask**
  (`peephole_optimizations/remove_cascading_conversions.py`). Every
  `Conv(b->c, Conv(a->b, x))` became `x` (if `a == c`) or `Conv(a->c, x)`.
  That is right when the inner conversion widens, but a truncation followed by
  an extension keeps only the low bits: `(unsigned long long)(unsigned int)x`
  is `x & 0xffffffff`, and folding it to `x` silently drops the mask (or, for
  a signed outer conversion, the sign extension of the low part). Those pairs
  are now left alone, as is a sign extension followed by a zero extension;
  the test checks all 256 combinations of widths and signs against evaluation.
* **The same input gave different pseudocode from run to run.** Six replays
  of `smt_no_solve_vmp` produced four different outputs: `unsigned long v4` or
  `char v4`, `for (; v4; v4 /= 10)` or
  `for (; *((long long *)&v4); v4 = *((long long *)&v4) / 10)`, and so on.
  Four places took "the first" element of a set whose order follows memory
  addresses (the sets hash class objects):
  * the type solver (`analyses/typehoon/simple_solver.py`) popped its
    constraints from a set, and neither its closure nor the bounds computed
    from it are independent of the order; every iteration there is now in a
    fixed order;
  * a type variable equated with two constants kept whichever came last; the
    wider one now wins;
  * an expression that variable recovery offers several variables for was
    linked to an arbitrary one (`clinic.py`) — a slot read as 8 bytes whose
    address is also passed as `char *` has an 8-byte and a 1-byte variable;
    the variable of the size being accessed is now preferred;
  * among equally frequent candidate types the declared one was arbitrary
    (`structured_codegen/c.py`); ties go to the wider type, then to the name.

  Six replays are now byte-identical.
* **Arguments of `printf`/`scanf` were all `int`**
  (`analyses/decompiler/callsite_maker.py`). The number of variadic arguments
  is read from the format string, but each got the type `int`, and an argument
  expression is cut to the width of its type:
  `scanf("%llu", (unsigned int)&v4)` — a truncated pointer. A `scanf` argument
  is now a pointer, and for `printf` `%s`/`%p`/`%n` are pointers and the
  `ll`/`j`/`z`/`t`/`I64` modifiers make a 64-bit integer.
* **Memory quadratic in the length of the traced path**
  (`claripy/frontend_mixins/model_cache_mixin.py`). The front end keeps the
  symbolic state of every block it has traced, and every state owns a solver.
  A census of live objects while tracing `newstar_backdoor_ultra_vmp` (killed
  at 7 GB after 11 minutes, 3,200 blocks) showed where the memory was: twelve
  million weak references, a gigabyte, and another gigabyte of the sets that
  hold them, all reachable as `SimState -> solver -> WeakSet`. claripy keeps
  five caches of expressions whose solutions it has enumerated
  (`_eval_exhausted`, `_min_exhausted`, …) as `WeakSet`s, and copying a solver
  — which copying a state does — copied all five. They only grow along a
  path, so N states held N copies of up to N entries each. The sets now share
  structure: a copy freezes what has been gathered into a layer both go on
  using, each keeps its later additions to itself, and layers are merged so
  that there are logarithmically many. A path of 3,000 states adding two
  entries each holds 36,000 references instead of nine million
  (`tests/test_claripy_shared_weak_sets.py`, which also checks the replacement
  against plain sets under random operations).
* **Replacing an expression in a `return` overwrote the other return values**
  (`ailment/statement.py`). `Return.replace` appended the expression being
  *searched for* in place of every return value that did not contain it. Found
  by the forwarding fuzzer, whose functions return two values.
* **Every function kept every block it had ever lifted**
  (`knowledge_plugins/functions/function.py`). The Themida samples are memory
  dumps, and their scripts begin with a whole-image `CFGFast`, which finds a
  hundred thousand "functions" in a 3.7 MB dump (most of them data). A census
  of live objects showed 340,000 capstone instructions alive: each `Function`
  caches the `Block` objects it hands out, a `Block` keeps its disassembly,
  and nothing ever emptied those caches. `just_if_themida` — one `if` — was
  killed at 3 GB after six minutes, before the VM analysis had started. The
  caches are bounded in total now (the least recently used blocks go). The
  sample runs through in 27 minutes with a peak of 2.8 GB, `loop_themida` in 17
  minutes with 2.0 GB.
* **The symbolizer remembered far more per node than it reads**
  (`analyses/symbolizer/symbolizer.py`). The pass that decides which values
  are constant runs the recovered graph three times, and on a large VM the
  third run is where the memory went (`hunatcha_themida`, 21,000 nodes, was
  killed there at 7 GB). Two tables grew with every node:
  * *The input of every node.* To tell on a later visit whether a node's input
    changed, the pass kept the whole emulator state the node was entered with
    — solver, history, temporaries. It compares only memory and registers, and
    of those only two facts per byte: is the byte there, and is its value TOP.
    Each node now keeps that, as two bit sets per page; equal ones are shared,
    and the page a digest was taken of is marked shared so that the next
    write copies it instead of changing what the digest describes.
    `PUSHAN_SYMBOLIZER_CHECK_SNAPSHOTS=1` keeps the pages as well, decides
    every comparison the old way and reports any the digests would have
    decided differently; `tests/test_symbolizer_snapshots.py` does the same on
    random pairs of states (written to after the digest was taken, copied,
    with page-sized values), and fails when the digest drops the TOP bits,
    ignores page-sized values, or does not protect its page.
  * *The replacements.* What a node records per expression was a table of
    tables keyed by `CodeLocation`, and merely asking whether a statement had
    an entry created one: a `CodeLocation` and a dict for every statement of
    every node, most of them empty — 454,000 of them for the 1,630 nodes of
    `loop_themida`. It is one table per node keyed by (statement index,
    expression) with only what was recorded. The copy of all predecessors'
    tables that was made whenever two states met is gone too; it was never
    read.

  The output of `loop_vmp`, `loop_themida` and `just_if_vmp` is unchanged, and
  they need a little less of everything (`loop_themida` 928 s and 1.87 GB
  instead of 1,015 s and 1.99 GB). `hunatcha_themida` peaks at 5.1 GB and
  finishes; at the point where the last attempt was killed it holds 4.5 GB
  instead of 6.8.
* **Constant propagation asked z3 the same question again at every read**
  (`analyses/symbolizer/symbolizer.py`). For every value that depends on the
  stack pointer the last symbolizer run asks whether it simplifies to a
  constant, and it asks again each time the value is read — out of a
  temporary, a register, the stack. The answer depends on the expression
  alone, and each question is a round trip through z3: a stack sample of
  `hunatcha_themida` in that run had 79% of the time inside `Z3_simplify`.
  The answer is remembered per expression now (`loop_vmp`: 110,797 questions,
  105,117 of them answered from memory; `loop_themida` 35,586 of 42,158).
  `PUSHAN_SYMBOLIZER_CHECK_SIMPLIFY=1` asks z3 anyway and reports any answer
  that differs from the remembered one; there was none in either run.
* **A walk over the whole fast CFG for every traced block**
  (`analyses/cfg/cfg_vm_deobfuscation.py`). Where a script passes a `CFGFast`
  result, the VM-aware exploration looked up each block's size by walking all
  of its nodes — 120,000 for a Themida dump — once per block it ran. It is a
  table now. Every block was also lifted and disassembled a second time to
  look for instructions the script wants patched out, which 52 of the 54
  scripts do not ask for; that is skipped when the list is empty.
* **A wide read of a register wiped out a narrower write**
  (`analyses/reaching_definitions/engine_vex.py`). `movzx cx, byte ptr [edi]`
  writes cx; a junk `test ecx, 0x16ba758c` then reads ecx, of which only
  half has a definition in the block. The engine gave the *whole* register
  an external definition at that point, which replaced the one of cx, so the
  `not cl` that follows used the external definition and `PUT(cx)` was left
  without a use. The VM front end's dead-assignment elimination trusts the
  uses and removed it. In `cairuh_vmp` that is the operand of the handler
  that negates `kaza[strlen(kaza) - 1]` on the way to comparing it with
  `'/'`: the handler went on to negate what the previous handler had left in
  ecx, and the output compared the byte with a constant that has nothing to
  do with the program (`126 CONCAT 74 | ~x`). Only the bytes nobody has
  written get the external definition now (the AIL engine already did it
  that way). Found by recording the VEX of that one handler after every
  pass of a full run; `tests/test_rda_vex_registers.py` has the three
  instructions. `loop_vmp`, `just_if_vmp` and `loop_themida` come out
  unchanged. With the right values the comparison has a shape the condition
  recovery had not met — the VM holds the 16-bit slot in dx, adds to dl and
  stores dx — so the block evaluator now reads a register back from the
  pieces that were assigned (the differential fuzzer writes bytes and words
  of registers too, since).
* **Values that only feed one another were never removed**
  (`analyses/decompiler/ail_simplifier.py`). Dead-assignment removal deletes
  a definition without uses, and the next round what only that one used: a
  chain goes link by link, a ring never. Themida keeps a running value in its
  context and folds something into it after every handler —
  `g = g + junk; eax = g ^ junk; g = eax + junk; …` — and each of those has a
  use, the next one. Now a statement is needed if something that has to stay
  uses what it defines (a call, a jump, a return, a store that may not go),
  or if a needed statement does; the rest goes, rings included. In
  `newstar_infect_themida` the ring was most of the 171 lines, and it was held by
  one thread: the junk in `eax` reached the `return` (see `stack_cookie.py`
  above). With both, the sample is 26 lines.

  `smt_no_solve_themida` needed two more things of the same pass; its first
  complete run printed 317 lines around a three-line loop body.

  *Temporaries.* Function-level reaching definitions do not follow `t5 = …`
  assignments, so each of them was "a statement that has to stay" and kept
  whatever it read. They are candidates now; since what leaves the VM front
  end reads some temporaries blocks after they were assigned, every statement
  that reads a temporary counts as a reader of every assignment to it.

  *Branches.* Themida's handlers branch on the junk they compute, and the
  two arms compute more of it before they meet again:
  `if (g - 71 > 166) { junk -= a; } else { h = b; junk -= c; }`, thirteen
  times in that loop. A jump is something that cannot be removed, so the
  junk its condition reads was needed, and so was the ring behind it. A
  branch whose arms run straight into the same block again is now needed only
  if its arms differ in what is needed of them: if neither arm keeps anything,
  the head jumps to where they meet; if both keep the same statements, one arm
  stays. "The same" looks through a register that only carries a value from
  further up — the trace had put the program's `rax = [sp-32]` on both sides
  of one junk branch, once directly and once as `rax = r13` after
  `r13 = [sp-32]`. No loop and no exit is ever decided this way.

  What is left of such a branch is a head that jumps to the one block after
  it, and the two are joined (never past a block that ends in a call: call
  sites are made from the last statement of a block). The loop body of that
  sample was a chain of fourteen blocks, and a value stored in one block was
  not carried to its use in the next:
  `v0 = v1 * 32; v0 += v1; v0 += v2 % 10; v1 = v0; v0 >>= 3; v0 = v1 ^ v0; v1 = v0;`
  is `v0 = v1 * 32 + v1 + v2 % 10; v1 = v0 ^ v0 >> 3;` once it is one block.

  With these the simplifier also converges sooner: `smt_no_solve_ultra_vmp`
  is down to 125 statements after five rounds instead of 1,096.
* **The VM's own registers were deleted from under their readers**
  (`analyses/vm_deobfuscation/vm_deobfuscation.py`, the whole-CFG dead
  assignment removal; its comment calls the part about static memory "an
  unsafe simplification, assumes all constant addresses have been propagated
  correctly and completely"). On the way into its VM Themida pushes the
  registers and parks the address of that block in a context slot; handlers
  then read a native register as `[[slot] + 8]`. Which slot a handler reads is
  an operand it decrypts with a rolling key, `index = (operand ^ [key]) &
  0xffff`, address `context + index`, and until the key has been folded
  nobody knows the address. A load from an unknown address is no use of
  anything on record, so the store that fills the slot was a store without a
  use that a later VM entry overwrites, and was removed — in
  `newstar_backdoor_themida` 64 of 66 times, over twenty rounds, while the
  loads stayed and were resolved later. The decompiler then got loads of a
  slot nothing had written: `sa.sin_family = AF_INET` came out as
  `*((short *)(*((int *)(8 + g_eb8e85)) - 224)) = 2;`, the result of `htons`
  was not assigned, and the `STARTUPINFO` fields were
  `*((int *)(g_eb8ea1 - 696)) = 68;`. Found by recording the VEX of the
  storing instruction after every pass of a full run (`tools/watch_passes.py`,
  see "Working on it").

  A load whose address is "a static address plus something not known yet" is
  now looked for in every block, and a static store without a recorded use is
  kept while it is in memory where such a load runs: live on entry to the
  load's block, or made earlier in it, and within 64 KiB above the load's
  base. The pass runs again after the address has been folded, and then the
  store has its use or is really dead. With it the full run of that sample
  gives the VMProtect build's output, locals and all; `loop_themida` comes out
  unchanged, and the run times are the same (2 h 9 min and 15 min).
* **A dump whose prototypes could not be written could not be decompiled again**
  (`analyses/vm_deobfuscation/deobf_writer.py`). The dump stores every
  callee's prototype as a C declaration and checks that it parses back to the
  same shape. `SimTypePointer(SimTypeTop(label="heap_t*"))`, an opaque handle
  as `huffman_vmp` declares it, has no spelling in C, and "returns nothing"
  given as `None` did not compare equal to the parsed `void`; such prototypes
  were stored as null. Reloaded, the function had no prototype, its calling
  convention was analysed, and that lifts blocks which only exist in the dump.
  A pointer to "any type" is written as `void *` now and the two ways of
  saying `void` compare equal. (The reference of `huffman_vmp` comes from a
  replay of its dump with the four declarations filled in by hand; the
  pipeline prints the return type as `TOP *` where the replay has `void*`.)
* **A store through a pointer was deleted when nothing was seen to read it**
  (`analyses/decompiler/ail_simplifier.py`). `timeout.tv_sec = 0;
  timeout.tv_usec = 0; FD_SET(s, &writefds); select(0, NULL, &writefds, NULL,
  &timeout)` in `blaster_vmp`: the VM keeps the address of the struct in one
  of its slots and writes the fields through it, and hands `select` the
  address from another slot. Reaching definitions know where such a store
  lands but not that a callee reads it, and the rule that protects what lies
  behind an address given to a call cannot apply while the argument is still
  "the contents of a VM slot". So the fields were stores without a use, and
  went; one survived by accident, because a temporary nobody read counted as
  its reader. A store whose address is read from somewhere is now left alone
  until the address has been propagated into it — unless it resolved to static
  memory, which the sample has declared its own. The sample shows both
  `timeval` fields, the two stores of `FD_SET` and `sizeof_peer = 16` now.
* **A value read back from a slot that its own store had overwritten in part**
  (`analyses/propagator/stack_load_staleness.py`).
  `STORE(sp-82) = Load(sp-88)`, eight bytes each: VMProtect's VM stack moves
  in steps of two, so the store changes the top two bytes of the slot it
  read. The propagator went on to replace `Load(sp-82)` further down by
  `Load(sp-88)`. The staleness guard looked at the stores between the
  statement that read the slot and the use, not at that statement itself.
* **One C expression for all reads of a register**
  (`analyses/decompiler/structured_codegen/c.py`). The code generator caches
  the C node it made for an expression, and looked it up by equality. Two
  reads of `eax` are equal — same register, same width — whichever variable
  they are linked to, so every one of them was printed as the variable of the
  first: `v32 = K32EnumProcessModules(…); if ((unsigned int)v30)` in
  `netsky1_vmp`, three conditions on three calls' results all testing the
  first call. It only showed once the narrowing pass could turn
  `Conv(64->32, rax)` into `eax` there. The cache goes by the object now.
* **Loops with several exits lost their `break`s**
  (`analyses/decompiler/jump_targets.py`). The blocks of a devirtualised
  function get synthetic addresses (one native handler runs for many virtual
  instructions). The edges of the AIL graph are right and conditional jumps
  are rewritten, but a block that just continues elsewhere may still end in
  `Goto(<address of the original code>)`. The structurer turns the exits of a
  loop into `break` by searching the body for the jump *whose target is the
  loop successor*; it found none, dropped the edge, and the stale `goto` was
  later removed as redundant. `netsky1_vmp` (upstream's reference as well)
  read

  ```c
  while (true) {
      if (v13 >= v17) { FreeLibrary(v15); v32 = 0; }     /* falls through */
      else { ... v32 = -1; ... }
  }
  return v32;
  ```

  — a loop that can never end, where the source returns from five places. Jump
  targets are now made to agree with the edges before structuring, and all
  five exits end in `break`.
* **Structuring depended on graph insertion order**
  (`analyses/decompiler/decompiler.py`). networkx iterates nodes and edges in
  insertion order, and the simplification passes replace blocks in whatever
  order they happen to change. With *identical* final blocks, `just_if_vmp`
  came out as `if (c) A; else B;` or as `if (c) { A; goto L; } B; L:` depending
  on which successor of the branch had been re-inserted last. The graph is now
  rebuilt in address order before region identification, so the pseudocode is a
  function of the code alone. (For two Themida samples this swaps which arm is
  printed first: `if (v0 != 5) Wrong else Correct` instead of
  `if (v0 == 5) Correct else Wrong`.)
* **x86 `cc_op` numbering.** x86 has three widths per operation family, amd64
  four, so the same `cc_op` constant means different things to the two
  helpers. Decoding is now per helper. The larger samples are 32-bit, where
  `0xf` is `LOGICL`, not amd64's `SBBL`.
* **Bits the helper never sets.** `calculate_*flags_all` returns only
  O|S|Z|A|C|P (also for `COPY`); other bits are constant zero and are no longer
  turned into a predicate over the raw operand.

## Working on it

`tools/dev.sh` runs things in the `pushan-artifact` image with this checkout's
sources mounted over the installed angr, so no image rebuild is needed:

```
tools/dev.sh test                    # unit tests
tools/dev.sh replay loop_vmp         # decompile only, ~1 minute
tools/dev.sh run loop_vmp            # full pipeline (10–25 minutes for the small samples)
```

`dev.sh` also mounts the vendored claripy file that differs from the one
installed in the image (`claripy/frontend_mixins/model_cache_mixin.py`); a
rebuilt image picks it up by itself.

A full run spends nearly all its time recovering the control-flow graph and
writes the decompiler's input to `decompiled_dump.json.gz`;
`tools/replay_decompile.py` reloads that and runs only the decompiler. The
replay output is identical to the pipeline's: `loop_vmp`, `just_if_vmp`,
`smt_no_solve_vmp`, `just_if_themida` and `loop_themida`, run through the whole
pipeline again after their references had been produced by replay, came out
byte for byte the same. (The replay takes the binary and its `main_opts` from
the sample's `script.py`; when it cannot read them it loads the image at the
wrong base and the output is visibly wrong — bare addresses for strings,
unfolded opaque predicates.) The passes add no measurable time (62 s with, 62 s
without, on `loop_ultra_vmp`).

What a replay cannot show is a mistake of the front end, since the dump it
starts from already contains it. For that,

```
tools/dev.sh watch <sample> watch.txt <start-addrs> <end-addrs>
```

runs the whole pipeline and records the VEX of one stretch of instructions in
every node after every pass, writing down each pass after which it differs.
The pass that deletes or rewrites an instruction is then a matter of reading
down the file (`tools/watch_passes.py`).

## Known frontier

* One flag-word spill survives in `just_if_vmp` and `just_if_ultra_vmp`
  (`*((int *)&v0) = rflags(…)` just before `scanf(…, &v0)`): the VM really
  does write it into the slot that later holds the local, and the store cannot
  be proven dead because the address is passed to the call.
* Opaque predicates: the evaluator already detects conditions that are constant
  along the block; the pass currently leaves them alone.
* Parity and auxiliary-carry flags, shift/rotate/multiply `cc_op`s are not
  modelled (they evaluate to unknown).
* The structurer's sensitivity to successor order is worked around by fixing
  the order, not fixed: one orientation of a plain diamond still yields a
  `goto`.
* The upstream sources still contain about eighty live `ipdb.set_trace()`
  breakpoints on "unexpected" paths; headless, each of them aborts the run.
* The larger samples (`huffman`, `curl`, the Themida builds of the
  malware samples, …) have not been regenerated on this fork yet. With the two
  memory fixes the small Themida samples fit in 3 GB, but the larger ones
  still do not fit in 3–4 GB: what remains is the front end's working data.
  Every traced block is a CFG node with its own lifted VEX block — the same
  native handler is lifted once per virtual instruction that runs it —
  and a Themida handler is several hundred statements: `hunatcha_themida` had
  20,000 nodes and four million `Put` statements alive a third of the way in.
  The copies cannot simply be shared, because later passes rewrite statements
  in place. (`hunatcha_themida` itself fits since the symbolizer keeps less,
  but takes five and a half hours, three of them in the symbolizer's last
  run.) `hunatcha_ultra_vmp` needs time instead: three hours were not
  enough for its symbolizer.
* `netsky1_ultra_vmp` is the non-ultra build's program (153 lines against
  97) except for one stretch: the exit test of its first loop is still thirty
  lines of the VM's arithmetic in front of `OpenProcess`, two flag words among
  them. The operands sit in VM stack slots at odd offsets (`stack_base-4802`,
  four bytes) that overlap their neighbours, and nothing is carried through a
  slot that a neighbouring store may have changed in part.
* Copies of a value through a callee-saved register and a scratch slot that
  cross blocks (`v23 = v22; … v1 = v23;` in `newstar_backdoor_vmp`) are only
  removed when they close a cycle.
* EazFuscator (.NET IL virtualization) needs a different front end entirely.
