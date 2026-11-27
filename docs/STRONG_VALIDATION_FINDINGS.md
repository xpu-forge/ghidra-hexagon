# Strong validation findings — Hexagon SLEIGH vs llvm-objdump

This document records what the **strong** decode-validation test
(`tests/test_ghidra_decode_validation.py`) found when it diffed the actual
compiled Hexagon SLEIGH grammar (via `analyzeHeadless`) against the
llvm-objdump oracle, address-for-address, on the bundled corpus.

It is the Hexagon analogue of the ghidra-amdgpu strong-validation findings
doc.
The bugs below are **NOT** whitelisted green; the corresponding corpus objects
are marked `xfail(strict)` in the test so the suite stays green while the bugs
stay loudly visible. When the grammar is fixed, the strict xfails will flip to
XPASS and force the gate (`MATCH_GATE = 0.90`) to be re-enabled.

## Method

- Oracle: `llvm-objdump -d --triple=hexagon --mcpu=hexagonv68
  --mattr=+hvxv68,+hvx-length128b`.
- Ghidra: `analyzeHeadless ... -processor Hexagon:LE:32:V68` driving
  `scripts/DecodeDump.java`, which clears + force-disassembles every 4-byte
  slot and prints `DECODE <addr> <word> <text>` / `NODECODE <addr> <word>`.
- Normalisation: both sides reduced to a **user-syntax base mnemonic** by
  `_base()` — the operator owning the `(...)` operand list (`add`, `memw`,
  `vadd`, `cmp.eq`), or the leading control keyword (`jump`, `jumpr`, `call`,
  `callr`, `trap0`), or `transfer` for a plain `rD = rS` move. The same
  normaliser runs on both disassemblers; mismatches below are therefore real
  opcode-level disagreements, not spelling differences.
- These relocatable corpus ELFs load at Ghidra image base `0x10000`; offsets
  below are ELF section offsets (Ghidra address minus `0x10000`), matching
  llvm-objdump.

Run date: 2026-05-20, Ghidra 12.0.4, LLVM @ /opt/homebrew/opt/llvm.

**Re-verified 2026-09-20** against this branch's grammar with Ghidra 12.1.3 and
LLVM 22.1.7, by an independent route (`pypcode` loading the compiled `.sla`
directly, no `analyzeHeadless`): **10 of 73 corpus slots decode, 13.7%** —
identical to the original run, object for object (1 / 5 / 0 / 0 / 4). The
finding is not an artifact of the earlier toolchain and has not regressed or
improved.

## Headline result

The in-tree Hexagon grammar is, at this revision, effectively a **stub**.
Base-mnemonic agreement on shared addresses is **0% on every corpus object**.
Two distinct failure modes:

1. **NODECODE** — Ghidra produces *no* instruction at an address llvm-objdump
   decodes cleanly. This is the dominant mode (most slots in every file).
2. **MISDECODE** — the few slots Ghidra does decode are decoded to the *wrong*
   instruction (different opcode, not a naming style difference).

| corpus           | oracle instrs | Ghidra decoded | shared | NODECODE | MISDECODE | match rate |
|------------------|--------------:|---------------:|-------:|---------:|----------:|-----------:|
| m1_scalar_alu.o  | 14            | 1              | 1      | 13       | 1         | 0.0%       |
| m2_memory.o      | 12            | 0              | 0      | 12       | 0         | 0.0%       |
| m2_branches.o    | 15            | 5              | 5      | 10       | 5         | 0.0%       |
| m3_packets.o     | 13            | 0              | 0      | 13       | 0         | 0.0%       |
| m3c_hvx.o        | 19            | 4              | 4      | 15       | 4         | 0.0%       |

(`m2_memory.o` and `m3_packets.o` decode nothing at all, so the test takes the
`pytest.fail` "Ghidra decoded nothing" path — still an xfail.)

## MISDECODES (bytes are the 32-bit slot word, little-endian in the ELF, shown
big-endian-nibble to match llvm-objdump's word echo)

### m1_scalar_alu.o
- off `0x30` word `b004c0a3`: llvm `r3 = add(r4,#0x5)` (`add`), Ghidra
  `if (p1) r3=r4` (`transfer`). Wrong instruction class entirely — an
  add-immediate decoded as a predicated register transfer.

### m2_branches.o
- off `0x08` word `529fc000`: llvm `jumpr r31` (`jumpr`), Ghidra
  `jump 0x4f808` (`jump`). Register-indirect jump decoded as a PC-relative
  direct jump, and the computed target is bogus.
- off `0x20` word `f2004102`: llvm `p2 = cmp.eq(r0,r1)` (`cmp.eq`), Ghidra
  `Rd5=add(r0,#0x8)` (`add`). Predicate compare decoded as add-immediate;
  note the unresolved `Rd5` register placeholder.
- off `0x28` word `f2004102`: same as `0x20`.
- off `0x30` word `5400c000`: llvm `trap0(#0x0)` (`trap0`), Ghidra
  `if (p0) jump:nt 0x11830` (`jump`). System trap decoded as a predicated
  branch.
- off `0x34` word `529fc000`: llvm `jumpr r31` (`jumpr`), Ghidra `jump` —
  same `jumpr`→`jump` bug as `0x08`.

### m3c_hvx.o
- off `0x10` word `1c41c002`: llvm `v2.w = vadd(v0.w,v1.w)` (`vadd`), Ghidra
  `Vd5=vsplat(r1).b` (`vsplat`). HVX vector add decoded as a scalar-broadcast
  splat; `Vd5` register placeholder unresolved.
- off `0x20` word `1c21c0a6`: llvm `v6 = vand(v0,v1)` (`vand`), Ghidra
  `vmpyu` (`vmpyu`). Vector AND decoded as vector multiply.
- off `0x24` word `1c21c0c7`: llvm `v7 = vor(v0,v1)` (`vor`), Ghidra `vmpyu`.
- off `0x44` word `1c21c08c`: llvm `v12.h = vmpyi(v0.h,v1.h)` (`vmpyi`),
  Ghidra `vmpyu`. Wrong multiply variant (signed-lane `vmpyi` vs unsigned
  `vmpyu`).

## NODECODE offsets (objdump decodes, Ghidra does not)

- m1_scalar_alu.o: `0x0 0x4 0x8 0xc 0x10 0x14 0x18 0x1c 0x20 0x24 0x28 0x2c 0x34`
  (everything except the one misdecoded `0x30`).
- m2_memory.o: `0x0 0x4 0x8 0xc 0x10 0x14 0x18 0x1c 0x20 0x24 0x28 0x2c` (all).
- m2_branches.o: `0x0 0x4 0xc 0x10 0x14 0x18 0x1c 0x24 0x2c 0x38`.
- m3_packets.o: `0x0 0x4 0x8 0xc 0x10 0x14 0x18 0x1c 0x20 0x24 0x28 0x2c 0x30` (all).
- m3c_hvx.o: `0x0 0x4 0x8 0xc 0x14 0x18 0x1c 0x28 0x2c 0x30 0x34 0x38 0x3c 0x40 0x48`.

## Whitelisted equivalence classes

None. Every Ghidra-decoded slot in the corpus is a real misdecode; there is no
binutils-style alias to fold (the rvv `vl1r.v`/`vl1re8.v` and amdgpu
`s_subb_u32`/`s_subc_u32` situations have no analogue here yet). The `ALIAS`
set in the test is intentionally empty. Do **not** add misdecodes to it.

## What this means for the grammar

The packet-aware Hexagon SLEIGH (`data/languages/hexagon_*.sinc`) compiles
cleanly but does not yet correctly decode the M1/M2/M3 corpus. Both the
NODECODE coverage gaps and the MISDECODE opcode-table errors must be fixed
before the strong gate can be turned on. The weak test
(`test_llvm_objdump_validation.py`) passes throughout because it never invokes
Ghidra — which is exactly why this strong test was needed.
