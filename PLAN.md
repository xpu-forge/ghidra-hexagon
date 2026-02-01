# ghidra-hexagon implementation plan

## Status

Phase 5 M3 spike (packet-atomic write semantics) landed.
Current state:

- 5 language variants (V66/V68/V69/V73/V75) all compile cleanly under
  `sleigh -a data/languages` (`5 languages successfully compiled`).
- 7 topic .sinc files split out from the monolithic base
  (`hexagon_alu.sinc`, `hexagon_memory.sinc`, `hexagon_flow.sinc`,
  `hexagon_predicate.sinc`, `hexagon_misc.sinc`, `hexagon_hvx.sinc`,
  `hexagon_hmx.sinc`).
- **M1 complete**: 41 real scalar-ALU + memory + flow + predicate + misc
  constructors using the scaffold's `op_alu_form` / `op_alu_func`
  disambiguation. See `docs/opcodes.csv`. (commit `27eb0db`)
- **M2 complete**: scalar memory with immediate offsets, atomic load/
  store variants, unconditional + predicated jumps (including taken/not-
  taken hints and `.new` predicate forms), direct + indirect call. 18
  new constructors in `hexagon_memory.sinc` and `hexagon_flow.sinc`.
  (commit `d53b22e`)
- **M3b in progress** (Phase 6): pkt_write_reg/pkt_write_pred
  rolled out across all 5 topic .sinc files (alu, memory, flow, predicate,
  misc) in commits bed70f7..38ef859, plus a table-driven analyzer
  dispatch (`decodeShadowWriteTargets`) in commit 9fcbc51 supporting
  both GPR and predicate shadow tracking. Step 7 (real pcode injection
  via Ghidra's InstructionPCodeOverride library) is deferred — the
  current textual HEX_COMMIT_PACKET post-comment is functional but
  not yet decompiler-visible.

- **M3 spike complete**: shadow register file (`sR0..sR31`, `sP0..sP3`),
  `pkt_write_reg` / `pkt_write_pred` SLEIGH macros, proof-of-concept
  routing on `A2_add`, analyzer commit-pass that emits
  `HEX_COMMIT_PACKET` post-comments + bookmarks at each parse=11
  boundary, and a regression test mirroring the analyzer's
  shadow-target decoder. (commits `bed70f7` → `4d01d5f`, 5 steps.)
  pytest: 18 passing. Full constructor rollout deferred to M3b.

## Reference oracle

- Disassembler: `llvm-objdump --triple=hexagon-unknown-unknown -d <file>`
  (Homebrew LLVM ships Hexagon target enabled,
  `$(brew --prefix llvm)/bin/llvm-objdump`).
- Encoding source: LLVM `lib/Target/Hexagon/HexagonInstr{Formats,InfoV*}.td`,
  cross-referenced against the Qualcomm Hexagon V73 Programmer's
  Reference Manual.
- Test corpus: `tests/corpus/` -- synthetic packets via `tests/conftest.py`
  fixtures; real cDSP firmware import is M3+ work.

## Production target (definition of done)

Full V66 / V68 / V69 / V73 / V75 scalar + HVX + HMX coverage using LLVM
`lib/Target/Hexagon/Hexagon{Insts,InstrFormatsV*,InstrInfoV*}.td` as the
canonical source. Concretely:

1. Every LLVM-declared instruction with a non-pseudo `Inst` field has a
   bit-exact SLEIGH constructor (or an explicitly cited UNVALIDATED
   placeholder).
2. Bookmark-level packet semantics are correct: every packet entry is
   marked, register writes are committed atomically at packet end
   (via shadow-register lifter pass), and duplex (parse=00) slots are
   split into two listing entries.
3. Round-trip parity with `llvm-objdump --triple=hexagon-unknown-unknown`
   on a curated test corpus of >=200 ELFs spanning V66..V75 (compiled
   with `hexagon-clang` + selected Snapdragon `cdsp.mbn` extractions).
4. Decompile-correct output for a representative kernel set: FFT,
   convolution, NN inference, DMA scatter/gather, and trap0 syscall stubs.

## Milestones

### M1 -- Scalar ALU + memory + flow + predicate scaffold (COMPLETE)

- 41 real constructors (docs/opcodes.csv rows for ALU + memory + flow +
  predicate + misc + HVX/HMX scaffold).
- Topic .sinc partition with per-generation @include composition.
- Real LLVM mnemonics; partial encoding (gates on iclass + the scaffold's
  `op_alu_form`/`op_alu_func` partition; not yet bit-exact).
- LLVM file citations: `HexagonInstrInfoV66.td` (A2_add..A2_combinew,
  S2_asl_r_r, S2_storeri_io, L2_loadri_io, J2_jumpr, J2_callr, J2_trap0,
  J2_loop0i, Y2_pause/barrier/syncht/dcfetch).
- Acceptance: `sleigh -a` => `5 languages successfully compiled`;
  pytest test_sleigh_compile.py PASS; opcodes.csv covers every M1
  mnemonic with an LLVM-* source tag.
- **Status: SHIPPED in commit 27eb0db.**

### M2 -- Scalar memory with offsets + branches (parse-bit-aware)

- **Family scope**: memw/memh/memb load + store with `#s11` immediate
  offsets (sign-extended pre-shift), signed and unsigned half/byte
  loads, locked + release atomic word variants, unconditional + .nt/.t
  hinted predicated jumps, .new predicate-source variant, direct call,
  indirect call.
- **Shipped in Phase 3**: 18 new constructors (10 memory + 8 flow), plus
  the `relTarget` PC-relative branch-target sub-table.
- **Deferred to M2b** (alongside the LLVM iclass cleanup): predicated
  load/store variants, jump-register-with-Pv (J2_jumprt / J2_jumprf),
  and 64-bit pair load/store (L2_loadrd_io / S2_storerd_io).
- **Estimated total at M2 close**: ~30 constructors.
- **LLVM file citations** (canonical source for encoding):
  - `lib/Target/Hexagon/HexagonInstrInfoV66.td`
    - `L2_loadri_io`, `L2_loadrh_io`, `L2_loadruh_io`, `L2_loadrb_io`,
      `L2_loadrub_io` -- scalar load with immediate offset.
    - `S2_storeri_io`, `S2_storerh_io`, `S2_storerb_io` -- scalar
      store with immediate offset.
    - `L4_loadw_locked`, `S4_storew_rl_at_io` -- locked / release.
    - `J2_jump`, `J2_jumpt`, `J2_jumpf`, `J2_jumptnewpt`, `J2_jumpfnewpt`
      -- direct + predicated jumps with .new and taken-hint variants.
    - `J2_call`, `J2_callr` -- direct + indirect call.
  - `lib/Target/Hexagon/HexagonInstrFormats.td` -- iclass widths.
- **Acceptance criteria**:
  - `sleigh -a data/languages` => `5 languages successfully compiled`,
    zero errors.
  - `pytest tests/` 8+ tests PASS (existing + any added in M2).
  - opcodes.csv has rows for every new mnemonic with `LLVM-*` source tag.
  - Each new constructor invokes `emit_packet_end_if(parse)` (parse-bit
    handling enforced in code review).
- **Test corpus needed**: small hexagon-clang kernels with mixed
  load/store, jump-table dispatch, and call sequences (~5 binaries).
- **Blockers (production)**: scaffold partition (`op_alu_form` +
  `op_alu_func`) is still synthetic for some new sub-opcodes; M2b
  replaces this with the canonical `Inst{27-22}` decomposition per
  iclass. Tracked separately.
- **Carried into M3**: packet-atomic register-write semantics
  (the biggest weakness of the current model). M2 does NOT solve this --
  the existing `emit_packet_end_if(parse)` is the bookmark marker only.

### M2b -- Bit-exact encoding cleanup + constant-extender slot

- Replace scaffold's `op_alu_form` / `op_alu_func` partition with the
  real per-iclass `Inst{27-22}` decomposition pulled directly from
  `HexagonInstrFormats.td` (one SLEIGH class per ICLASS, declaring its
  own sub-opcode bit layout).
- Model the CONST_EXT 6-bit immediate-extension slot. Many Hexagon
  constants reach 32 bits via a preceding CONST_EXT word in the same
  packet; without this, immediate forms decode the wrong value when
  extended.
- Per-instruction operand sub-tables (Rdd pair register attach for
  combine, Rss pair-source attach for 64-bit ALU on ICLASS=0xC/0xD).
- **Estimated constructors**: ~80 additional (V66 baseline gap).
- **LLVM file citations**: `HexagonInstrInfoV66.td` (full ~600 V66
  instructions), `HexagonInstrFormats.td` (per-iclass class hierarchy).
- **Acceptance**: bit-exact match against `llvm-objdump` on a corpus
  of 50+ hexagon-clang ELFs; SLEIGH disassembly listings byte-identical
  to llvm-objdump output for the M1+M2+M2b mnemonic subset.

### M3 spike -- Packet-atomic write semantics architectural foundation (COMPLETE)

Landed in 5 commits:

- **Step 1** (`bed70f7`): shadow register file in `hexagon_base.sinc` --
  `sR0..sR31` (32 × 4-byte GPR shadows at offset 0x800) plus `sP0..sP3`
  (4 × 1-byte predicate shadows). Coexists with the existing register
  bank without offset overlap.
- **Step 2** (`f138a4b`): SLEIGH macros `pkt_write_reg(shadow_dst, value)`
  and `pkt_write_pred(shadow_dst, value)` in `hexagon_base.sinc`. The
  "deferred-ness" is just routing writes to shadows; the actual commit
  happens via the analyzer pass at parse=11.
- **Step 3** (`f2b288c`): proof-of-concept routing applied to the
  `A2_add` constructor in `hexagon_alu.sinc`. Writes go through
  `pkt_write_reg(sRd, Rs + Rt)` plus `emit_packet_end_if(parse)`.
  All other M1/M2 constructors retain their direct-write form pending
  M3b rollout.
- **Step 4** (`06e8163`): analyzer commit pass in `HexagonAnalyzer.java`
  walks each packet at parse=11 / parse=00 boundaries, identifies
  shadow registers written, and emits `HEX_COMMIT_PACKET` post-comments
  + "Hexagon CommitPacket" bookmarks listing the `sR -> R` commits.
  Implementation is scan-and-emit (not conservative-all) but only
  recognises the `A2_add` POC pattern; M3b broadens this to a
  table-driven lookup. Added `HexCommitPacket` pcodeop to
  `hexagon_base.sinc` as the future P-code injection hook.
- **Step 5** (`4d01d5f`): regression tests at `tests/test_packet_atomic.py`
  covering the canonical `{ add R0,R1,R2 ; add R3,R0,R0 }` packet --
  parse bits, register fields, shadow-target decode, dedup, and the
  expected `[R0=sR0, R3=sR3]` commit list. Full headless-Ghidra import
  + listing-comment inspection is documented as a manual verification
  step for now; the in-process tests cover everything that doesn't
  require a JVM round-trip.

This is the structural fix to the SLEIGH/VLIW mismatch documented in
NSA Ghidra issue #315. The spike validates the design end-to-end on a
single constructor; the full rollout to ~58 remaining M1/M2
constructors is M3b.

### M3b -- Roll out shadow-write routing across the M1/M2 constructor set

- Migrate every direct write (`Rd = ...`, `Pv = ...`) in
  `hexagon_alu.sinc`, `hexagon_memory.sinc`, `hexagon_flow.sinc`,
  `hexagon_predicate.sinc`, and `hexagon_misc.sinc` to use
  `pkt_write_reg(sRd, ...)` / `pkt_write_pred(sPv, ...)`.
- Replace the analyzer's POC-only `decodeShadowWriteTarget` with a
  table-driven dispatch keyed on iclass + opcode partition (`A_*`,
  `S_*`, `M_*`, `L_*`, `J_*`, `Y_*` per LLVM `HexagonInstrFormats.td`).
- Replace the textual `HEX_COMMIT_PACKET` post-comment with real
  injected P-code via Ghidra's pcode-injection library so the
  decompiler sees genuine `R = sR` moves rather than a comment.
- **Estimated constructors touched**: ~58 (M1 + M2 set).
- **Acceptance criteria**:
  - Every M1/M2 constructor in `docs/opcodes.csv` routes through
    `pkt_write_reg` / `pkt_write_pred`.
  - Synthetic packet test: writing to R0 in slot N and reading R0 in
    slot M (N<M, same packet) reads the pre-packet value, verified
    end-to-end via headless Ghidra decompile.
  - `sleigh -a` PASS for 5/5 variants; pytest green.
- **Blockers**: pcode-injection plumbing needs an `InstructionPCodeOverride`
  callback wired into `HexagonAnalyzer`. M3b should also formalise the
  Pq_w pair-write idiom for `combine`-style writes that produce a
  paired Rdd.

### M3c -- HVX vector lift

- Real operand model -- attach V0..V31 to the Vd/Vs/Vt token fields and
  lift the canonical HVX ops (vmem, vmpy, vrmpy, vlut, vshuff, vfadd,
  vfsub, vfmpy, vlut16, vgather, vscatter, vcvt_bf) to bit-correct
  SLEIGH semantics instead of opaque `HvxVectorOp()` pcodeops.
- HVX writes must use the shadow-write idiom from M3a (analogous
  `sV0..sV31` shadow vectors will be added in M3c step 1).
- **Estimated constructors**: ~100 HVX.
- **LLVM file citations**:
  - `HexagonInstrInfoV66.td` (HVX V6_v* classes).
  - `HexagonInstrInfoV68.td` (HVX float V6_vf*).
  - `HexagonInstrInfoV69.td` (gather/scatter V6_vgather, V6_vscatter).

### M3d -- Duplex (parse=00) splitting

- Decode two 16-bit ops in a single 32-bit word as separate listing
  entries. Currently treated as one 32-bit slot.
- **Estimated constructors**: ~50 duplex pairs.
- **LLVM file citation**: `HexagonDepDecoders.cpp` (duplex 16+16 split
  tables).
- **Acceptance**: every parse=00 word produces two listing entries,
  each carrying its own shadow-write routing.

### M3 acceptance summary

M3 is the umbrella for packet-atomic write semantics + HVX/duplex. The
spike (M3a) is shipped; M3b/M3c/M3d are the production rollout. M3
overall is "complete" once **all five** of:

- M3a (spike) -- DONE
- M3b (M1/M2 rollout) -- pending
- M3c (HVX vector lift) -- pending
- M3d (duplex split) -- pending
- A real Snapdragon `cdsp.mbn` import shows zero UNKNOWN slots on
  scalar + HVX, with packet semantics correct.

### M4 -- HMX matrix tile model

- Bit-correct HMX mmpy/mxmem semantics. Replace `HmxMatMul()` pcodeop
  with real tile-read/tile-write and accumulator-update P-code so the
  decompiler can recognize NN matmul kernels.
- Tile-state register file refinement (accumulator banks, weight
  buffers, activation buffers per V73 PRM Ch. 12 layout).
- **Estimated constructors**: ~60.
- **LLVM file citations**:
  - `HexagonInstrInfoV69.td` (HMX integer matmul intrinsics).
  - `HexagonInstrInfoV73.td` (HMX fp16/fp32 matmul intrinsics).
  - `HexagonInstrInfoV75.td` (wider HMX -- partial public coverage).
  - Qualcomm V73 PRM Chapter 12 (HMX tile state machine).
- **Acceptance criteria**:
  - Bit-exact disassembly of mmpy/mxmem on a curated HMX-bearing test
    corpus (e.g. SNPE / QNN-compiled NN kernels).
  - HMX P-code lifts to an inline accumulator-update form that
    decompiler recognizes as a matmul (semantic-level acceptance test
    using Ghidra's decompiler API).
- **Test corpus needed**: NN-on-cDSP demo binaries (Qualcomm Neural
  Processing SDK / SNPE sample apps).
- **Blockers**: HMX has the least public encoding documentation; some
  bit layouts may need reverse-engineering from intrinsic output. The
  V75 wider-HMX subset is only partially declared in upstream LLVM.

### M5 -- 100% disasm + decompile-correct cDSP firmware (production)

- Stretch goal: import a real Snapdragon `cdsp.mbn`, disassemble end-to-
  end with zero UNKNOWN slots, and decompile selected kernels to
  readable C with packet semantics intact.
- **Estimated total constructors**: ~700 (V66 baseline ~600 + HVX/HMX
  deltas per generation; some pseudo/alias instructions consolidate).
- **LLVM file citations**: full tree under
  `lib/Target/Hexagon/Hexagon{Insts,InstrFormatsV*,InstrInfoV*}.td`.
- **Acceptance criteria** (production):
  - Round-trip parity vs `llvm-objdump` on 200+ ELFs.
  - Decompile-correct on 10+ named kernels (FFT, conv, mm, FIR, IIR,
    softmax, layernorm, attention-block, DMA-gather, syscall-stub).
  - CI gate: `scripts/ci_test.sh` runs the full pytest + sleigh + a
    headless Ghidra disassembly pass on the corpus and exits 0.
- **Blockers**: requires M2-M4 complete; needs broad test corpus.

## Production criteria

For the repo to be declared production-ready (M5 closed):

1. **Coverage**: `scripts/decode_coverage.py` reports >= 99.5% decoded
   slots across the corpus; remaining 0.5% are explicitly cited
   UNVALIDATED placeholders.
2. **Round-trip parity**: `scripts/ci_test.sh` validates each corpus
   ELF against `llvm-objdump --triple=hexagon-unknown-unknown -d`
   output mnemonic-for-mnemonic (modulo whitespace + operand-order
   alias normalisation documented in `docs/ENCODING.md`).
3. **Packet semantics**: a regression test demonstrates that
   intra-packet read-after-write reads the pre-packet value
   (shadow-register pass active).
4. **Decompiler-level acceptance**: at least one curated kernel per
   family (FFT/conv/mm) lifts to recognizable C-level structure when
   imported into Ghidra headless and decompiled. Manual analyst sign-
   off documented in `docs/REFERENCES.md`.
5. **Supply chain**: `scripts/generate_sbom.py` output up-to-date;
   `docs/SUPPLY_CHAIN.md` lists all upstream LLVM / PRM revisions
   used; STIG checklist (`docs/STIG_CHECKLIST.md`) all green.
6. **No regressions**: full pytest suite green on the latest Ghidra
   public release tracked in `docs/REFERENCES.md` (currently 12.0.4).

## Open questions

- Do we want a `HexagonElfLoader.java` that auto-detects EM_QDSP6 (164)
  ELFs and skips the MBN signing header automatically? Currently the
  user must peel the MBN wrapper externally. Cost: ~1 day; value: high
  for cDSP analyst workflow.
- Endloop detection: the analyzer currently tags `loop0`/`loop1` setup
  but not the tail packet at `SA0 + (LC0-1)*4`. M2b could add a
  constant-propagation pass to flag the tail.
- Should constant-extender slots produce a synthetic combined-operand
  listing entry (e.g. one line `Rd = #0xDEADBEEF` instead of two: the
  extender + the short-immediate form)? Reduces visual noise but
  obscures the underlying packet structure.
