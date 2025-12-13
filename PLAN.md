# ghidra-hexagon implementation plan

## Status

Phase 2 (template upgrade + M1 scalar ALU) complete.
Current state:

- 5 language variants (V66/V68/V69/V73/V75) all compile cleanly under
  `sleigh -a data/languages`.
- 7 topic .sinc files split out from the monolithic base
  (`hexagon_alu.sinc`, `hexagon_memory.sinc`, `hexagon_flow.sinc`,
  `hexagon_predicate.sinc`, `hexagon_misc.sinc`, `hexagon_hvx.sinc`,
  `hexagon_hmx.sinc`).
- M1 ALU constructors implemented in `hexagon_alu.sinc` with real LLVM-derived
  mnemonics and partial encoding fields. Sub-opcode disambiguation uses the
  scaffold's `op_alu_form` / `op_alu_func` partition; M2 will replace this
  with the full per-iclass `Inst{27-22}` decomposition.

## Reference oracle

- Disassembler: `llvm-objdump --triple=hexagon-unknown-unknown -d <file>`.
- Install on macOS: `brew install llvm`
  (confirmed working on Homebrew LLVM 22.1.5 -- the Hexagon target ships
  enabled out of the box, path is `$(brew --prefix llvm)/bin/llvm-objdump`).
- Encoding source: LLVM `lib/Target/Hexagon/HexagonInstrFormats.td` and
  `HexagonInstrInfoV*.td`; cross-referenced against the Qualcomm Hexagon V73
  Programmer's Reference Manual.
- Test corpus: `tests/corpus/` -- currently empty. M2 will populate from
  Snapdragon cDSP firmware samples and small `hexagon-clang`-built kernels.

## Milestones

### M1 -- Scalar ALU + memory + flow + predicate scaffold  COMPLETE

- ~30 constructors across the topic .sinc files:
  - ALU: add, sub, and, or, xor, neg, not, tfr, asl, asr, lsr, mpyi,
    combine, tfri (Rd=#s16), addi (Rd=Rs+#s8).
  - Memory: memw / memh / memb / memuh / memub loads + stores.
  - Flow: jumpr, callr, allocframe, dealloc_return, loop0, loop1, trap0,
    trap1.
  - Predicate: predicated transfer (true + false), cmp.eq, cmp.gt, cmp.gtu.
  - Misc: pause, barrier, syncht, dcfetch, unk_slot catch-all.
- All constructors emit `emit_packet_end_if(parse)` to mark VLIW packet
  boundaries.
- Validated against: scaffold-level (encoding fields are correct width;
  iclass values match LLVM). Bit-exact validation against llvm-objdump
  output is M2 work.

### M2 -- Bit-exact encodings + immediate-extension support

- Replace the scaffold's `op_alu_form` / `op_alu_func` partition with the
  real per-iclass `Inst{27-22}` decomposition pulled directly from
  `HexagonInstrFormats.td` (one class per ICLASS, each declaring its own
  sub-opcode bit layout).
- Model the CONST_EXT 6-bit immediate-extension slot. Many Hexagon constants
  reach 32 bits via a preceding CONST_EXT word in the same packet; without
  this, immediate forms decode the wrong value when extended.
- Per-instruction operand sub-tables (Rdd pair register attach for combine,
  Rss pair-source attach for 64-bit ALU on ICLASS=0xC/0xD).
- Estimated constructors: ~80 more.
- Sources: LLVM `lib/Target/Hexagon/HexagonInstrInfoV66.td` (the full V66
  baseline -- ~600 instructions); Qualcomm V73 PRM Ch. 11.
- Test corpus needed: ~20 `hexagon-clang`-compiled kernels with mixed ALU,
  memory, and control flow; one Snapdragon `cdsp.mbn` extracted and
  signature-stripped.
- Blockers: none (the LLVM .td tables are public).

### M3 -- HVX vector lift + packet-atomic write semantics

- Real HVX operand model: attach V0..V31 to the Vd/Vs/Vt token fields and
  lift the canonical HVX ops (vmem, vmpy, vrmpy, vlut, vshuff, vfadd,
  vfsub, vfmpy, vlut16, vgather, vscatter, vcvt_bf) to bit-correct SLEIGH
  semantics instead of opaque `HvxVectorOp()` pcodeops.
- Shadow-register pcodeops for packet-atomic writes: every constructor in a
  packet writes to a shadow copy (`R0_shadow`, `R1_shadow`, ...) which the
  HexagonAnalyzer commits to the real register file at packet end.
- Duplex (parse=00) splitting -- decode two 16-bit ops in a single 32-bit
  word as separate listing entries.
- Estimated constructors: ~150 HVX + duplex.
- Sources: LLVM HexagonInstrInfoV66.td (HVX classes), Qualcomm V73 PRM
  Ch. 13.
- Test corpus needed: cDSP firmware doing real DSP work (FFT kernel,
  convolution kernel, NN inference); 5+ Snapdragon cDSP `.so` blobs.
- Blockers: shadow-register modelling needs a working analyzer-level lifter
  (Java) that walks the post-disassembly P-code AST.

### M4 -- HMX matrix tile model

- Bit-correct HMX mmpy/mxmem semantics. Replace `HmxMatMul()` pcodeop with
  real tile-read/tile-write and accumulator-update P-code so the
  decompiler can recognize NN matmul kernels.
- Tile-state register file refinement (accumulator banks, weight buffers,
  activation buffers per the V73 PRM Ch. 12 layout).
- Estimated constructors: ~60.
- Sources: Qualcomm V73 PRM Ch. 12; LLVM HMX intrinsic tables in
  HexagonInstrInfoV69.td/V73.td.
- Test corpus needed: NN-on-cDSP demo binaries (e.g. SNPE / QNN sample
  apps shipped in the Qualcomm Neural Processing SDK).
- Blockers: HMX has the least public encoding documentation; some bit
  layouts may need to be reverse-engineered from intrinsic output.

### M5 -- 100% disassembly + decompile-correct cDSP firmware

- Stretch goal: import a real Snapdragon `cdsp.mbn`, disassemble end-to-end
  with zero UNKNOWN slots, and decompile selected kernels to readable C
  with packet semantics intact.
- Estimated total constructors: ~700 (V66 baseline ~600 + HVX/HMX deltas
  per generation).
- Blockers: requires M2-M4 first; needs broad test corpus.

## Open questions

- Do we want a Loader.java that auto-detects EM_QDSP6 (164) ELFs and skips
  the MBN signing header automatically? Currently the user must peel the
  MBN wrapper externally.
- Endloop detection: the analyzer currently tags `loop0`/`loop1` setup but
  not the tail packet at `SA0 + (LC0-1)*4`. M2 could add a constant-
  propagation pass to flag the tail.
