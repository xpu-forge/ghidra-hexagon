<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# ghidra-hexagon

A Ghidra processor module for disassembling Qualcomm Hexagon DSP binaries —
scalar core, HVX (Hexagon Vector eXtensions), and HMX (Hexagon Matrix
eXtensions). Covers V66/V68/V69/V73/V75, the Snapdragon cDSP/aDSP family
shipping from the late 2010s through the 8 Gen 4 era.

**Status: experimental; the decoder does not yet decode real Hexagon code
correctly.** The SLEIGH spec carries real Hexagon mnemonics (`add`, `sub`,
`mpy`, `combine`, `memw`, `memh`, `memb`, predicated forms, `jumpr`,
`allocframe`, `dealloc_return`, `loop0`, `loop1`, `pause`, `barrier`,
`dcfetch`, `vmem`, `vshuff`, `vlut32`, `vrmpy`, `mmpy`, …) derived from the
public Qualcomm V73 Programmer's Reference Manual and LLVM's
`llvm/lib/Target/Hexagon/` tables, and all five variants compile. But the
encodings behind those mnemonics are mostly wrong or missing. Diffed against
`llvm-objdump` on the test corpus, only 10 of 73 instruction slots decode to
anything, and none of those decodes to the right instruction: base-mnemonic
agreement is 0% on every corpus object. See
[docs/STRONG_VALIDATION_FINDINGS.md](docs/STRONG_VALIDATION_FINDINGS.md) for
the per-slot results. Packet boundaries are annotated by the analyzer, but
packet-atomic register-write semantics are not modelled in p-code.

| Generation | Variant ID              | Adds (vs. prior) | Status   |
|------------|-------------------------|------------------|----------|
| V66        | `Hexagon:LE:32:V66`     | scalar baseline + HVX 64B/128B | scaffold |
| V68        | `Hexagon:LE:32:V68`     | HVX float (IEEE/half), permute ops | scaffold; corpus decode fails |
| V69        | `Hexagon:LE:32:V69`     | HMX int matmul, vgather/vscatter polish | scaffold |
| V73        | `Hexagon:LE:32:V73`     | HMX float (IEEE), bfloat conv | scaffold |
| V75        | `Hexagon:LE:32:V75`     | wider HMX, HVX-HMX bridge | scaffold |

All five variants pass `sleigh -a data/languages` with zero errors. Compiling
is not decoding: the strong validation above ran the corpus through V68, and
the scalar constructors it exercises are shared by every variant.
See [PLAN.md](PLAN.md) for the M1-M5 milestone roadmap.

## The VLIW problem (read this first)

Hexagon's instruction stream is grouped into **packets** of 1–4 instructions
that execute in parallel. Each 32-bit instruction word carries a two-bit
**Parse field** at bits `[15:14]`:

| Parse | Meaning |
|-------|---------|
| `00`  | Duplex (a compound 16+16 encoding) — also packet end |
| `01`  | Not end of packet |
| `10`  | Not end of packet |
| `11`  | **End of packet** |

Inside a packet, register writes commit **atomically at packet end** — so a
slot that reads `R0` sees the value `R0` had before the packet started, even
if another slot in the same packet writes `R0`.

This is fundamentally incompatible with Ghidra's SLEIGH model, which assumes
one instruction per address with sequential side effects. The well-known
prior attempts all hit the same wall:

- **[CUB3D/ghidra-hexagon-sleigh](https://github.com/CUB3D/ghidra-hexagon-sleigh)** —
  current best-effort SLEIGH module; the closest thing to a working spec but
  still wrestles with packet semantics and HVX modelling.
- **[CUB3D/ghidra-plugin-hexagon-updated](https://github.com/CUB3D/ghidra-plugin-hexagon-updated)** —
  older Java plugin approach (pre-SLEIGH-rewrite).
- **[NeatMonster/Octogon](https://github.com/NeatMonster/Octogon)** —
  abandoned; its README now redirects users to
  [binja-hexagon](https://github.com/google/binja-hexagon), a Binary Ninja
  plugin that gets the packet model right at the cost of being non-portable
  to Ghidra.
- **NSA Ghidra issue [#315](https://github.com/NationalSecurityAgency/ghidra/issues/315)** —
  the canonical bug report documenting the structural mismatch.

### How this module handles packets

This is **another attempt**, with a layered strategy and no pretense that
the packet story is solved:

1. **SLEIGH decodes each 32-bit slot as a standalone instruction.** This
   preserves listing addressability and lets the user step through code
   one word at a time.
2. **Every constructor emits `HexPacketStart` / `HexPacketEnd` pcodeops at
   the appropriate boundaries.** The Parse bits are exposed in the token
   table (`parse = (14,15)`) and consulted by a macro at the end of every
   instruction.
3. **`HexagonAnalyzer.java` walks the parse bits post-disassembly**, drops
   bookmarks at packet starts and pre/post comments at packet ends, and
   tags hardware-loop setup (`loop0`/`loop1`) with annotations identifying
   `SA0/LC0` and `SA1/LC1`.
4. **Packet-atomic register-write semantics are NOT modelled.** Shadow
   registers and `pkt_write_*` macros exist, and the analyzer lists the
   shadow-to-architectural commits at each packet end as a comment, but no
   p-code performs those commits yet. Until then, the decompiler may produce slightly-incorrect output
   for kernels that intentionally read pre-packet register values while
   other slots clobber them — a small set of cases in practice, but real.

This is the known weak point and the highest-leverage place for future
work; treat it as an open invitation, not a solved problem.

## ISA scope: scalar + HVX + HMX

The module targets the **full Hexagon ISA**, not just the scalar core:

- **Scalar.** R0-R31, P0-P3, full control register file (SA0/LC0/SA1/LC1,
  USR, M0/M1, GP, CS0/CS1, ...), the documented C ABI.
- **HVX.** V0-V31 (1024-bit vectors on V66+ "128B mode"), Q0-Q3 vector
  predicates, the canonical vmem/vshuff/vlut/vrmpy/vf*/v*gather op groups,
  HVX float (V68+), bfloat conversion (V73+).
- **HMX.** Matrix tile accumulator/bias/weight/activation state, the mmpy
  family (int8, int16, fp16, fp32) introduced over V69 → V73 → V75.

Many HVX/HMX constructors lift to `HvxVectorOp()` / `HmxMatMul()` pcodeops
rather than detailed p-code. This is deliberate — getting the mnemonic
right and letting the user see the right packet of HVX activity is the
short-term win; full lifting comes later.

## What's here

```
ghidra-hexagon/
├── data/languages/                  # SLEIGH module
│   ├── hexagon.ldefs                # variant registry
│   ├── hexagon.pspec                # processor spec (registers, PC, hwloop hints)
│   ├── hexagon.cspec                # compiler spec (Hexagon ABI: R0-R5 args, R29=SP, ...)
│   ├── hexagon_base.sinc            # shared address space, register file, pcodeops, parse-bit token
│   ├── hexagon_alu.sinc             # scalar ALU (add/sub/and/or/xor/shifts/mpyi/combine/...)
│   ├── hexagon_memory.sinc          # memw/memh/memb load+store
│   ├── hexagon_flow.sinc            # jumpr/callr/allocframe/dealloc_return/loop0/loop1/trap
│   ├── hexagon_predicate.sinc       # predicated transfer + cmp.eq/cmp.gt/cmp.gtu -> P
│   ├── hexagon_misc.sinc            # pause/barrier/syncht/dcfetch/unk_slot catch-all
│   ├── hexagon_hvx.sinc             # HVX vector op scaffold (vmem/vshuff/vlut32/vrmpy/...)
│   ├── hexagon_hmx.sinc             # HMX matrix op scaffold (mmpy/mxmem)
│   ├── hexagon_v66.slaspec          # V66 -- base + alu + memory + flow + predicate + misc + hvx
│   ├── hexagon_v68.slaspec          # adds HVX float / permute
│   ├── hexagon_v69.slaspec          # adds HMX int matmul + vgather/vscatter
│   ├── hexagon_v73.slaspec          # adds HMX float-IEEE + bfloat conv
│   └── hexagon_v75.slaspec          # wider HMX, HVX-HMX bridge
├── src/main/java/hexagon/
│   └── HexagonAnalyzer.java         # walks parse bits, annotates packets and hwloops
├── docs/
│   ├── ENCODING.md                  # bit-layout reference
│   ├── opcodes.csv                  # machine-readable opcode table
│   ├── REFERENCES.md                # full citation list
│   ├── RISK_ASSESSMENT.md           # security risk analysis
│   ├── STRONG_VALIDATION_FINDINGS.md # grammar vs llvm-objdump diff results
│   ├── STIG_CHECKLIST.md            # compliance checklist
│   └── SUPPLY_CHAIN.md              # supply chain documentation
├── scripts/
│   ├── DumpUnknown.java             # collect UNKNOWN opcodes for triage
│   ├── AnalyzeHexagon.java          # orchestrator: disasm + dump-unknown pipeline
│   ├── DecompToFile.java            # headless decompile dump
│   ├── PrintDisassembly.java        # listing dump with packet-end markers
│   ├── DecompileTest.java           # quick disasm+decompile smoke test
│   ├── DisassembleAll.java          # force-disassemble at 4-byte alignment
│   ├── DisassembleEntry.java        # disassemble from symbol/section entry points
│   ├── DecodeDump.java              # force-decode every slot (strong validation)
│   ├── decode_coverage.py           # coverage of known ICLASS values in a corpus
│   ├── opcode_frequency.py          # ICLASS frequency report
│   ├── validate_sleigh.sh           # one-liner sleigh validator
│   ├── ci_test.sh                   # CI wrapper
│   ├── validate_against_llvm.sh     # llvm-objdump oracle wrapper
│   ├── dump_ghidra_disasm.sh        # headless Ghidra listing dump
│   └── generate_sbom.py             # CycloneDX SBOM
├── tests/
│   ├── conftest.py                  # pytest fixtures (synthetic packet + ELF)
│   ├── test_sleigh_compile.py       # asserts all 5 variants compile cleanly
│   ├── test_decode_coverage.py      # tests the coverage tooling
│   ├── test_packet_atomic.py        # shadow-register / packet-commit checks
│   ├── test_llvm_objdump_validation.py   # weak form: corpus vs llvm-objdump only
│   ├── test_ghidra_decode_validation.py  # strong form: grammar vs llvm-objdump (xfail)
│   └── corpus/                      # .s sources and assembled .o objects
├── PLAN.md                          # M1-M5 milestone roadmap
├── PROVENANCE.md                    # validation status
└── build.gradle, ghidra.gradle, settings.gradle, extension.properties
```

## Building

Requires Java 21+ and Gradle 8.5+.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.4_PUBLIC
gradle buildExtension
```

This produces `dist/ghidra_<version>_ghidra-hexagon.zip`. Install via
**File → Install Extensions** in Ghidra.

### Verify SLEIGH compilation

```bash
$GHIDRA_INSTALL_DIR/support/sleigh -a data/languages
```

## Loading Hexagon binaries

For now, import as **raw binary** and pick the appropriate
`Hexagon:LE:32:V<rev>` language manually. Real Hexagon firmware is ELF with
`e_machine = EM_QDSP6 = 164`; auto-detection is planned but there is no
loader yet. Snapdragon DSP `.so` and `.mbn` images sometimes
wrap the ELF in a Qualcomm signing header that needs to be peeled first.

## Canonical sources

When adding instructions, prefer (in order):

1. **LLVM `llvm/lib/Target/Hexagon/`** — `HexagonInstrInfo*.td`,
   `HexagonInsts*.td`, `HexagonSubtarget.cpp`. Carries opcode encodings,
   per-revision predicates, and intrinsic mappings. This is the canonical
   reference because Qualcomm contributes upstream.
2. **Qualcomm Hexagon V73 Programmer's Reference Manual** — the most complete
   public PRM. Chapter 11 (scalar ISA), Chapter 12 (HMX), Chapter 13 (HVX).
3. **clang `clang/include/clang/Basic/BuiltinsHexagon*.def`** — intrinsic
   name → instruction mapping; useful for cross-referencing mnemonics
   against the ISA tables.

## How to extend

1. Pick a real Hexagon mnemonic from LLVM `HexagonInstrInfo*.td`.
2. Find its ICLASS / sub-opcode encoding in the `.td` (search for
   `let Inst{31-28}` and similar pattern annotations).
3. Add a constructor to the relevant `hexagon_v<N>.slaspec`. Use the
   `iclass`, `sub_op`, `Rd`, `Rs`, `Rt`, `parse` token fields from
   `hexagon_base.sinc` — extend the token if your op needs a field not
   already declared.
4. Re-run `sleigh -a data/languages` and confirm the spec compiles.
5. If your op affects packet semantics (jumps, hwloop setup, predicates),
   update `HexagonAnalyzer.java` to recognise it.

## Related repositories

- [ghidra-tpu](https://github.com/xpu-forge/ghidra-tpu) — Google TPU (sibling, same scaffold style)
- [ghidra-cuda](https://github.com/xpu-forge/ghidra-cuda) — NVIDIA SASS
- [ghidra-amdgpu](https://github.com/xpu-forge/ghidra-amdgpu) — AMD RDNA/CDNA
- [ghidra-intelgpu](https://github.com/xpu-forge/ghidra-intelgpu) — Intel Gen9–Xe2
- [ghidra-applegpu](https://github.com/xpu-forge/ghidra-applegpu) — Apple AGX

## Licence

AGPL-3.0-or-later. Copyright (c) 2026 Christopher Wright.

Free for academic, personal, and open-source use: use it, modify it, and
redistribute it, provided you release your changes under the same licence.
This includes running it as a network service — the AGPL's section 13 applies.

If you cannot or do not wish to comply with the AGPL — for example, to use
this module inside a proprietary product — a separate commercial licence is
available. Contact the copyright holder at cwright7101@gmail.com or via
https://github.com/cwright7101.

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Note that
contributors are asked to grant an additional licensing right so that the
commercial option above can continue to be offered.
