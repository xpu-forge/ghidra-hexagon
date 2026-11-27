# Development guide -- ghidra-hexagon

## Iteration playbook

```
1. Find unknown bytes: run reference disassembler on the same bytes
   (llvm-objdump --triple=hexagon-unknown-unknown -d <file>)
2. Match encoding from docs/opcodes.csv and docs/ENCODING.md
3. Add constructor to the appropriate topic .sinc file
   (hexagon_alu.sinc, hexagon_memory.sinc, ...)
4. Update docs/opcodes.csv with the new entry
5. Recompile: $GHIDRA_INSTALL_DIR/support/sleigh -a data/languages
6. Run DumpUnknown.java headless to confirm UNKNOWN count dropped
7. Add binary to tests/corpus/ for regression
```

Set `$GHIDRA_INSTALL_DIR` to your Ghidra 12.0.4 (or later) install; the
tests that need Ghidra skip when it is unset.

## Reference disassembler (oracle)

Hexagon support ships in upstream LLVM. On macOS:

```bash
brew install llvm
$(brew --prefix llvm)/bin/llvm-objdump --triple=hexagon-unknown-unknown -d kernel.elf
```

Verified working on Homebrew LLVM 22.1.5 -- the Hexagon target appears in
`llvm-objdump --version` registered-targets output and disassembles
EM_QDSP6 ELFs end-to-end.

## Prerequisites

- Ghidra 12.0.4+ unpacked locally; set `GHIDRA_INSTALL_DIR` before building.
- JDK 21 (Temurin recommended).
- Gradle 8.5+ (Ghidra's `buildExtension.gradle` brings its own toolchain
  configuration, but a top-level Gradle install is convenient).
- Python 3.12+ for scripts/tests.

## Layout reminders

The SLEIGH module follows Ghidra's standard `Ghidra/Processors/<Name>/`
convention, flattened into this repo's `data/languages/`. Per-generation
slaspecs form an `@include` chain:

```
hexagon_base.sinc
   ^
   |  @include
hexagon_v66.slaspec  <-- @include  hexagon_v68.slaspec  <-- ...  <-- hexagon_v75.slaspec
```

This means a new V-revision only needs to declare the instructions it
*adds*, and inherits everything below.

When adding a new generation:

1. Add a `<language>` entry to `data/languages/hexagon.ldefs`.
2. Add `hexagon_v<N>.slaspec` that `@include`s the previous revision.
3. Re-run `sleigh -a data/languages` to confirm the spec compiles.
4. Update `README.md` table and `HexagonAnalyzer.canAnalyze` if needed.

## Common Gradle tasks

```bash
gradle buildExtension       # produces dist/*.zip for Ghidra install
gradle clean                # remove build/ and dist/
gradle test                 # JUnit tests (none yet)
```

## SLEIGH iteration loop

```bash
# Compile a single variant for fast feedback:
$GHIDRA_INSTALL_DIR/support/sleigh data/languages/hexagon_v66.slaspec

# Compile all variants:
$GHIDRA_INSTALL_DIR/support/sleigh -a data/languages

# After edits, rebuild the extension and reinstall via Ghidra UI:
gradle buildExtension
```

## The VLIW packet model

Hexagon is a 1–4-wide VLIW DSP. Each 32-bit instruction word has a two-bit
**Parse field** at bits `[15:14]`:

| Parse | Meaning |
|-------|---------|
| `00`  | Duplex (compound 16+16) — last in packet |
| `01`  | Not end of packet |
| `10`  | Not end of packet |
| `11`  | **End of packet** |

Slot writes commit atomically at packet end. SLEIGH's one-instruction-per-
address model cannot represent this without help.

This module's approach:

- `hexagon_base.sinc` declares the parse field in the 32-bit token and
  exposes `HexPacketStart` / `HexPacketEnd` pcodeops.
- Every constructor in the per-generation slaspecs ends with
  `emit_packet_end_if(parse)`, which fires the pcodeop on `parse == 11`
  or `parse == 00`.
- `HexagonAnalyzer.java` does a byte-level walk in parallel, finds the
  same boundaries, and drops bookmarks + pre/post comments.

Known limitations of this strategy:

1. **Packet-atomic writes are not modelled.** If two slots in a packet
   both write `R0`, or a later slot reads `R0` while an earlier slot
   writes it, the decompiler may produce subtly-wrong output. Worst case
   is small in practice (most real code respects intra-packet RAW hazards
   already), but it is real.
2. **Duplex (parse=00) is treated as a single 32-bit slot.** Real duplex
   encoding is two independent 16-bit ops packed into a 32-bit word, and
   the listing should ideally show two mnemonics. TODO: declare a
   `duplex` sub-table that splits the word.
3. **Endloop markers are implicit.** Hexagon hardware loops use the packet
   at `SA0 + LC0*4 - 4` (the last packet of the loop body) as the
   `endloop0` packet, identified by the parse bits of the **first slot
   in the packet**. The analyzer currently flags loop *setup* but not the
   tail; tail detection requires control-flow + constant propagation.

See NSA Ghidra issue
[#315](https://github.com/NationalSecurityAgency/ghidra/issues/315) and the
prior art notes in README.md for why this matters.

## Recovering encodings

Useful artifacts to mine:

- **LLVM `llvm/lib/Target/Hexagon/`** — the canonical encoding source.
  `HexagonInstrInfoV*.td` files declare per-revision instruction subsets;
  `HexagonInsts*.td` declares the broader op-class layouts.
- **Qualcomm Hexagon V73 Programmer's Reference Manual** — searchable
  on Qualcomm's developer portal. Chapters 11 (scalar), 12 (HMX), 13 (HVX).
- **clang built-in tables** — `clang/include/clang/Basic/BuiltinsHexagon*.def`
  maps intrinsic names to instructions, useful for finding the right
  mnemonic when starting from a C source.
- **Snapdragon SOC reverse-engineering communities** (e.g. the various
  cDSP-binary teardowns on GitHub) — informal but useful for sanity-checking.

## CI

`.github/workflows/ci.yml` runs on push and pull request: Python lint
(black/flake8/isort), `gradle buildExtension`, `sleigh -a data/languages`
followed by a check that every language in the `.ldefs` has its `.sla`,
pytest, and a Trivy filesystem scan. The lint and test steps are advisory
(`|| true`).

`.github/workflows/release.yml` runs on `v*` tags and publishes the
extension ZIP, a CycloneDX SBOM and SHA256SUMS. See
[docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md) for details.
