# References

## Primary canonical sources

1. **LLVM Hexagon backend** -- the authoritative open source for opcode
   encodings, since Qualcomm contributes upstream.
   - `llvm/lib/Target/Hexagon/HexagonInstrFormats.td` -- iclass-by-iclass
     bit layout, parse field position, register-field widths.
   - `llvm/lib/Target/Hexagon/HexagonInstrInfoV66.td` -- V66 baseline.
   - `llvm/lib/Target/Hexagon/HexagonInstrInfoV68.td` -- HVX float.
   - `llvm/lib/Target/Hexagon/HexagonInstrInfoV69.td` -- HMX int + gather.
   - `llvm/lib/Target/Hexagon/HexagonInstrInfoV73.td` -- HMX fp.
   - `llvm/lib/Target/Hexagon/HexagonInstrInfoV75.td` -- wider HMX (partial).
   - `llvm/lib/Target/Hexagon/HexagonSubtarget.cpp` -- per-revision feature
     gates.

2. **Qualcomm Hexagon V73 Programmer's Reference Manual** -- the most
   complete publicly available PRM. Available via the Qualcomm Developer
   Network (search "Hexagon V73 PRM"). Key chapters:
   - Chapter 11 -- Scalar instruction set.
   - Chapter 12 -- HMX (Hexagon Matrix Extensions).
   - Chapter 13 -- HVX (Hexagon Vector Extensions).

3. **Clang Hexagon builtins** --
   `clang/include/clang/Basic/BuiltinsHexagon*.def`. Maps high-level
   intrinsic names to ISA mnemonics; useful when cross-referencing
   compiler-emitted code against the manual.

## Reference disassembler

`llvm-objdump --triple=hexagon-unknown-unknown -d <file>` is the canonical
oracle for round-trip verification. On macOS:

```
brew install llvm
$(brew --prefix llvm)/bin/llvm-objdump --triple=hexagon-unknown-unknown -d kernel.elf
```

The Homebrew LLVM ships with the Hexagon target enabled
(verified on LLVM 22.1.5).

## Prior art

- **CUB3D/ghidra-hexagon-sleigh** -- the current best-effort community
  SLEIGH module. Most useful starting point for instruction encodings,
  though it does not solve the packet model.
  https://github.com/CUB3D/ghidra-hexagon-sleigh
- **NeatMonster/Octogon** (abandoned, redirects to Binary Ninja's
  binja-hexagon). https://github.com/NeatMonster/Octogon
- **Google binja-hexagon** -- a Binary Ninja plugin that gets the packet
  model right; useful as a reference implementation, not portable to
  Ghidra. https://github.com/google/binja-hexagon
- **NSA Ghidra issue #315** -- the canonical bug report documenting the
  SLEIGH/VLIW structural mismatch.
  https://github.com/NationalSecurityAgency/ghidra/issues/315

## Sample firmware

- Snapdragon cDSP firmware (`adsp.mbn`, `cdsp.mbn`) shipped with Android
  devices. Sign-stripped via standard MBN tooling; underlying file is an
  ELF with `e_machine == EM_QDSP6 (164)`.
- DSP Studio examples (`examples/sumProduct.c` etc.) from the Hexagon SDK,
  compiled with `hexagon-clang`.

## Snapdragon SoC -> cDSP variant matrix

| SoC                 | cDSP version |
|---------------------|--------------|
| Snapdragon 855/865  | V66          |
| Snapdragon 888      | V68          |
| Snapdragon 8 Gen 1  | V69          |
| Snapdragon 8 Gen 2  | V73          |
| Snapdragon 8 Gen 3  | V73 / V75    |
| Snapdragon 8 Gen 4  | V75 / V79    |

(V79 is not yet publicly documented in detail; LLVM has partial entries
but no PRM has been released.)
