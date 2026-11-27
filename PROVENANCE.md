<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Provenance

This file records how far the instruction encodings in this module have been
validated, and what a contributor must state when adding or correcting one.
For a reverse-engineering project that matters more than it does in most
codebases, both for licence hygiene and so that anyone correcting an encoding
knows what the original claim rested on.

## Validation status

This module is **not** fully validated against a reference disassembler.
Encodings marked UNVALIDATED in the README and in `docs/opcodes.csv` are
best-effort interpretations and should be treated as such.

[docs/STRONG_VALIDATION_FINDINGS.md](docs/STRONG_VALIDATION_FINDINGS.md)
records a diff of this grammar's output against `llvm-objdump` on the test
corpus. At that revision base-mnemonic agreement was 0% on every corpus
object, and only 10 of 73 corpus slots decoded to any instruction.

## Related projects

Other projects covering the Hexagon ISA, with their licences:

- [CUB3D/ghidra-hexagon-sleigh](https://github.com/CUB3D/ghidra-hexagon-sleigh) — GPL-3.0
- [CUB3D/ghidra-plugin-hexagon-updated](https://github.com/CUB3D/ghidra-plugin-hexagon-updated)
- [NeatMonster/Octogon](https://github.com/NeatMonster/Octogon) — no licence stated
- [binja-hexagon](https://github.com/google/binja-hexagon) — GPL-2.0
- [#315](https://github.com/NationalSecurityAgency/ghidra/issues/315)

## Licence

This module is AGPL-3.0-or-later; see LICENSE.

## Contributing

Anyone adding or correcting an encoding must say how they established it —
see CONTRIBUTING.md. Contributions derived from differently-licensed projects
may require an attribution notice, and in some cases cannot be accepted.
