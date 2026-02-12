#!/bin/bash
# validate_against_llvm.sh
#
# Reference-disassembler oracle for the Hexagon Ghidra extension.
#
# Runs `llvm-objdump --triple=hexagon-unknown-unknown -d <elf>` against a
# corpus .o (built by llvm-mc, see tests/corpus/asm/*.s) and optionally
# diffs against a Ghidra-produced baseline.
#
# Usage:
#   ./scripts/validate_against_llvm.sh <elf-path> [<baseline.ghidra.txt>]
#
# Without a baseline argument the script just dumps disassembly to stdout
# and exits 0 if llvm-objdump produced any non-empty .text section.
#
# Environment:
#   LLVM_BIN -- optional override; defaults to `$(brew --prefix llvm)/bin`.
#
# Exit codes:
#   0  oracle produced disassembly (and matched baseline if provided)
#   1  llvm tools missing OR llvm-objdump produced no disasm
#   2  diff against baseline failed (mismatch)

set -euo pipefail

ELF="${1:-}"
BASELINE="${2:-}"

if [ -z "$ELF" ]; then
    echo "Usage: $0 <elf-path> [<baseline.ghidra.txt>]" >&2
    exit 1
fi

if [ ! -f "$ELF" ]; then
    echo "ERROR: ELF not found: $ELF" >&2
    exit 1
fi

LLVM_BIN="${LLVM_BIN:-$(brew --prefix llvm 2>/dev/null)/bin}"
OBJDUMP="$LLVM_BIN/llvm-objdump"

if [ ! -x "$OBJDUMP" ]; then
    echo "ERROR: llvm-objdump not at $OBJDUMP" >&2
    echo "       set LLVM_BIN or install Homebrew LLVM" >&2
    exit 1
fi

# Confirm the binary actually has the hexagon target compiled in.
if ! "$OBJDUMP" --version 2>&1 | grep -q hexagon; then
    if ! "$LLVM_BIN/llc" --version 2>&1 | grep -q hexagon; then
        echo "ERROR: llvm-objdump at $OBJDUMP has no hexagon target" >&2
        exit 1
    fi
fi

DISASM=$("$OBJDUMP" --triple=hexagon-unknown-unknown -d "$ELF" 2>&1)

# Sanity: section must contain at least one disassembled word.
if ! echo "$DISASM" | grep -qE '^[[:space:]]*[0-9a-f]+:[[:space:]]+[0-9a-f]'; then
    echo "ERROR: llvm-objdump produced no disassembly for $ELF" >&2
    echo "$DISASM" >&2
    exit 1
fi

if [ -z "$BASELINE" ]; then
    echo "$DISASM"
    exit 0
fi

if [ ! -f "$BASELINE" ]; then
    echo "ERROR: baseline not found: $BASELINE" >&2
    exit 1
fi

# Diff: compare only the instruction column (after the bytes), trimming
# whitespace and the `{ ... }` packet braces for a tolerant mnemonic-level
# match.
NORMALIZE() {
    # extract mnemonic-bearing lines, strip address+bytes prefix, strip
    # { and } and trailing spaces.
    grep -E '^[[:space:]]*[0-9a-f]+:' \
        | sed -E 's/^[[:space:]]*[0-9a-f]+:[[:space:]]+[^	]+	//' \
        | sed -E 's/\{|\}//g' \
        | sed -E 's/[[:space:]]+$//' \
        | sed -E 's/^[[:space:]]+//'
}

A_NORM=$(echo "$DISASM" | NORMALIZE)
B_NORM=$(cat "$BASELINE" | NORMALIZE)

if [ "$A_NORM" = "$B_NORM" ]; then
    echo "OK: $ELF matches $BASELINE"
    exit 0
fi

echo "MISMATCH: $ELF vs $BASELINE" >&2
diff <(echo "$A_NORM") <(echo "$B_NORM") >&2 || true
exit 2
