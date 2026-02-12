#!/bin/bash
# dump_ghidra_disasm.sh
#
# Drive `$GHIDRA_INSTALL_DIR/support/analyzeHeadless` to produce a textual
# disassembly listing for one ELF, intended as the comparison baseline
# against `validate_against_llvm.sh` output.
#
# Usage:
#   ./scripts/dump_ghidra_disasm.sh <elf-path> [<output-path>]
#
# Without an output path, the listing is written next to the ELF as
# `<elf-basename>.ghidra.txt` (drop the .o extension first).
#
# Environment:
#   GHIDRA_INSTALL_DIR -- must point at a Ghidra install with the
#                        hexagon language pack built (sleigh -a passed).
#
# Exit codes:
#   0  listing written
#   1  GHIDRA_INSTALL_DIR missing or analyzeHeadless errored

set -euo pipefail

ELF="${1:-}"
if [ -z "$ELF" ]; then
    echo "Usage: $0 <elf-path> [<output-path>]" >&2
    exit 1
fi
if [ ! -f "$ELF" ]; then
    echo "ERROR: ELF not found: $ELF" >&2
    exit 1
fi

if [ -z "${GHIDRA_INSTALL_DIR:-}" ]; then
    echo "ERROR: GHIDRA_INSTALL_DIR not set" >&2
    exit 1
fi

HEADLESS="$GHIDRA_INSTALL_DIR/support/analyzeHeadless"
if [ ! -x "$HEADLESS" ]; then
    echo "ERROR: analyzeHeadless not at $HEADLESS" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

BASE=$(basename "$ELF")
BASE_NOEXT="${BASE%.o}"
BASE_NOEXT="${BASE_NOEXT%.elf}"

OUT="${2:-$(dirname "$ELF")/${BASE_NOEXT}.ghidra.txt}"

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

# PrintDisassembly is the project's listing-dump script; it writes to a
# file named `disasm.txt` in the project directory.
"$HEADLESS" \
    "$TMPDIR" \
    HexagonValidate \
    -import "$ELF" \
    -processor "Hexagon:LE:32:v66" \
    -scriptPath "$REPO_DIR/scripts" \
    -postScript PrintDisassembly.java "$OUT" \
    -deleteProject \
    -overwrite \
    > "$TMPDIR/headless.log" 2>&1 || {
        echo "ERROR: analyzeHeadless failed; log follows" >&2
        cat "$TMPDIR/headless.log" >&2
        exit 1
    }

if [ ! -s "$OUT" ]; then
    echo "ERROR: analyzeHeadless produced no listing at $OUT" >&2
    echo "Headless log:" >&2
    cat "$TMPDIR/headless.log" >&2
    exit 1
fi

echo "Wrote $OUT"
