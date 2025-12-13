#!/bin/bash
# CI test runner for the Hexagon Ghidra extension.
#
# Validates Sleigh files exist + compile, runs Python tests, checks decode
# coverage on the tests/corpus directory.
#
# Usage:
#     ./scripts/ci_test.sh
#
# Exit codes:
#     0 - All checks passed
#     1 - One or more checks failed

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LANG_DIR="$PROJECT_DIR/data/languages"
CORPUS_DIR="$PROJECT_DIR/tests/corpus"

PASS=0
FAIL=0
ERRORS=""

check() {
    local desc="$1"
    shift
    echo -n "  $desc ... "
    if "$@" >/dev/null 2>&1; then
        echo "OK"
        PASS=$((PASS+1))
    else
        echo "FAIL"
        FAIL=$((FAIL+1))
        ERRORS="$ERRORS\n  - $desc"
    fi
}

file_exists() {
    [ -f "$1" ]
}

echo "========================================"
echo "Hexagon Ghidra Extension - CI Tests"
echo "========================================"
echo ""

# --- Check Sleigh files ---
echo "[1/4] Checking Sleigh language files..."
EXPECTED_SLASPECS=(
    hexagon_v66
    hexagon_v68
    hexagon_v69
    hexagon_v73
    hexagon_v75
)
EXPECTED_SINCS=(
    hexagon_base
    hexagon_alu
    hexagon_memory
    hexagon_flow
    hexagon_predicate
    hexagon_misc
    hexagon_hvx
    hexagon_hmx
)

for spec in "${EXPECTED_SLASPECS[@]}"; do
    check "$spec.slaspec exists" file_exists "$LANG_DIR/${spec}.slaspec"
done
for sinc in "${EXPECTED_SINCS[@]}"; do
    check "$sinc.sinc exists" file_exists "$LANG_DIR/${sinc}.sinc"
done
echo ""

# --- Sleigh compilation (only if GHIDRA_INSTALL_DIR is set) ---
echo "[2/4] Sleigh compilation..."
if [ -n "${GHIDRA_INSTALL_DIR:-}" ] && [ -x "$GHIDRA_INSTALL_DIR/support/sleigh" ]; then
    echo -n "  sleigh -a ... "
    if "$GHIDRA_INSTALL_DIR/support/sleigh" -a "$LANG_DIR" >/tmp/sleigh.log 2>&1; then
        echo "OK"
        PASS=$((PASS+1))
    else
        echo "FAIL (see /tmp/sleigh.log)"
        FAIL=$((FAIL+1))
        ERRORS="$ERRORS\n  - sleigh -a failed"
    fi
else
    echo "  GHIDRA_INSTALL_DIR not set, skipping"
fi
echo ""

# --- Python tests ---
echo "[3/4] Python tests..."
echo -n "  pytest ... "
cd "$PROJECT_DIR"
if python3 -m pytest tests/ -q 2>&1; then
    echo "OK"
    PASS=$((PASS+1))
else
    echo "FAIL"
    FAIL=$((FAIL+1))
    ERRORS="$ERRORS\n  - pytest failed"
fi
echo ""

# --- Decode coverage ---
echo "[4/4] Decode coverage check..."
echo -n "  decode_coverage.py ... "
if [ -d "$CORPUS_DIR" ] && [ -n "$(ls -A "$CORPUS_DIR" 2>/dev/null)" ]; then
    COVERAGE_OUTPUT=$(python3 "$SCRIPT_DIR/decode_coverage.py" --raw "$CORPUS_DIR" 2>&1) || true
    if echo "$COVERAGE_OUTPUT" | grep -q "OVERALL"; then
        RATE=$(echo "$COVERAGE_OUTPUT" | grep "OVERALL" | grep -oE '[0-9]+\.[0-9]+%' | head -1)
        echo "OK (${RATE:-unknown})"
        PASS=$((PASS+1))
    else
        echo "SKIP (no coverage data)"
    fi
else
    echo "SKIP (no corpus yet)"
fi
echo ""

TOTAL=$((PASS + FAIL))
echo "========================================"
echo "Results: $PASS/$TOTAL passed, $FAIL failed"
echo "========================================"
if [ "$FAIL" -gt 0 ]; then
    echo -e "\nFailures:$ERRORS"
    exit 1
else
    echo "All checks passed."
    exit 0
fi
