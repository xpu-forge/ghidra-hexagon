#!/bin/bash
# Validate Sleigh compilation for all Hexagon language specs.
# Usage: ./scripts/validate_sleigh.sh

set -e

if [ -z "$GHIDRA_INSTALL_DIR" ]; then
    echo "ERROR: GHIDRA_INSTALL_DIR not set"
    exit 1
fi

SLEIGH="$GHIDRA_INSTALL_DIR/support/sleigh"
LANG_DIR="data/languages"
SPECS=(
    hexagon_v66
    hexagon_v68
    hexagon_v69
    hexagon_v73
    hexagon_v75
)

echo "Validating Sleigh specs..."
PASS=0
FAIL=0

for spec in "${SPECS[@]}"; do
    echo -n "  $spec.slaspec ... "
    if $SLEIGH "$LANG_DIR/${spec}.slaspec" "$LANG_DIR/${spec}.sla" 2>/dev/null; then
        echo "OK"
        PASS=$((PASS+1))
    else
        echo "FAIL"
        FAIL=$((FAIL+1))
    fi
done

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ] && exit 0 || exit 1
