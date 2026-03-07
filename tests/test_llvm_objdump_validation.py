"""Reference-disassembler validation via llvm-objdump.

These tests gate regression on the M1/M2/M3a corpus by re-running
`llvm-objdump --triple=hexagon-unknown-unknown -d` against the assembled
.o snapshots under tests/corpus/elf and asserting that the disassembly
contains the mnemonics each fixture is supposed to exercise.

This is the "weak" form of the harness: it verifies that the oracle
itself agrees with what the .s file claims to encode. The stronger form
(mnemonic-level diff against Ghidra's own analyzeHeadless listing) is
documented in scripts/validate_against_llvm.sh + dump_ghidra_disasm.sh
but skipped here unless GHIDRA_INSTALL_DIR is set AND the headless run
succeeds -- analyzeHeadless boots a JVM and slows the test suite by ~30
seconds, so it stays opt-in.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_ELF_DIR = REPO_ROOT / "tests" / "corpus" / "elf"


def _llvm_bin() -> Path | None:
    """Locate the Homebrew LLVM bin directory if available."""
    override = os.environ.get("LLVM_BIN")
    if override:
        p = Path(override)
        if (p / "llvm-objdump").exists():
            return p
    brew = shutil.which("brew")
    if brew:
        try:
            prefix = subprocess.run(
                [brew, "--prefix", "llvm"],
                check=True, capture_output=True, text=True, timeout=10,
            ).stdout.strip()
            cand = Path(prefix) / "bin"
            if (cand / "llvm-objdump").exists():
                return cand
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
    found = shutil.which("llvm-objdump")
    if found:
        return Path(found).parent
    return None


LLVM_BIN = _llvm_bin()


def _objdump_supports_hexagon(objdump: Path) -> bool:
    """Probe llvm-objdump (or its llc sibling) for the hexagon target."""
    try:
        r = subprocess.run(
            [str(objdump), "--version"],
            capture_output=True, text=True, timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    if "hexagon" in r.stdout.lower():
        return True
    # llvm-objdump --version doesn't always list targets; fall back to llc.
    llc = objdump.parent / "llc"
    if llc.exists():
        try:
            r2 = subprocess.run(
                [str(llc), "--version"],
                capture_output=True, text=True, timeout=10,
            )
            return "hexagon" in r2.stdout.lower()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
    return False


pytestmark = pytest.mark.skipif(
    LLVM_BIN is None or not _objdump_supports_hexagon(LLVM_BIN / "llvm-objdump"),
    reason="llvm-objdump with hexagon target not available",
)


def _objdump(elf_path: Path) -> str:
    """Run llvm-objdump on a corpus ELF and return stdout."""
    assert LLVM_BIN is not None  # mypy / pyright hint -- skipif gates this
    r = subprocess.run(
        [
            str(LLVM_BIN / "llvm-objdump"),
            "--triple=hexagon-unknown-unknown",
            "-d",
            str(elf_path),
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, (
        f"llvm-objdump failed on {elf_path}:\n"
        f"stdout:\n{r.stdout}\nstderr:\n{r.stderr}"
    )
    return r.stdout


def _objdump_hvx(elf_path: Path) -> str:
    """Run llvm-objdump on an HVX corpus ELF and return stdout.

    HVX disassembly requires `--mcpu=hexagonv66 --mattr=+hvxv66,+hvx-length128b`
    on top of the base hexagon triple; without those flags llvm-objdump
    prints every HVX slot as `<unknown>` (the words decode correctly at the
    raw level but the disassembler refuses to render the mnemonic).
    """
    assert LLVM_BIN is not None
    r = subprocess.run(
        [
            str(LLVM_BIN / "llvm-objdump"),
            "--triple=hexagon-unknown-unknown",
            "--mcpu=hexagonv66",
            "--mattr=+hvxv66,+hvx-length128b",
            "-d",
            str(elf_path),
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, (
        f"llvm-objdump failed on {elf_path}:\n"
        f"stdout:\n{r.stdout}\nstderr:\n{r.stderr}"
    )
    return r.stdout


# ---------------------------------------------------------------------------
# Sanity: every fixture exists and produces non-empty disassembly.
# ---------------------------------------------------------------------------


CORPUS = [
    "m1_scalar_alu.o",
    "m2_memory.o",
    "m2_branches.o",
    "m3_packets.o",
    "m3c_hvx.o",
]


@pytest.mark.parametrize("elf_name", CORPUS)
def test_corpus_file_exists(elf_name: str) -> None:
    assert (CORPUS_ELF_DIR / elf_name).is_file(), (
        f"Missing corpus file: {elf_name}. "
        f"Regenerate via: llvm-mc --triple=hexagon-unknown-unknown -filetype=obj "
        f"tests/corpus/asm/{elf_name.replace('.o', '.s')} -o tests/corpus/elf/{elf_name}"
    )


@pytest.mark.parametrize("elf_name", CORPUS)
def test_corpus_disassembles(elf_name: str) -> None:
    out = _objdump(CORPUS_ELF_DIR / elf_name)
    assert "Disassembly of section .text:" in out
    # at least one disassembled word in the .text section
    assert "00000000 <_start>:" in out


# ---------------------------------------------------------------------------
# Per-fixture mnemonic coverage.
# ---------------------------------------------------------------------------


M1_MNEMONICS = [
    "= add(",
    "= sub(",
    "= and(",
    "= or(",
    "= xor(",
    "= asl(",
    "= asr(",
    "= lsr(",
    "= mpyi(",
]


def test_m1_scalar_alu_mnemonics() -> None:
    out = _objdump(CORPUS_ELF_DIR / "m1_scalar_alu.o")
    missing = [m for m in M1_MNEMONICS if m not in out]
    assert not missing, (
        f"m1 fixture missing expected mnemonics: {missing}\n\n{out}"
    )


M2_MEMORY_MNEMONICS = [
    "= memw(",
    "= memh(",
    "= memuh(",
    "= memb(",
    "= memub(",
    "memw(",       # store side
    "= memw_locked(",
    "memw_rl(",
]


def test_m2_memory_mnemonics() -> None:
    out = _objdump(CORPUS_ELF_DIR / "m2_memory.o")
    missing = [m for m in M2_MEMORY_MNEMONICS if m not in out]
    assert not missing, (
        f"m2_memory missing expected mnemonics: {missing}\n\n{out}"
    )


M2_BRANCH_MNEMONICS = [
    "jump 0x",       # unconditional direct jump
    "call 0x",       # direct call
    "jumpr r31",     # indirect jump via lr
    "callr r0",      # indirect call
    "if (p0) jump",  # predicated
    "if (!p0) jump",
    "jump:t",
    "jump:nt",
    ".new) jump",
    "trap0(",
]


def test_m2_branches_mnemonics() -> None:
    out = _objdump(CORPUS_ELF_DIR / "m2_branches.o")
    missing = [m for m in M2_BRANCH_MNEMONICS if m not in out]
    assert not missing, (
        f"m2_branches missing expected mnemonics: {missing}\n\n{out}"
    )


def test_m3_packets_contain_multi_slot() -> None:
    """Multi-slot packets disassemble with `{` opening on one line and the
    closing `}` only on the final slot of the packet."""
    out = _objdump(CORPUS_ELF_DIR / "m3_packets.o")
    # Count braces -- every packet has exactly one open and one close.
    open_braces = out.count("{")
    close_braces = out.count("}")
    assert open_braces == close_braces, (
        f"Unbalanced braces in m3 disasm: {open_braces} open vs "
        f"{close_braces} close\n\n{out}"
    )
    # At least one packet must have an internal newline (multi-slot).
    # In llvm-objdump output multi-slot packets render the opening `{` on
    # the first line and the closing `}` on a later line; single-slot
    # packets put both on the same line.
    lines = out.splitlines()
    multi_slot_count = 0
    in_packet = False
    for line in lines:
        if "{" in line and "}" not in line:
            in_packet = True
            multi_slot_count += 1
        elif "}" in line and "{" not in line and in_packet:
            in_packet = False
    assert multi_slot_count >= 4, (
        f"Expected >=4 multi-slot packets in m3 fixture, saw {multi_slot_count}\n\n{out}"
    )


def test_m3_packets_intra_packet_raw() -> None:
    """The canonical RAW packet `{ R0 = add(R1, R2); R3 = R0 }` must
    appear in the m3 fixture as a 2-slot packet."""
    out = _objdump(CORPUS_ELF_DIR / "m3_packets.o")
    assert "r0 = add(r1,r2)" in out
    # The second slot of that packet reads R0 as a transfer source.
    # Find the packet that opens with `r0 = add(r1,r2)` and check the
    # next line is `r3 = r0`.
    lines = out.splitlines()
    found_raw = False
    for i, line in enumerate(lines):
        if "{" in line and "r0 = add(r1,r2)" in line:
            if i + 1 < len(lines) and "r3 = r0" in lines[i + 1]:
                found_raw = True
                break
    assert found_raw, (
        "Did not find the intra-packet RAW pattern "
        f"`{{ r0 = add(r1,r2); r3 = r0 }}` in m3 disasm:\n\n{out}"
    )


# ---------------------------------------------------------------------------
# M3c: HVX corpus mnemonic coverage. HVX disassembly is gated on the +hvxv66
# / +hvx-length128b mattr flags, so this section uses _objdump_hvx instead of
# the plain _objdump helper.
# ---------------------------------------------------------------------------

M3C_HVX_MNEMONICS = [
    "= vmem(",            # vector load
    "vmem(",              # vector load + vector store both start with vmem(
    "= vmemu(",           # unaligned vector load
    "= vadd(",            # element-typed add (.b/.h/.w)
    "= vsub(",
    "= vand(",
    "= vor(",
    "= vxor(",
    "= vnot(",
    "= vcmp.eq(",         # vector compare into Q
    "= vcmp.gt(",
    "= vmux(",            # vector mux
    "= vasl(",            # vector shifts
    "= vmpyi(",           # vector multiply (lane-precise)
    "= vsplat(",          # scalar broadcast
    ".w",                 # element-type suffix appears at least once
    ".h",
    ".b",
    "v0",                 # vector regs decode
    "q0",                 # vector predicate regs decode
]


def test_m3c_hvx_mnemonics() -> None:
    """Every HVX mnemonic the M3c corpus exercises must round-trip through
    llvm-objdump (which is the validation oracle for this module). If a
    mnemonic is missing, either the .s source drifted or the toolchain's
    HVX disassembly support regressed."""
    out = _objdump_hvx(CORPUS_ELF_DIR / "m3c_hvx.o")
    missing = [m for m in M3C_HVX_MNEMONICS if m not in out]
    assert not missing, (
        f"m3c_hvx fixture missing expected HVX mnemonics: {missing}\n\n{out}"
    )


def test_m3c_hvx_packet_braces_balanced() -> None:
    """Every single-slot HVX packet renders as `{ ... }` on one line; the
    open and close brace counts must match exactly."""
    out = _objdump_hvx(CORPUS_ELF_DIR / "m3c_hvx.o")
    open_braces = out.count("{")
    close_braces = out.count("}")
    assert open_braces == close_braces, (
        f"Unbalanced braces in m3c_hvx disasm: {open_braces} open vs "
        f"{close_braces} close\n\n{out}"
    )
    # At least 18 distinct HVX slots (matches the .s source line count).
    assert open_braces >= 18, (
        f"Expected >=18 HVX packets in m3c_hvx, saw {open_braces}\n\n{out}"
    )
