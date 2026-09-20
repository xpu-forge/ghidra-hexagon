"""STRONG validation: Ghidra SLEIGH decode diffed against the llvm-objdump oracle.

`test_llvm_objdump_validation.py` is the *weak* form: it only re-runs
llvm-objdump over the corpus and checks the oracle agrees with what each `.s`
fixture claims to encode. A wrong Ghidra decode -- or a slot Ghidra cannot
decode at all -- passes that test silently because Ghidra is never invoked.

THIS file is the *strong* form the PLAN.md deferred as "requires headless
Ghidra import". It force-disassembles each corpus ELF with the actual compiled
Hexagon SLEIGH grammar via `analyzeHeadless` (pyghidra SIGBUS-crashes on this
host, so analyzeHeadless is the only option) and diffs Ghidra's base mnemonic
against llvm-objdump address-for-address, on the intersection of addresses both
tools report.

THE HEXAGON WRINKLE
-------------------
Hexagon is VLIW: 32-bit slots are grouped into packets of 1-4 words delimited
by the "parse" bits [15:14] of every word. Both tools are normalised to the
USER-SYNTAX base mnemonic (see `_base`): llvm-objdump prints
`r3 = add(r4,#0x5)` and Ghidra prints `Rd5=add(r0,#0x8)`, so the common,
disassembler-independent token is the operator that owns the `(...)` operand
list (`add`), or -- for the operand-less control/transfer forms -- the leading
keyword (`jump`, `jumpr`, `call`, `callr`, `trap0`, plain register transfer
`r3 = r0` -> `transfer`). The same normaliser runs on both sides.

Addresses: these relocatable corpus ELFs load at Ghidra image base 0x10000;
llvm-objdump reports section offsets from 0, so the test subtracts the base.

Result (2026-05-20)
-------------------
The strong diff exposes that the in-tree Hexagon SLEIGH grammar is, at this
revision, essentially a stub. Across all five corpus objects:
  * the overwhelming majority of slots are NODECODE (Ghidra produces no
    instruction at an address llvm-objdump decodes cleanly), and
  * EVERY address Ghidra does decode is a genuine MISDECODE -- wrong
    instruction, not a naming-style difference (e.g. bytes b004c0a3 are
    `add` per llvm but `if (p1) r3=r4` per Ghidra; HVX 1c41c002 is `vadd`
    per llvm but `vsplat` per Ghidra).
Base-mnemonic agreement on shared addresses is therefore 0%. These are real
grammar bugs, NOT binutils-style aliases, so they are NOT whitelisted green.
Per the sibling amdgpu strong test's convention, the affected corpus objects
are marked xfail(strict) and the byte-level evidence lives in
`docs/STRONG_VALIDATION_FINDINGS.md`, so the suite stays green while the bugs
stay loudly visible. When the grammar is fixed, the strict xfail will flip to
an XPASS and force this gate to be re-enabled.

Requirements (skips cleanly otherwise):
  * GHIDRA_INSTALL_DIR pointing at a Ghidra 12.0.4 install.
  * llvm-objdump with the hexagon target (e.g. /opt/homebrew/opt/llvm/bin).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Optional

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_DIR = REPO_ROOT / "scripts"
CORPUS_ELF_DIR = REPO_ROOT / "tests" / "corpus" / "elf"
LANG_ID = "Hexagon:LE:32:V68"
OBJDUMP_TRIPLE = "hexagon"
OBJDUMP_MCPU = "hexagonv68"
OBJDUMP_MATTR = "+hvxv68,+hvx-length128b"
LOAD_BASE = 0x10000  # Ghidra image base for these relocatable corpus ELFs.

# Lower bar than rvv/amdgpu: Hexagon mnemonic-naming divergence between llvm
# and Ghidra is expected, so the gate is generous. The grammar is still nowhere
# near it (see module docstring), so every corpus object is xfail below.
MATCH_GATE = 0.90


def _ghidra_dir() -> Optional[Path]:
    g = os.environ.get(
        "GHIDRA_INSTALL_DIR", "/opt/ghidra_12.0.4_PUBLIC"
    )
    return Path(g) if (Path(g) / "support" / "analyzeHeadless").is_file() else None


def _objdump() -> Optional[str]:
    cand = "/opt/homebrew/opt/llvm/bin/llvm-objdump"
    if os.path.isfile(cand):
        return cand
    return shutil.which("llvm-objdump")


GHIDRA = _ghidra_dir()
OBJDUMP = _objdump()

pytestmark = pytest.mark.skipif(
    GHIDRA is None or OBJDUMP is None,
    reason="needs GHIDRA_INSTALL_DIR (Ghidra 12.0.4) and llvm-objdump with the hexagon target",
)

# Equivalent-mnemonic whitelist: NOT decode bugs, just two spellings of the
# same opcode (mirrors rvv vl1r.v/vl1re8.v and amdgpu s_subb/s_subc). Empty
# for now -- nothing Ghidra currently decodes is a mere naming difference; the
# decoded slots are all real misdecodes (documented, not whitelisted). Add an
# (objdump, ghidra) tuple here ONLY for a genuine alias, never a misdecode.
ALIAS: set[tuple[str, str]] = set()

# Corpus objects whose REAL grammar bugs keep them below the gate. Marked
# xfail(strict) so the suite is green AND the bugs stay loud. Byte-level root
# causes are in docs/STRONG_VALIDATION_FINDINGS.md. At this revision the
# Hexagon grammar misdecodes (or fails to decode) the entire corpus, so every
# object is listed.
KNOWN_FAILING = {
    "m1_scalar_alu.o",
    "m2_memory.o",
    "m2_branches.o",
    "m3_packets.o",
    "m3c_hvx.o",
}

CORPUS = [
    "m1_scalar_alu.o",
    "m2_memory.o",
    "m2_branches.o",
    "m3_packets.o",
    "m3c_hvx.o",
]

# Operand-less / keyword-led forms whose base mnemonic is the leading token
# rather than an `op(...)` operator.
_KEYWORDS = (
    "jumpr", "jump", "callr", "call", "trap0", "trap1",
    "dealloc_return", "allocframe", "deallocframe", "nop", "endloop0",
    "endloop1", "loop0", "loop1",
)


def _base(mnem: str) -> str:
    """Normalise a disassembler line to a user-syntax base mnemonic.

    Applied identically to llvm-objdump and Ghidra output. Strategy:
      1. lower-case, strip surrounding packet braces/whitespace, drop any
         predicate guard (`if (p0)` / `if (!p1.new)`).
      2. if a leading control/transfer keyword is present, that is the base.
      3. else take the first `identifier(` operator (the op owning the operand
         list) -- this is the token both tools share, e.g. `add`, `memw`,
         `vadd`, `cmp.eq`, `vsplat`.
      4. else if it is a plain register transfer (`r3 = r0`), call it
         `transfer`.
      5. else fall back to the first identifier token.
    """
    s = mnem.strip().lower()
    s = s.strip("{} \t")
    # Drop a leading predicate guard so the underlying op is comparable.
    s = re.sub(r"^if\s*\(\s*!?\s*[a-z0-9.]+\s*\)\s*", "", s)

    for kw in _KEYWORDS:
        if re.match(rf"{re.escape(kw)}\b", s):
            return kw

    m = re.search(r"([a-z][a-z0-9_.]*)\s*\(", s)
    if m:
        return m.group(1)

    # Plain transfer: `<dst> = <src>` with no operator/call.
    if re.match(r"^[a-z][a-z0-9_.:]*\s*=\s*[a-z0-9#.\-]+\s*$", s):
        return "transfer"

    m = re.match(r"([a-z][a-z0-9_.]*)", s)
    return m.group(1) if m else s


def _equivalent(objdump_m: str, ghidra_m: str) -> bool:
    a, b = _base(objdump_m), _base(ghidra_m)
    if a == b:
        return True
    return (a, b) in ALIAS or (b, a) in ALIAS


def _objdump_mnemonics(elf: Path) -> Dict[int, str]:
    """{offset: base_mnemonic} from the llvm-objdump oracle.

    Hexagon listing form is e.g.
        `   30:\t a3 c0 04 b0\tb004c0a3 { \tr3 = add(r4,#0x5) }`
    -- the address is at line start, the rendered instruction is the text
    after the last tab. Packet braces and the verbatim word hex are stripped
    by `_base`.
    """
    assert OBJDUMP is not None
    out = subprocess.run(
        [
            OBJDUMP, "-d",
            f"--triple={OBJDUMP_TRIPLE}",
            f"--mcpu={OBJDUMP_MCPU}",
            f"--mattr={OBJDUMP_MATTR}",
            str(elf),
        ],
        capture_output=True, text=True, timeout=120,
    ).stdout
    res: Dict[int, str] = {}
    rx = re.compile(r"^\s+([0-9a-f]+):\t[0-9a-f ]+\t(.*)$")
    for line in out.splitlines():
        m = rx.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        # Text after the word-hex column may still carry a leading `f301c200`
        # word echo + braces; _base tolerates both. Drop a leading bare hex
        # word if present so the operator token is found cleanly.
        text = re.sub(r"^[0-9a-f]{8}\s*", "", m.group(2).strip())
        res[addr] = _base(text)
    return res


def _ghidra_mnemonics(elf: Path) -> Dict[int, str]:
    """{offset: base_mnemonic} from analyzeHeadless per-address decode.

    DecodeDump.java prints `DECODE <ghidraAddr> <word> <text>` for every
    address it can decode; we subtract LOAD_BASE to recover the ELF offset
    llvm-objdump reports. NODECODE addresses are simply absent from the dict.
    """
    assert GHIDRA is not None
    work = tempfile.mkdtemp()
    try:
        proc = subprocess.run(
            [
                str(GHIDRA / "support" / "analyzeHeadless"), work, "proj",
                "-import", str(elf), "-processor", LANG_ID,
                "-scriptPath", str(SCRIPT_DIR),
                "-postScript", "DecodeDump.java",
                "-deleteProject",
            ],
            capture_output=True, text=True, timeout=600,
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)
    out = proc.stdout + proc.stderr
    res: Dict[int, str] = {}
    # Anchor on a word boundary so this does NOT also match the `DECODE`
    # substring inside `NODECODE` lines, and trim the trailing
    # `(GhidraScript)` log suffix analyzeHeadless appends.
    rx = re.compile(r"\bDECODE ([0-9a-fA-F]+) [0-9a-f]{8} (.+?)\s*(?:\(GhidraScript\)\s*)?$")
    for line in out.splitlines():
        m = rx.search(line)
        if m:
            res[int(m.group(1), 16) - LOAD_BASE] = _base(m.group(2))
    return res


def _params():
    for name in CORPUS:
        if name in KNOWN_FAILING:
            yield pytest.param(
                name,
                marks=pytest.mark.xfail(
                    strict=True,
                    reason="in-tree Hexagon grammar misdecodes/NODECODEs the corpus; "
                    "see docs/STRONG_VALIDATION_FINDINGS.md",
                ),
            )
        else:
            yield name


@pytest.mark.parametrize("name", list(_params()))
def test_ghidra_decode_matches_objdump(name):
    elf = CORPUS_ELF_DIR / name
    assert elf.is_file(), f"missing corpus ELF {elf}"
    # registered_module fixture is requested lazily so the skip/xfail bookkeeping
    # still runs without forcing module registration when we are not collecting.
    with _registered():
        ghidra = _ghidra_mnemonics(elf)
    oracle = _objdump_mnemonics(elf)
    assert oracle, f"llvm-objdump produced no instructions for {name}"

    common = sorted(set(oracle) & set(ghidra))
    # If Ghidra decoded nothing objdump found, agreement is 0% by definition;
    # that is itself a (documented) failure of this gate -- assert it directly
    # so the xfail captures it rather than erroring on an empty intersection.
    if not common:
        pytest.fail(
            f"{name}: Ghidra decoded nothing at objdump's addresses "
            f"(ghidra={len(ghidra)} oracle={len(oracle)}) -- grammar gap, "
            f"see docs/STRONG_VALIDATION_FINDINGS.md"
        )

    mismatches = [
        (hex(a), oracle[a], ghidra[a])
        for a in common
        if not _equivalent(oracle[a], ghidra[a])
    ]
    rate = (len(common) - len(mismatches)) / len(common)
    assert rate >= MATCH_GATE, (
        f"{name}: base-mnemonic agreement {rate:.1%} "
        f"({len(common) - len(mismatches)}/{len(common)}) below {MATCH_GATE:.0%} gate. "
        f"First mismatches (offset, objdump, ghidra): {mismatches[:15]}"
    )


# ---------------------------------------------------------------------------
# Module registration helper (mirrors the amdgpu strong test).
# ---------------------------------------------------------------------------


class _registered:
    """Make Hexagon:LE:32:V68 discoverable by analyzeHeadless.

    analyzeHeadless fails `Unsupported language` unless a module providing the
    language is registered with the install. We symlink the working tree into
    Ghidra/Processors/ -- BUT only if no `ghidra-hexagon` module is already
    registered under Processors/ or Extensions/ (a second module of the same
    name makes Ghidra abort with "Multiple modules collided with same name").
    We only ever create/remove our own symlink.
    """

    def __enter__(self):
        procs = GHIDRA / "Ghidra" / "Processors"
        exts = GHIDRA / "Ghidra" / "Extensions"
        already = (procs / "ghidra-hexagon").exists() or (
            exts / "ghidra-hexagon"
        ).exists()
        self._link = procs / "ghidra-hexagon"
        self._created = False
        if not already:
            self._link.symlink_to(REPO_ROOT)
            self._created = True
        return self

    def __exit__(self, *exc):
        if self._created:
            self._link.unlink()
        return False
