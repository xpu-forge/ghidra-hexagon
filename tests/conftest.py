"""Pytest fixtures for the Hexagon Ghidra extension tests."""

import os
import struct
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
_GHIDRA_ENV = os.environ.get("GHIDRA_INSTALL_DIR")
GHIDRA_INSTALL_DIR = Path(_GHIDRA_ENV) if _GHIDRA_ENV else None


@pytest.fixture(scope="session")
def ghidra_install_dir():
    if GHIDRA_INSTALL_DIR is None:
        pytest.skip("GHIDRA_INSTALL_DIR is not set")
    if not (GHIDRA_INSTALL_DIR / "support" / "sleigh").exists():
        pytest.skip(f"Ghidra not at {GHIDRA_INSTALL_DIR}")
    return GHIDRA_INSTALL_DIR


@pytest.fixture(scope="session")
def sleigh_languages_dir():
    return REPO_ROOT / "data" / "languages"


@pytest.fixture
def corpus_dir():
    """Path to the test corpus directory."""
    return REPO_ROOT / "tests" / "corpus"


@pytest.fixture
def synthetic_hexagon_packet(tmp_path):
    """Generate a synthetic 4-slot Hexagon packet for testing.

    Returns a path to a raw binary containing:
        slot 0: add R3, R2, R1     parse=01 (not end)
        slot 1: sub R4, R3, R2     parse=01 (not end)
        slot 2: and R5, R4, R3     parse=01 (not end)
        slot 3: or  R6, R5, R4     parse=11 (END)
    """
    def encode(iclass, op_alu_form, op_alu_func, Rd, Rs, Rt, parse):
        word = (iclass & 0xF) << 28
        word |= (op_alu_form & 0x7) << 25
        word |= (op_alu_func & 0xF) << 21
        word |= (Rs & 0x1F) << 16
        word |= (parse & 0x3) << 14
        word |= (Rt & 0x1F) << 8
        word |= (Rd & 0x1F)
        return struct.pack("<I", word)

    data = (
        encode(0xF, 0, 0, Rd=3, Rs=2, Rt=1, parse=0b01)  # add R3 = R2+R1
        + encode(0xF, 0, 1, Rd=4, Rs=3, Rt=2, parse=0b01)  # sub R4 = R3-R2
        + encode(0xF, 0, 2, Rd=5, Rs=4, Rt=3, parse=0b01)  # and R5 = R4&R3
        + encode(0xF, 0, 3, Rd=6, Rs=5, Rt=4, parse=0b11)  # or  R6 = R5|R4 (PKT-END)
    )

    p = tmp_path / "packet.bin"
    p.write_bytes(data)
    return str(p)


@pytest.fixture
def synthetic_hexagon_elf(tmp_path):
    """Generate a minimal EM_QDSP6 ELF32 with a small .text section."""
    EM_QDSP6 = 164
    ET_EXEC = 2

    # 2 instructions, parse=01 then parse=11.
    instr1 = struct.pack("<I",
                         (0xF << 28) | (0 << 25) | (0 << 21)  # iclass=F, form=0, func=0 (add)
                         | (2 << 16) | (0b01 << 14) | (1 << 8) | 3)
    instr2 = struct.pack("<I",
                         (0xF << 28) | (0 << 25) | (1 << 21)  # sub
                         | (3 << 16) | (0b11 << 14) | (2 << 8) | 4)
    text_data = instr1 + instr2

    shstrtab = b"\x00.text\x00.shstrtab\x00"
    text_name_off = 1
    shstrtab_name_off = 7

    ehdr_size = 52
    text_offset = ehdr_size
    shstrtab_offset = text_offset + len(text_data)
    shdr_offset = shstrtab_offset + len(shstrtab)
    # align to 4 bytes
    pad = (4 - (shdr_offset % 4)) % 4
    shdr_offset += pad
    shdr_size = 40  # ELF32 Shdr

    ehdr = b"\x7fELF"  # magic
    ehdr += b"\x01"    # ELFCLASS32
    ehdr += b"\x01"    # little-endian
    ehdr += b"\x01"    # EV_CURRENT
    ehdr += b"\x00"    # ELFOSABI_NONE
    ehdr += b"\x00" * 8  # padding
    ehdr += struct.pack("<H", ET_EXEC)
    ehdr += struct.pack("<H", EM_QDSP6)
    ehdr += struct.pack("<I", 1)        # e_version
    ehdr += struct.pack("<I", 0)        # e_entry
    ehdr += struct.pack("<I", 0)        # e_phoff
    ehdr += struct.pack("<I", shdr_offset)
    ehdr += struct.pack("<I", 0)        # e_flags
    ehdr += struct.pack("<H", ehdr_size)
    ehdr += struct.pack("<H", 0)        # e_phentsize
    ehdr += struct.pack("<H", 0)        # e_phnum
    ehdr += struct.pack("<H", shdr_size)
    ehdr += struct.pack("<H", 3)        # e_shnum (null + .text + shstrtab)
    ehdr += struct.pack("<H", 2)        # e_shstrndx

    SHT_NULL = 0
    SHT_PROGBITS = 1
    SHT_STRTAB = 3
    SHF_ALLOC = 2
    SHF_EXECINSTR = 4

    null_shdr = struct.pack("<IIIIIIIIII", 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0)
    text_shdr = struct.pack("<IIIIIIIIII",
                            text_name_off, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR,
                            0x1000, text_offset, len(text_data),
                            0, 0, 4, 0)
    str_shdr = struct.pack("<IIIIIIIIII",
                           shstrtab_name_off, SHT_STRTAB, 0,
                           0, shstrtab_offset, len(shstrtab),
                           0, 0, 1, 0)

    elf = ehdr + text_data + shstrtab + (b"\x00" * pad) + null_shdr + text_shdr + str_shdr
    path = tmp_path / "test_hexagon.elf"
    path.write_bytes(elf)
    return str(path)
