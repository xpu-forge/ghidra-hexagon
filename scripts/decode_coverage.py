#!/usr/bin/env python3
"""Track decode coverage of Hexagon instructions in ELF / raw firmware.

Walks .text sections of EM_QDSP6 (164) ELF files (or any flat 32-bit-aligned
binary when given --raw) and checks what percentage of 32-bit slots have a
known ICLASS in docs/opcodes.csv.

Hexagon decoding here is approximate: we extract the high 4 bits (ICLASS)
of every 32-bit little-endian word and compare against the set of ICLASS
values populated in this scaffold (0x1, 0x2, 0x5, 0x6, 0x7, 0x9, 0xA, 0xB,
0xE, 0xF). The unknown set therefore upper-bounds true UNKNOWN instructions;
when the per-instruction sub-opcode model lands in M2, this will tighten.

Usage:
    python3 decode_coverage.py [tests/corpus/]
    python3 decode_coverage.py --raw firmware.bin    # treat file as raw 32-bit stream
    python3 decode_coverage.py --csv-output           # CSV-only output
"""

import argparse
import csv
import os
import struct
import sys

EM_QDSP6 = 164
ELF_MAGIC = b"\x7fELF"

# ICLASS values populated by this scaffold (see hexagon_*.sinc).
KNOWN_ICLASSES = {0x1, 0x2, 0x5, 0x6, 0x7, 0x9, 0xA, 0xB, 0xE, 0xF}


def load_opcode_table(csv_path):
    """Load known ICLASS values from docs/opcodes.csv. Returns set of ints."""
    iclasses = set()
    if not os.path.exists(csv_path):
        return iclasses
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                iclasses.add(int(row["hex"], 16))
            except (ValueError, KeyError):
                continue
    return iclasses


def parse_elf_sections(data):
    """Parse ELF32 headers for EM_QDSP6 and return (machine, sections)."""
    if len(data) < 52 or data[:4] != ELF_MAGIC:
        return None, []
    ei_class = data[4]
    if ei_class != 1:  # Must be ELF32 for Hexagon
        return None, []
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != EM_QDSP6:
        return None, []

    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize = struct.unpack_from("<H", data, 46)[0]
    e_shnum = struct.unpack_from("<H", data, 48)[0]
    e_shstrndx = struct.unpack_from("<H", data, 50)[0]

    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 40:
        return e_machine, []

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + 40 > len(data):
            break
        sh_name_off = struct.unpack_from("<I", data, off)[0]
        sh_type = struct.unpack_from("<I", data, off + 4)[0]
        sh_flags = struct.unpack_from("<I", data, off + 8)[0]
        sh_offset = struct.unpack_from("<I", data, off + 16)[0]
        sh_size = struct.unpack_from("<I", data, off + 20)[0]
        sections.append((sh_name_off, sh_type, sh_flags, sh_offset, sh_size))

    strtab = b""
    if e_shstrndx < len(sections):
        _, _, _, st_off, st_size = sections[e_shstrndx]
        strtab = data[st_off:st_off + st_size]

    named = []
    for sh_name_off, sh_type, sh_flags, sh_offset, sh_size in sections:
        end = strtab.find(b"\x00", sh_name_off)
        name = strtab[sh_name_off:end].decode("ascii", errors="replace") if end > sh_name_off else ""
        named.append((name, sh_type, sh_flags, sh_offset, sh_size))
    return e_machine, named


def walk_slots(data, offset, size):
    """Yield (slot_offset, iclass, parse_bits) for each 32-bit slot."""
    pos = 0
    while pos + 4 <= size:
        if offset + pos + 4 > len(data):
            break
        word = struct.unpack_from("<I", data, offset + pos)[0]
        iclass = (word >> 28) & 0xF
        parse = (word >> 14) & 0x3
        yield (pos, iclass, parse)
        pos += 4


def analyze_file(filepath, known_iclasses, raw=False):
    """Return (filename, total, decoded, unknown_iclasses_set)."""
    try:
        with open(filepath, "rb") as f:
            data = f.read()
    except OSError:
        return None

    text_ranges = []
    if raw:
        text_ranges.append(("(raw)", 0, len(data)))
    else:
        machine, sections = parse_elf_sections(data)
        if machine is None:
            return None
        for name, sh_type, sh_flags, sh_offset, sh_size in sections:
            is_text = name.startswith(".text") and sh_type == 1
            if not is_text:
                continue
            text_ranges.append((name, sh_offset, sh_size))

    total = 0
    decoded = 0
    unknown = set()
    for _, sh_off, sh_sz in text_ranges:
        for _, iclass, _ in walk_slots(data, sh_off, sh_sz):
            total += 1
            if iclass in known_iclasses:
                decoded += 1
            else:
                unknown.add(iclass)
    return (os.path.basename(filepath), total, decoded, unknown)


def main():
    parser = argparse.ArgumentParser(
        description="Track decode coverage of Hexagon instructions."
    )
    parser.add_argument("directory", nargs="?", default="tests/corpus",
                        help="Directory or single file (default: tests/corpus)")
    parser.add_argument("--csv-output", action="store_true",
                        help="Output results as CSV")
    parser.add_argument("--opcodes", default=None,
                        help="Path to opcodes.csv (default: docs/opcodes.csv)")
    parser.add_argument("--raw", action="store_true",
                        help="Treat input as raw 32-bit-aligned firmware, not ELF")
    args = parser.parse_args()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    project_dir = os.path.dirname(script_dir)

    opcodes_path = args.opcodes or os.path.join(project_dir, "docs", "opcodes.csv")
    iclasses = load_opcode_table(opcodes_path) or KNOWN_ICLASSES

    target = args.directory
    if not os.path.isabs(target):
        target = os.path.join(project_dir, target)

    if os.path.isfile(target):
        files = [target]
    elif os.path.isdir(target):
        files = sorted(os.path.join(target, f) for f in os.listdir(target)
                       if not f.startswith("."))
    else:
        print(f"Error: not found: {target}", file=sys.stderr)
        sys.exit(1)

    grand_total = 0
    grand_decoded = 0
    results = []
    all_unknown = set()

    for path in files:
        result = analyze_file(path, iclasses, raw=args.raw)
        if result is None:
            continue
        name, total, decoded, unknown = result
        if total == 0:
            continue
        rate = 100.0 * decoded / total
        results.append((name, total, decoded, rate, unknown))
        grand_total += total
        grand_decoded += decoded
        all_unknown |= unknown

    if args.csv_output:
        writer = csv.writer(sys.stdout)
        writer.writerow(["file", "total_slots", "decoded", "unknown", "decode_rate_pct"])
        for name, total, decoded, rate, unknown in results:
            writer.writerow([name, total, decoded, total - decoded, f"{rate:.1f}"])
        if grand_total > 0:
            writer.writerow([
                "TOTAL", grand_total, grand_decoded,
                grand_total - grand_decoded,
                f"{100.0 * grand_decoded / grand_total:.1f}",
            ])
        return

    print("Hexagon Decode Coverage Report")
    print(f"Opcodes table: {len(iclasses)} known ICLASS values from {opcodes_path}")
    print("=" * 72)
    print(f"{'File':<40s} {'Slots':>6s} {'Known':>6s} {'Unk':>5s} {'Rate':>7s}")
    print("-" * 72)
    for name, total, decoded, rate, unknown in results:
        unk = total - decoded
        print(f"{name:<40s} {total:>6d} {decoded:>6d} {unk:>5d} {rate:>6.1f}%")
    print("=" * 72)
    if grand_total > 0:
        grand_rate = 100.0 * grand_decoded / grand_total
        grand_unk = grand_total - grand_decoded
        print(f"{'OVERALL':<40s} {grand_total:>6d} {grand_decoded:>6d} "
              f"{grand_unk:>5d} {grand_rate:>6.1f}%")
    else:
        print("No instruction slots found.")

    if all_unknown:
        print(f"\nUnknown ICLASS values encountered: "
              f"{', '.join(f'0x{o:X}' for o in sorted(all_unknown))}")


if __name__ == "__main__":
    main()
