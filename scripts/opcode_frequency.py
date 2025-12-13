#!/usr/bin/env python3
"""Analyze ICLASS frequency distribution across Hexagon firmware files.

Walks 32-bit-aligned slots in all input files (ELF EM_QDSP6 .text sections
when not --raw, or the full file when --raw) and reports per-ICLASS counts.

Usage:
    python3 opcode_frequency.py [tests/corpus/]
    python3 opcode_frequency.py --csv
    python3 opcode_frequency.py --top 16
"""

import argparse
import csv
import os
import struct
import sys
from collections import Counter

EM_QDSP6 = 164
ELF_MAGIC = b"\x7fELF"

ICLASS_NAMES = {
    0x0: "(reserved/duplex-low)",
    0x1: "HVX",
    0x2: "HMX",
    0x3: "ext/imm",
    0x4: "NV / new-value",
    0x5: "J (jumpr/callr/trap)",
    0x6: "CR (hwloop/system)",
    0x7: "ALU64-immediate (tfri)",
    0x8: "S (store extended)",
    0x9: "ALLOC (frame)",
    0xA: "LD/ST (memw/memh/memb)",
    0xB: "Predicate (cmp/tfr)",
    0xC: "ALU64 (Rdd ops)",
    0xD: "ALU64 (Rdd ops, alt)",
    0xE: "XTYPE_M (mpyi)",
    0xF: "XTYPE_ALU (add/sub/and/or/xor/shifts)",
}


def load_opcode_names(project_dir):
    """Load mnemonic names keyed by ICLASS from docs/opcodes.csv."""
    names_by_iclass = {}
    csv_path = os.path.join(project_dir, "docs", "opcodes.csv")
    if not os.path.exists(csv_path):
        return names_by_iclass
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                ic = int(row["hex"], 16)
                names_by_iclass.setdefault(ic, []).append(row["mnemonic"])
            except (ValueError, KeyError):
                continue
    return names_by_iclass


def extract_slots(data, raw=False):
    """Yield (iclass, parse_bits) for every 32-bit slot in input."""
    if raw:
        ranges = [(0, len(data))]
    else:
        if len(data) < 52 or data[:4] != ELF_MAGIC:
            return
        if data[4] != 1:  # ELFCLASS32
            return
        e_machine = struct.unpack_from("<H", data, 18)[0]
        if e_machine != EM_QDSP6:
            return

        e_shoff = struct.unpack_from("<I", data, 32)[0]
        e_shentsize = struct.unpack_from("<H", data, 46)[0]
        e_shnum = struct.unpack_from("<H", data, 48)[0]
        e_shstrndx = struct.unpack_from("<H", data, 50)[0]
        if e_shoff == 0 or e_shnum == 0:
            return

        sections = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 40 > len(data):
                break
            sh_name_off = struct.unpack_from("<I", data, off)[0]
            sh_type = struct.unpack_from("<I", data, off + 4)[0]
            sh_offset = struct.unpack_from("<I", data, off + 16)[0]
            sh_size = struct.unpack_from("<I", data, off + 20)[0]
            sections.append((sh_name_off, sh_type, sh_offset, sh_size))

        strtab = b""
        if e_shstrndx < len(sections):
            _, _, st_off, st_size = sections[e_shstrndx]
            strtab = data[st_off:st_off + st_size]

        ranges = []
        for sh_name_off, sh_type, sh_off, sh_size in sections:
            end = strtab.find(b"\x00", sh_name_off)
            name = strtab[sh_name_off:end].decode("ascii", errors="replace") if end > sh_name_off else ""
            if name.startswith(".text") and sh_type == 1:
                ranges.append((sh_off, sh_size))

    for off, size in ranges:
        pos = 0
        while pos + 4 <= size:
            word = struct.unpack_from("<I", data, off + pos)[0]
            yield (word >> 28) & 0xF, (word >> 14) & 0x3
            pos += 4


def main():
    parser = argparse.ArgumentParser(
        description="Analyze ICLASS frequency in Hexagon firmware."
    )
    parser.add_argument("directory", nargs="?", default="tests/corpus",
                        help="Directory or single file (default: tests/corpus)")
    parser.add_argument("--csv", action="store_true", help="Output as CSV")
    parser.add_argument("--top", type=int, default=16,
                        help="Show top N ICLASS values (default: 16)")
    parser.add_argument("--raw", action="store_true",
                        help="Treat input as raw 32-bit-aligned firmware")
    args = parser.parse_args()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    project_dir = os.path.dirname(script_dir)

    names = load_opcode_names(project_dir)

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

    overall = Counter()
    parse_counter = Counter()
    file_count = 0
    for path in files:
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            continue
        any_seen = False
        for iclass, parse in extract_slots(data, raw=args.raw):
            overall[iclass] += 1
            parse_counter[parse] += 1
            any_seen = True
        if any_seen:
            file_count += 1

    if args.csv:
        writer = csv.writer(sys.stdout)
        writer.writerow(["iclass_hex", "name", "count", "percentage"])
        total = sum(overall.values())
        for ic, count in overall.most_common():
            pct = 100.0 * count / total if total else 0
            writer.writerow([f"0x{ic:X}", ICLASS_NAMES.get(ic, "?"), count, f"{pct:.2f}"])
        return

    total = sum(overall.values())
    print("Hexagon ICLASS Frequency Report")
    print(f"  Files analyzed: {file_count}")
    print(f"  Total slots:    {total}")
    print(f"  Unique ICLASS:  {len(overall)}")
    print()

    print(f"Top {args.top} ICLASS values (overall):")
    print(f"  {'ICLASS':<8s} {'Name':<36s} {'Count':>8s} {'Pct':>7s}")
    print(f"  {'-' * 64}")
    for ic, count in overall.most_common(args.top):
        name = ICLASS_NAMES.get(ic, "?")
        pct = 100.0 * count / total if total else 0
        print(f"  0x{ic:X}      {name:<36s} {count:>8d} {pct:>6.1f}%")
    print()

    if total > 0:
        print("Parse-bit distribution:")
        for p in range(4):
            c = parse_counter.get(p, 0)
            pct = 100.0 * c / total
            label = {0: "duplex/end", 1: "not-end", 2: "not-end", 3: "PKT-END"}[p]
            print(f"  parse=0b{p:02b} ({label:<10s}): {c:>8d}  {pct:>5.1f}%")


if __name__ == "__main__":
    main()
