"""Tests for the Hexagon decode coverage tool."""

import os
import sys

SCRIPTS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "scripts")
sys.path.insert(0, SCRIPTS_DIR)

from decode_coverage import load_opcode_table, walk_slots, analyze_file  # noqa: E402

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestOpcodeTable:
    def test_opcode_table_loads(self):
        csv_path = os.path.join(PROJECT_DIR, "docs", "opcodes.csv")
        table = load_opcode_table(csv_path)
        assert len(table) > 0

    def test_opcode_table_has_core_iclasses(self):
        csv_path = os.path.join(PROJECT_DIR, "docs", "opcodes.csv")
        table = load_opcode_table(csv_path)
        # ICLASS values covered by M1/M2 families.
        # 0x3 = atomic load/store (M2); 0x5 = J family; 0x6 = CR family;
        # 0x7 = transfer-immediate / constant-extender; 0x9 = LD/ALLOC;
        # 0xA = scalar memory; 0xB = predicated ALU; 0xE = multiplier;
        # 0xF = XTYPE ALU.
        for ic in (0x3, 0x5, 0x6, 0x7, 0x9, 0xA, 0xB, 0xE, 0xF):
            assert ic in table, f"ICLASS 0x{ic:X} missing from opcodes.csv"

    def test_nonexistent_csv_returns_empty(self):
        assert load_opcode_table("/nonexistent/path.csv") == set()

    def test_m2_mnemonics_present(self):
        """M2 added scalar memory-with-offset + direct/predicated branches.

        Spot-check that the new mnemonic + operand combinations were appended
        to docs/opcodes.csv so opcode_frequency.py and the SBOM picker see
        them.
        """
        import csv as _csv
        csv_path = os.path.join(PROJECT_DIR, "docs", "opcodes.csv")
        with open(csv_path, newline="") as f:
            rows = list(_csv.DictReader(f))
        operands = {row["operands"] for row in rows}
        # M2 indexed-memory forms (a representative sample).
        assert "memw(Rs+#s8)=Rt" in operands
        assert "Rd=memw(Rs+#s8)" in operands
        assert "Rd=memuh(Rs+#s8)" in operands
        # M2 atomic word.
        assert "Rd=memw_locked(Rs)" in operands
        assert "memw_release(Rs)=Rt" in operands
        # M2 direct branches.
        assert "#r22:2" in operands  # jump and call share operand string
        # M2 predicated jumps.
        assert "if(Pu) jump:t #r15:2" in operands
        assert "if(!Pu.new) jump:t #r15:2" in operands


class TestSlotWalking:
    def test_walks_synthetic_packet(self, synthetic_hexagon_packet):
        with open(synthetic_hexagon_packet, "rb") as f:
            data = f.read()
        slots = list(walk_slots(data, 0, len(data)))
        assert len(slots) == 4
        for _, ic, _ in slots:
            assert ic == 0xF  # All M1 ALU constructors in our synthetic packet
        parses = [p for _, _, p in slots]
        assert parses[:3] == [0b01, 0b01, 0b01]
        assert parses[3] == 0b11  # packet end


class TestSyntheticPacketCoverage:
    def test_synthetic_packet_full_coverage(self, synthetic_hexagon_packet):
        csv_path = os.path.join(PROJECT_DIR, "docs", "opcodes.csv")
        table = load_opcode_table(csv_path)
        result = analyze_file(synthetic_hexagon_packet, table, raw=True)
        assert result is not None
        name, total, decoded, unknown = result
        assert total == 4
        assert decoded == 4
        assert len(unknown) == 0


class TestSyntheticElf:
    def test_elf_parses(self, synthetic_hexagon_elf):
        csv_path = os.path.join(PROJECT_DIR, "docs", "opcodes.csv")
        table = load_opcode_table(csv_path)
        result = analyze_file(synthetic_hexagon_elf, table, raw=False)
        assert result is not None
        name, total, decoded, unknown = result
        assert total == 2
        assert decoded == 2
