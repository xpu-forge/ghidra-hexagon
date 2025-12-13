// Collect unknown/unrecognized opcodes from Hexagon disassembly and dump
// them to /tmp/ghidra_unknown_hexagon.txt for analysis.
// Hexagon instructions are 32-bit (4 bytes) per slot; packets group 1-4 slots.
//
// @category Hexagon
// @keybinding
// @menupath Analysis.Hexagon.Dump Unknown

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import java.io.*;

public class DumpUnknown extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String outPath = "/tmp/ghidra_unknown_hexagon.txt";
        PrintWriter pw = new PrintWriter(new FileWriter(outPath));
        Memory memory = currentProgram.getMemory();
        InstructionIterator iter = currentProgram.getListing().getInstructions(true);

        int total = 0, unknown = 0;
        java.util.Map<String, Integer> opcodes = new java.util.TreeMap<>();

        pw.println("Program: " + currentProgram.getName());
        pw.println("Language: " + currentProgram.getLanguageID());
        pw.println("");

        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = iter.next();
            total++;
            String mnemonic = instr.getMnemonicString();

            if ("UNKNOWN".equals(mnemonic) || "??".equals(mnemonic) ||
                "unk_slot".equals(mnemonic) ||
                (mnemonic != null && mnemonic.startsWith("UNKNOWN"))) {
                unknown++;
                try {
                    // Hexagon instructions: read 4 bytes (one 32-bit slot)
                    byte[] bytes = new byte[4];
                    memory.getBytes(instr.getAddress(), bytes);

                    StringBuilder hex = new StringBuilder();
                    for (int i = 0; i < 4; i++) {
                        hex.append(String.format("%02X", bytes[i] & 0xFF));
                    }
                    String key = hex.toString();
                    opcodes.merge(key, 1, Integer::sum);

                    // Parse-bit interpretation (bits 15:14 of the 32-bit LE word).
                    int word = (bytes[0] & 0xFF) | ((bytes[1] & 0xFF) << 8) |
                               ((bytes[2] & 0xFF) << 16) | ((bytes[3] & 0xFF) << 24);
                    int parse = (word >> 14) & 0x3;
                    String parseDesc;
                    switch (parse) {
                        case 0: parseDesc = "DUPLEX/end"; break;
                        case 1: parseDesc = "not-end"; break;
                        case 2: parseDesc = "not-end"; break;
                        case 3: parseDesc = "PKT-END"; break;
                        default: parseDesc = "?";
                    }
                    pw.println("  " + instr.getAddress() + ": " + key +
                               "  parse=" + parse + " (" + parseDesc + ")");
                } catch (Exception e) {
                    pw.println("  " + instr.getAddress() + ": (read error)");
                }
            }
        }

        pw.println("");
        pw.println("Total: " + total + " instructions, " + unknown + " UNKNOWN");
        pw.println("");
        pw.println("UNKNOWN slot patterns (4-byte hex):");
        for (var entry : opcodes.entrySet()) {
            pw.println("  " + entry.getValue() + "x " + entry.getKey());
        }

        pw.close();
        println("Unknown analysis written to " + outPath);
        println("Total: " + total + " instructions, " + unknown + " UNKNOWN");
    }
}
