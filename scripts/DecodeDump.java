// Per-address decode dump for the STRONG validation test.
//
// Hexagon is VLIW: instructions are grouped into packets and the packet-aware
// SLEIGH grammar will only place an instruction at an address when the slot
// decodes cleanly. We brute-force a decode attempt at every 4-byte boundary in
// each executable, initialised block and emit ONE line per address in a
// machine-parseable form the test greps:
//
//   DECODE <hexaddr> <word-hex-be> <mnemonic>
//   NODECODE <hexaddr> <word-hex-be>
//
// <hexaddr> is the full Ghidra address (the relocatable corpus ELFs load at
// base 0x10000 here, so the test subtracts that to recover the ELF offset
// llvm-objdump reports). <word-hex-be> is the 32-bit slot printed
// big-endian-nibble so it lines up with llvm-objdump's `f301c200`-style word.
//
// Each attempt clears the listing at the address first so a previous slot's
// multi-word packet claim does not mask the per-word probe.
//
// @category Hexagon
// @keybinding
// @menupath Analysis.Hexagon.Decode Dump

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.address.*;

public class DecodeDump extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        for (MemoryBlock block : memory.getBlocks()) {
            if (monitor.isCancelled()) break;
            if (!block.isExecute() || !block.isInitialized()) continue;

            Address addr = block.getStart();
            Address end = block.getEnd();
            long off = addr.getOffset();
            if (off % 4 != 0) addr = addr.add(4 - (off % 4));

            while (addr.compareTo(end) <= 0) {
                if (monitor.isCancelled()) break;

                byte[] b = new byte[4];
                String word = "????????";
                try {
                    memory.getBytes(addr, b);
                    word = String.format("%02x%02x%02x%02x",
                        b[3] & 0xFF, b[2] & 0xFF, b[1] & 0xFF, b[0] & 0xFF);
                } catch (Exception e) {
                    // leave word as placeholder
                }

                String mnem = null;
                try {
                    clearListing(addr);
                    disassemble(addr);
                    Instruction ins = getInstructionAt(addr);
                    if (ins != null) {
                        mnem = ins.toString();
                    }
                } catch (Exception e) {
                    // treated as NODECODE below
                }

                if (mnem != null) {
                    println("DECODE " + addr + " " + word + " " + mnem);
                } else {
                    println("NODECODE " + addr + " " + word);
                }

                try {
                    addr = addr.add(4);
                } catch (Exception e) {
                    break;
                }
            }
        }
    }
}
