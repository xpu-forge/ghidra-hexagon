// Hexagon Master Analysis Script
// Runs all Hexagon analysis scripts in sequence for comprehensive cDSP/aDSP
// firmware analysis.
//
// Usage: Run from Ghidra Script Manager after loading a Hexagon ELF
// (EM_QDSP6 == 164) or raw binary disassembled with one of the
// Hexagon:LE:32:V<rev> language variants.
//
// @category Hexagon
// @keybinding
// @menupath Analysis.Hexagon.Analyze All

import ghidra.app.script.GhidraScript;

public class AnalyzeHexagon extends GhidraScript {

    @Override
    protected void run() throws Exception {
        println("=== Hexagon Comprehensive Analysis ===");
        println("Program: " + currentProgram.getName());
        println("Processor: " + currentProgram.getLanguage().getProcessor());
        println("Variant: " + currentProgram.getLanguage().getLanguageDescription().getVariant());
        println("");

        // 1. Force-disassemble executable blocks at 4-byte boundaries
        //    (Hexagon instructions are 32-bit aligned).
        println("--- Phase 1: Force Disassembly ---");
        runScript("DisassembleAll");

        // 2. Walk parse bits, drop bookmarks at packet boundaries.
        println("");
        println("--- Phase 2: Packet Boundary Annotation ---");
        // The HexagonAnalyzer runs automatically during Auto-Analysis;
        // we re-emit a summary here for the user.
        runScript("DisassembleEntry");

        // 3. Dump unknown slots for triage.
        println("");
        println("--- Phase 3: Unknown Slot Triage ---");
        runScript("DumpUnknown");

        println("");
        println("=== Hexagon Analysis Complete ===");
    }
}
