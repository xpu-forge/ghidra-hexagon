package hexagon;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Hexagon post-disassembly analyzer.
 *
 * Three responsibilities:
 *
 *   1. <b>Packet boundary annotation.</b> Hexagon is a VLIW DSP where 1-4
 *      instructions are grouped into a "packet". Each 32-bit instruction
 *      word carries a two-bit Parse field at [15:14] (i.e. bits 14 and 15
 *      of the little-endian 32-bit slot):
 *
 *        PP = 11   end-of-packet
 *        PP = 10   not-end (slot continues into next word)
 *        PP = 01   not-end (slot continues into next word)
 *        PP = 00   duplex (compound 16+16, also last in packet)
 *
 *      Within a packet, slots execute in parallel and register writes commit
 *      atomically at the end of the packet. SLEIGH's one-instruction-per-
 *      address model cannot represent this directly (see NSA Ghidra
 *      issue #315), so this analyzer walks the raw bytes, identifies packet
 *      boundaries from the Parse bits, and drops bookmarks/comments at the
 *      start and end of each packet.
 *
 *   2. <b>Hardware-loop tagging.</b> Hexagon has two zero-overhead hardware
 *      loops, programmed via SA0/LC0 and SA1/LC1 (loop0/loop1 instructions).
 *      When the analyzer sees a loop0 or loop1 setup, it annotates the loop
 *      head and (heuristically) the loop tail.
 *
 *   3. <b>Packet-atomic shadow-register commit (M3 spike).</b> Constructors
 *      that have been wired through the shadow register file (pkt_write_reg
 *      macro) write to sR / sP shadows instead of R / P. At each packet end
 *      this analyzer scans the packet, identifies which shadow registers
 *      were written, and emits a comment listing the corresponding sR-to-R
 *      commits the lifter must apply.
 *
 *      For the spike the commits are recorded as a synthetic post-comment
 *      and a structured bookmark at the packet-end slot. M3b will replace
 *      the comment with real injected P-code via the per-instruction
 *      pcode-inject library (HexCommitPacket pcodeop hook is already
 *      defined in hexagon_base.sinc).
 */
public class HexagonAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "Hexagon Analysis";
    private static final String DESCRIPTION =
        "Annotates Hexagon VLIW packet boundaries (Parse bits [15:14]), " +
        "tags hardware-loop setup instructions (loop0/loop1 -> SA0/LC0, SA1/LC1), " +
        "and emits packet-end shadow-register commit annotations (M3 spike).";

    private static final String BOOKMARK_CATEGORY_PACKET = "Hexagon Packet";
    private static final String BOOKMARK_CATEGORY_HWLOOP = "Hexagon HWLoop";
    private static final String BOOKMARK_CATEGORY_COMMIT = "Hexagon CommitPacket";

    public HexagonAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
        setDefaultEnablement(true);
        setPriority(AnalysisPriority.DISASSEMBLY.after());
        setSupportsOneTimeAnalysis();
    }

    @Override
    public boolean canAnalyze(Program program) {
        String processorName = program.getLanguage().getProcessor().toString();
        return processorName.equalsIgnoreCase("Hexagon");
    }

    @Override
    public boolean added(Program program, AddressSetView set,
                        TaskMonitor monitor, MessageLog log) {
        String variant = program.getLanguage().getLanguageDescription().getVariant();
        log.appendMsg("Hexagon analyzer: variant=" + variant
                      + " walking parse bits to annotate VLIW packets");

        Listing listing = program.getListing();
        BookmarkManager bookmarks = program.getBookmarkManager();

        int packetSlotCount = 0;
        Address packetStart = null;
        int packetCount = 0;

        // M3 spike: track shadow registers written in the current packet so
        // we can emit a scan-and-emit commit list at packet end. Bit i set
        // in pendingGprShadows means sR<i> was written by some slot in this
        // packet; bit i in pendingPredShadows means sP<i> was written.
        BitSet pendingGprShadows = new BitSet(32);
        BitSet pendingPredShadows = new BitSet(4);

        try {
            Address addr = set.getMinAddress();
            Address max = set.getMaxAddress();
            while (addr != null && addr.compareTo(max) <= 0) {
                monitor.checkCancelled();

                int word;
                try {
                    word = program.getMemory().getInt(addr);
                } catch (MemoryAccessException e) {
                    // Skip gaps / uninitialized regions.
                    addr = addr.add(4);
                    continue;
                }

                int parse = (word >>> 14) & 0x3;
                boolean endOfPacket = (parse == 0b11 || parse == 0b00);

                if (packetSlotCount == 0) {
                    packetStart = addr;
                }
                packetSlotCount++;

                // M3b: table-driven dispatch -- decode the slot's shadow
                // writes (GPR and/or predicate) from the (iclass, form,
                // func) key into the M3b dispatch table.
                decodeShadowWriteTargets(word, pendingGprShadows,
                                         pendingPredShadows);

                // Hardware-loop setup detection.
                // Heuristic: ICLASS=0110 (0x6) with sub_op bits matching loop0/loop1.
                // Tag the address so the listing shows a HWLoop bookmark.
                int iclass = (word >>> 28) & 0xF;
                if (iclass == 0x6) {
                    int subOp = (word >>> 21) & 0x3;
                    if (subOp == 0x0) {
                        bookmarks.setBookmark(addr, BookmarkType.ANALYSIS,
                            BOOKMARK_CATEGORY_HWLOOP,
                            "loop0 setup -> SA0/LC0 (hardware loop 0)");
                        setPreComment(listing, addr,
                            "Hexagon hwloop: loop0 programs SA0 / LC0; "
                            + "loop body terminates at endloop0 packet");
                    } else if (subOp == 0x1) {
                        bookmarks.setBookmark(addr, BookmarkType.ANALYSIS,
                            BOOKMARK_CATEGORY_HWLOOP,
                            "loop1 setup -> SA1/LC1 (hardware loop 1)");
                        setPreComment(listing, addr,
                            "Hexagon hwloop: loop1 programs SA1 / LC1; "
                            + "loop body terminates at endloop1 packet");
                    }
                }

                if (endOfPacket) {
                    packetCount++;
                    String label = "Hexagon packet ["
                        + packetSlotCount + " slot"
                        + (packetSlotCount == 1 ? "" : "s")
                        + (parse == 0b00 ? ", duplex" : "")
                        + "]";
                    bookmarks.setBookmark(packetStart, BookmarkType.ANALYSIS,
                        BOOKMARK_CATEGORY_PACKET, label);
                    setPreComment(listing, packetStart,
                        "; --- VLIW packet start (" + packetSlotCount
                        + " slot" + (packetSlotCount == 1 ? "" : "s") + ") ---");
                    setPostComment(listing, addr,
                        "; --- VLIW packet end "
                        + (parse == 0b00 ? "(duplex) " : "")
                        + "--- ");

                    // M3b commit pass: at packet end, emit the list of
                    // sR*->R* and sP*->P* commits required to give the rest
                    // of the program a packet-atomic view of register
                    // writes.
                    if (!pendingGprShadows.isEmpty()
                            || !pendingPredShadows.isEmpty()) {
                        emitCommitPassAnnotation(listing, bookmarks, addr,
                            pendingGprShadows, pendingPredShadows);
                    }
                    pendingGprShadows.clear();
                    pendingPredShadows.clear();

                    packetSlotCount = 0;
                    packetStart = null;
                }

                addr = addr.add(4);
            }
        } catch (CancelledException e) {
            return false;
        } catch (Exception e) {
            Msg.warn(this, "Hexagon analyzer aborted: " + e.getMessage(), e);
            log.appendException(e);
            return false;
        }

        log.appendMsg("Hexagon analyzer: annotated " + packetCount + " VLIW packet(s)");
        return true;
    }

    /**
     * Describes which shadow register (and how to extract the index from
     * the encoding) a given (iclass, form, func) constructor key writes.
     *
     * <p>{@link Kind#GPR_RD5} means the shadow target is sR<Rd5> where
     * Rd5 is bits [0..4] of the encoded word. {@link Kind#PRED_PD2}
     * means the target is sP<Pd2> where Pd2 is bits [0..1].
     * {@link Kind#GPR_FIXED} means the target is a fixed sR<index>
     * independent of any operand bits (used by call / callr which always
     * write sr31).
     */
    enum Kind {
        GPR_RD5,
        PRED_PD2,
        GPR_FIXED,
    }

    static final class ShadowSpec {
        final Kind kind;
        final int fixedIndex;   // meaningful only for GPR_FIXED

        ShadowSpec(Kind kind) { this(kind, -1); }
        ShadowSpec(Kind kind, int fixedIndex) {
            this.kind = kind;
            this.fixedIndex = fixedIndex;
        }
    }

    /**
     * Build the (iclass, form, func) -> ShadowSpec dispatch table. The
     * key is packed as (iclass << 8) | (form << 4) | func to keep the
     * map dense and human-readable.
     *
     * <p>Sources are the M3b rollout commits across the topic .sinc files:
     * any constructor that uses pkt_write_reg(sRd5, ...) registers as
     * GPR_RD5; the call/callr constructors register as GPR_FIXED(31);
     * the cmp.* constructors register as PRED_PD2.
     */
    private static final Map<Integer, ShadowSpec> SHADOW_DISPATCH = buildDispatch();

    private static Map<Integer, ShadowSpec> buildDispatch() {
        Map<Integer, ShadowSpec> m = new HashMap<>();

        // --- hexagon_alu.sinc: ICLASS=0xF rrr ALU (add/sub/and/or/xor/neg/not/tfr) ---
        for (int func = 0; func <= 7; func++) {
            m.put(key(0xF, 0, func), new ShadowSpec(Kind.GPR_RD5));
        }
        // hexagon_alu.sinc: ICLASS=0xF form=1 func=0 addi
        m.put(key(0xF, 1, 0), new ShadowSpec(Kind.GPR_RD5));
        // hexagon_alu.sinc: ICLASS=0xF form=2 func=0..2 shifts (asl/asr/lsr)
        for (int func = 0; func <= 2; func++) {
            m.put(key(0xF, 2, func), new ShadowSpec(Kind.GPR_RD5));
        }
        // hexagon_alu.sinc: ICLASS=0xF form=3 func=0 combine (low half)
        m.put(key(0xF, 3, 0), new ShadowSpec(Kind.GPR_RD5));
        // hexagon_alu.sinc: ICLASS=0x7 form=0 func=0 transfer-immediate
        m.put(key(0x7, 0, 0), new ShadowSpec(Kind.GPR_RD5));
        // hexagon_alu.sinc: ICLASS=0xE form=0 func=0 mpyi
        m.put(key(0xE, 0, 0), new ShadowSpec(Kind.GPR_RD5));

        // --- hexagon_memory.sinc: ICLASS=0xA form=1 func=0..4 bare-base loads ---
        for (int func = 0; func <= 4; func++) {
            m.put(key(0xA, 1, func), new ShadowSpec(Kind.GPR_RD5));
        }
        // hexagon_memory.sinc: ICLASS=0xA form=3 func=0..4 indexed loads
        for (int func = 0; func <= 4; func++) {
            m.put(key(0xA, 3, func), new ShadowSpec(Kind.GPR_RD5));
        }
        // hexagon_memory.sinc: ICLASS=0x3 form=0 func=0 memw_locked
        m.put(key(0x3, 0, 0), new ShadowSpec(Kind.GPR_RD5));

        // --- hexagon_flow.sinc: callr and call write sr31 (LR) ---
        m.put(key(0x5, 0, 1), new ShadowSpec(Kind.GPR_FIXED, 31));   // callr Rs
        m.put(key(0x5, 1, 5), new ShadowSpec(Kind.GPR_FIXED, 31));   // call #r22

        // --- hexagon_predicate.sinc: predicated transfers and cmp.* ---
        // ICLASS=0xB form=0 func=0/1 predicated transfer if(Pv)/if(!Pv) Rd=Rs
        m.put(key(0xB, 0, 0), new ShadowSpec(Kind.GPR_RD5));
        m.put(key(0xB, 0, 1), new ShadowSpec(Kind.GPR_RD5));
        // ICLASS=0xB form=1 func=0..2 cmp.eq / cmp.gt / cmp.gtu
        for (int func = 0; func <= 2; func++) {
            m.put(key(0xB, 1, func), new ShadowSpec(Kind.PRED_PD2));
        }

        return m;
    }

    private static int key(int iclass, int form, int func) {
        return ((iclass & 0xF) << 8) | ((form & 0x7) << 4) | (func & 0xF);
    }

    /**
     * Decode the slot's shadow writes from the encoded instruction word
     * and set the corresponding bits in the per-packet accumulator
     * BitSets. A slot may write at most one shadow register (GPR or
     * predicate) under the M3b model; the dispatch table is keyed on
     * (iclass, form, func) which is what the SLEIGH constructors
     * disambiguate on.
     *
     * <p>This replaces the M3-spike single-constructor decoder
     * with a table-driven lookup that mirrors the SLEIGH pkt_write_reg /
     * pkt_write_pred rollout. The table is the canonical source of truth
     * for "which constructors are shadow-routed"; M3c will extend it for
     * HVX vector shadows.
     */
    private void decodeShadowWriteTargets(int word,
                                          BitSet gprShadows,
                                          BitSet predShadows) {
        int iclass = (word >>> 28) & 0xF;
        int form = (word >>> 25) & 0x7;
        int func = (word >>> 21) & 0xF;
        ShadowSpec spec = SHADOW_DISPATCH.get(key(iclass, form, func));
        if (spec == null) {
            return;
        }
        switch (spec.kind) {
            case GPR_RD5:
                gprShadows.set(word & 0x1F);
                break;
            case PRED_PD2:
                predShadows.set(word & 0x3);
                break;
            case GPR_FIXED:
                gprShadows.set(spec.fixedIndex);
                break;
        }
    }

    /**
     * Render the scan-and-emit commit list as a post-comment at the
     * packet-end slot and drop a structured bookmark. The textual form is:
     *
     * <pre>
     *   HEX_COMMIT_PACKET: R3 = sR3; R5 = sR5; P0 = sP0
     * </pre>
     *
     * <p>GPR commits print first (in numeric order), then predicate
     * commits. M3b step 7 (deferred) replaces this with real injected
     * P-code via Ghidra's pcode-inject mechanism (the HexCommitPacket
     * pcodeop hook is already declared in hexagon_base.sinc).
     */
    private void emitCommitPassAnnotation(Listing listing,
                                          BookmarkManager bookmarks,
                                          Address packetEndAddr,
                                          BitSet gprShadows,
                                          BitSet predShadows) {
        List<String> commits = new ArrayList<>();
        for (int i = gprShadows.nextSetBit(0); i >= 0;
             i = gprShadows.nextSetBit(i + 1)) {
            commits.add("R" + i + " = sR" + i);
        }
        for (int i = predShadows.nextSetBit(0); i >= 0;
             i = predShadows.nextSetBit(i + 1)) {
            commits.add("P" + i + " = sP" + i);
        }
        String body = String.join("; ", commits);
        String comment =
            "; HEX_COMMIT_PACKET: " + body
            + "  (M3b packet-atomic commit -- " + commits.size()
            + " shadow write" + (commits.size() == 1 ? "" : "s") + ")";
        // Append to any existing post-comment we already set (the packet-end
        // marker comment goes first; commit list follows on its own line).
        String existing = listing.getComment(CodeUnit.POST_COMMENT, packetEndAddr);
        if (existing != null && !existing.isEmpty()) {
            listing.setComment(packetEndAddr, CodeUnit.POST_COMMENT,
                existing + "\n" + comment);
        } else {
            listing.setComment(packetEndAddr, CodeUnit.POST_COMMENT, comment);
        }
        bookmarks.setBookmark(packetEndAddr, BookmarkType.ANALYSIS,
            BOOKMARK_CATEGORY_COMMIT, body);
    }

    private void setPreComment(Listing listing, Address addr, String text) {
        String existing = listing.getComment(CodeUnit.PRE_COMMENT, addr);
        if (existing == null || existing.isEmpty()) {
            listing.setComment(addr, CodeUnit.PRE_COMMENT, text);
        }
    }

    private void setPostComment(Listing listing, Address addr, String text) {
        String existing = listing.getComment(CodeUnit.POST_COMMENT, addr);
        if (existing == null || existing.isEmpty()) {
            listing.setComment(addr, CodeUnit.POST_COMMENT, text);
        }
    }
}
