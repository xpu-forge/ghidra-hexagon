package hexagon;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;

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
        // means sR<i> was written by some slot in this packet.
        BitSet pendingGprShadows = new BitSet(32);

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

                // M3 spike: identify constructors that write through the
                // shadow register file (scan-and-emit). Currently only the
                // A2_add POC constructor (iclass=F, op_alu_form=0,
                // op_alu_func=0) is wired through pkt_write_reg, so we
                // detect that pattern explicitly. M3b will broaden to
                // every constructor that uses the macro.
                int slotShadow = decodeShadowWriteTarget(word);
                if (slotShadow >= 0) {
                    pendingGprShadows.set(slotShadow);
                }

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

                    // M3 spike commit pass: at packet end, emit the list of
                    // sR*->R* commits required to give the rest of the
                    // program a packet-atomic view of register writes.
                    if (!pendingGprShadows.isEmpty()) {
                        emitCommitPassAnnotation(listing, bookmarks, addr,
                            pendingGprShadows);
                    }
                    pendingGprShadows.clear();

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
     * Return the GPR shadow index (0..31) written by this slot, or -1 if
     * the slot does not route through pkt_write_reg in the current SLEIGH
     * spec.
     *
     * <p>For the M3 spike, only the A2_add constructor is wired through
     * pkt_write_reg. The encoding is:
     *
     * <pre>
     *   iclass         = (word >>> 28) & 0xF       == 0xF
     *   op_alu_form    = (word >>> 25) & 0x7       == 0
     *   op_alu_func    = (word >>> 21) & 0xF       == 0
     *   Rd5            = word & 0x1F               (shadow index)
     * </pre>
     *
     * <p>M3b will rebuild this as a table lookup keyed on (iclass, form,
     * func) once the macro is rolled out across the constructor set.
     */
    private int decodeShadowWriteTarget(int word) {
        int iclass = (word >>> 28) & 0xF;
        int form = (word >>> 25) & 0x7;
        int func = (word >>> 21) & 0xF;
        if (iclass == 0xF && form == 0 && func == 0) {
            return word & 0x1F;
        }
        return -1;
    }

    /**
     * Render the scan-and-emit commit list as a post-comment at the
     * packet-end slot and drop a structured bookmark. The textual form is:
     *
     * <pre>
     *   HEX_COMMIT_PACKET: R3 = sR3; R5 = sR5
     * </pre>
     *
     * <p>M3b replaces this with real injected P-code via Ghidra's
     * pcode-inject mechanism (the HexCommitPacket pcodeop hook is
     * already declared in hexagon_base.sinc).
     */
    private void emitCommitPassAnnotation(Listing listing,
                                          BookmarkManager bookmarks,
                                          Address packetEndAddr,
                                          BitSet shadows) {
        List<String> commits = new ArrayList<>();
        for (int i = shadows.nextSetBit(0); i >= 0; i = shadows.nextSetBit(i + 1)) {
            commits.add("R" + i + " = sR" + i);
        }
        String body = String.join("; ", commits);
        String comment =
            "; HEX_COMMIT_PACKET: " + body
            + "  (M3 packet-atomic commit -- " + commits.size()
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
