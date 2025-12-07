package hexagon;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.RawBinaryLoader;

/**
 * Placeholder loader for Qualcomm Hexagon binaries.
 *
 * Real Hexagon firmware ships as ELF with <code>e_machine = EM_QDSP6 = 164</code>
 * (per LLVM/binutils <code>elf/common.h</code>). Snapdragon DSP images
 * (cDSP / aDSP / mDSP / sDSP <code>.so</code> and <code>.mbn</code> files)
 * are typically ELF32-LE, often with multiple PT_LOAD segments and a
 * Qualcomm-specific signing/hashing wrapper around the ELF.
 *
 * A future revision of this loader should:
 *
 * <ol>
 *   <li>Detect ELF magic + <code>e_machine == 164</code> and offer the
 *       appropriate <code>Hexagon:LE:32:V&lt;N&gt;</code> language
 *       automatically.</li>
 *   <li>Optionally peel the Qualcomm MBN signing wrapper to expose the
 *       underlying ELF.</li>
 *   <li>Parse the <code>.hexagon.attributes</code> note (if present) to
 *       pick the right V-revision variant.</li>
 * </ol>
 *
 * For now, this is a no-op subclass of {@link RawBinaryLoader}. Users
 * should import Hexagon binaries as raw and pick the
 * <code>Hexagon:LE:32:V&lt;rev&gt;</code> language explicitly.
 */
public class HexagonLoader extends RawBinaryLoader {

    /** EM_QDSP6, the ELF machine code for Qualcomm Hexagon. */
    public static final short EM_QDSP6 = 164;

    @Override
    public String getName() {
        return "Qualcomm Hexagon (raw)";
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) {
        // TODO: ELF auto-detection. For each Hexagon:LE:32:V<rev> language,
        // produce a LoadSpec when the byte provider looks like an ELF with
        // EM_QDSP6. Until then, defer entirely to the user-driven raw import.
        List<LoadSpec> specs = new ArrayList<>();
        return specs;
    }
}
