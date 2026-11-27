# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please report it
responsibly:

1. **Do not** open a public GitHub issue for security vulnerabilities
2. Email the maintainer at cwright7101@gmail.com with a description of the
   vulnerability
3. Include steps to reproduce, impact assessment, and any suggested fixes
4. Allow reasonable time for a fix before public disclosure

## Security Considerations

This is a **reverse engineering tool** — a Ghidra processor module that
disassembles Qualcomm Hexagon DSP / cDSP / aDSP binaries. It processes
untrusted binary input and should be used with the same caution as any binary
analysis tool.

### Input Handling
- No custom loader: files are imported with Ghidra's raw-binary or ELF
  loader, and SLEIGH decodes bounded instruction words
- No network access or external service calls during loading/analysis
- All processing is local, inside Ghidra

### Supply Chain
- Build depends only on Ghidra SDK (official Ghidra build infrastructure)
- No external Maven/Gradle dependencies beyond the Ghidra framework
- Builds have not been checked for reproducibility

### SBOM
Release artifacts include a CycloneDX SBOM and SHA256SUMS for verification.
