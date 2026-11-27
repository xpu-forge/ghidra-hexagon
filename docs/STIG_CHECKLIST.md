# STIG Compliance Checklist

Scope: the installed extension, meaning the SLEIGH language files under
`data/languages/` and the analyzer under `src/`. The helper scripts in
`scripts/` and the test suite are development tooling. They are not shipped
in the extension zip, and several of them run external programs (`sleigh`,
`analyzeHeadless`, disassemblers) and write files under `/tmp`.

The statuses below are the author's self-assessment. They have not been
independently audited.

## Application Security and Development STIG (V5R3)

| STIG ID | Requirement | Status | Notes |
|---------|-------------|--------|-------|
| V-222400 | Application must not contain embedded authentication data | PASS | No credentials or tokens in source |
| V-222401 | Application must not store sensitive data in plaintext | PASS | No sensitive data handled |
| V-222403 | Application must use approved cryptographic modules | N/A | No cryptography used |
| V-222425 | Application must validate input | PASS | ELF headers validated via Ghidra's ELF loader, bounds-checked |
| V-222430 | Application must not be subject to input handling vulnerabilities | PASS | Java memory safety, no buffer overflows |
| V-222550 | Application must generate audit records | N/A | Ghidra provides audit logging |
| V-222596 | Application must protect from command injection | PASS | The extension runs no shell commands (helper scripts are out of scope; see above) |
| V-222602 | Application must not be vulnerable to SQL injection | N/A | No database access |
| V-222604 | Application must not be vulnerable to XSS | N/A | No web interface |
| V-222607 | Application must not be vulnerable to XML injection | PASS | XML files are static (ldefs, cspec, pspec) |
| V-222612 | Application must not be vulnerable to path traversal | PASS | File paths from Ghidra API, not user input |

## Additional Security Controls

- [x] No network communication
- [x] No file system writes outside Ghidra project directory
- [x] No dynamic code loading or reflection
- [x] No native code or JNI
- [x] Input validation on ELF headers and section data (via Ghidra ELF loader)
- [x] Graceful error handling (try/catch) for malformed input
- [x] Catch-all `unk_slot` constructor prevents disassembler aborts on
      unrecognized parse bits
