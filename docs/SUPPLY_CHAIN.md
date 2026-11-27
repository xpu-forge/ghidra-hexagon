# Supply Chain Security

## Dependencies

| Component | Version | Source | Verification |
|-----------|---------|--------|-------------|
| Ghidra SDK | 12.0.4 | NSA GitHub releases | SHA-256 of the release zip is checked by the CI and release workflows |
| Java | 21+ | Eclipse Temurin, via `actions/setup-java` | None beyond what `actions/setup-java` does |
| Gradle | 8.5+ | Preinstalled on the GitHub-hosted runner | None |
| LLVM (test-time oracle, optional) | 22.1.5 | Homebrew | None; not a build or runtime dependency |
## Build Process

1. Source code is hosted on GitHub. The `main` branch has no branch
   protection rules.
2. CI uses GitHub Actions. The `actions/*` and `softprops/action-gh-release`
   actions are referenced by release tag, which upstream can move; the Trivy
   action is pinned to a commit SHA.
3. CI compiles every SLEIGH language and fails if any language listed in an
   `.ldefs` file has no compiled `.sla`. Ghidra is unpacked under
   `$RUNNER_TEMP`, outside the checkout, so it cannot end up in the zip.
4. The Python tests and the formatting checks are advisory. They run with
   `|| true`, and the test job installs no Ghidra, so the compile and decode
   tests skip there. Neither can fail the build.
5. The release workflow (on a `v*` tag) compiles every language, repeats the
   `.sla` check, builds the extension zip, and publishes it with a CycloneDX
   SBOM (`sbom.cdx.json`, written by `scripts/generate_sbom.py`) and a
   `SHA256SUMS` file covering both. Releases are not signed and carry no
   build-provenance attestation.
6. No external Maven/Gradle dependencies beyond the Ghidra framework.

## Verification

To check a release download:

```bash
# Download the release ZIP, sbom.cdx.json and SHA256SUMS
sha256sum -c SHA256SUMS

# Inspect the SBOM
python3 -m json.tool sbom.cdx.json
```

`SHA256SUMS` is published next to the files it covers, so it catches a
corrupted download, not a tampered release.

## Building from source

```bash
git clone https://github.com/xpu-forge/ghidra-hexagon.git
cd ghidra-hexagon
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.4_PUBLIC
$GHIDRA_INSTALL_DIR/support/sleigh -a data/languages
gradle buildExtension
sha256sum dist/*.zip
```

The zip name embeds the build date, and byte-for-byte reproducibility across
machines has not been verified.

## Reference oracle (optional)

The reference disassembler (`llvm-objdump --triple=hexagon-unknown-unknown`)
is used only at *test time* to validate this module's output. It is not a
runtime dependency. macOS install:

```bash
brew install llvm
$(brew --prefix llvm)/bin/llvm-objdump --triple=hexagon-unknown-unknown -d kernel.elf
```
