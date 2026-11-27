#!/usr/bin/env python3
"""Generate a CycloneDX SBOM for ghidra-hexagon.

Produces a minimal SBOM listing the project and its Ghidra SDK dependency.

The project version is taken, in order, from --version, from the tag being
built in GitHub Actions (GITHUB_REF_TYPE=tag), or from ``git describe``. The
Ghidra version is read from $GHIDRA_INSTALL_DIR when it is set.

Usage:
    python3 generate_sbom.py [--version X.Y.Z] > dist/sbom.cdx.json
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = "ghidra-hexagon"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_GHIDRA_VERSION = "12.0.4"


def _git(*args):
    try:
        result = subprocess.run(
            ["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return result.stdout.strip() or None


def project_version(explicit=None):
    if explicit:
        return explicit.removeprefix("v")
    if os.environ.get("GITHUB_REF_TYPE") == "tag" and os.environ.get("GITHUB_REF_NAME"):
        return os.environ["GITHUB_REF_NAME"].removeprefix("v")
    described = _git("describe", "--tags", "--dirty")
    if described:
        return described.removeprefix("v")
    sha = _git("rev-parse", "--short", "HEAD")
    return f"0.0.0-g{sha}" if sha else "0.0.0"


def ghidra_version():
    install_dir = os.environ.get("GHIDRA_INSTALL_DIR")
    if install_dir:
        props = Path(install_dir) / "Ghidra" / "application.properties"
        try:
            for line in props.read_text().splitlines():
                if line.startswith("application.version="):
                    return line.split("=", 1)[1].strip()
        except OSError:
            pass
    return DEFAULT_GHIDRA_VERSION


def generate_sbom(version):
    ghidra = ghidra_version()
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": REPO,
                "version": version,
                "description": "Qualcomm Hexagon (V66-V75) Processor Module for Ghidra",
                "licenses": [{"license": {"id": "AGPL-3.0-or-later"}}],
                "purl": f"pkg:github/xpu-forge/{REPO}@{version}",
            }
        },
        "components": [
            {
                "type": "framework",
                "name": "Ghidra",
                "version": ghidra,
                "description": "NSA Ghidra Software Reverse Engineering Framework",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "purl": f"pkg:github/NationalSecurityAgency/ghidra@{ghidra}",
            }
        ],
    }
    return sbom


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", help="project version (default: from tag or git describe)")
    args = parser.parse_args(argv)
    json.dump(generate_sbom(project_version(args.version)), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
