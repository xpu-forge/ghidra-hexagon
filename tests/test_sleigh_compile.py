"""Validate that all Hexagon SLEIGH specs compile cleanly."""

import subprocess


def test_sleigh_compiles_cleanly(ghidra_install_dir, sleigh_languages_dir):
    result = subprocess.run(
        [str(ghidra_install_dir / "support" / "sleigh"),
         "-a", str(sleigh_languages_dir)],
        capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, (
        f"sleigh -a failed:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    )
    # All five variants must report as successfully compiled.
    assert "5 languages successfully compiled" in result.stdout, (
        f"Expected 5 successful compiles in:\n{result.stdout}"
    )


def test_no_failed_languages_reported(ghidra_install_dir, sleigh_languages_dir):
    result = subprocess.run(
        [str(ghidra_install_dir / "support" / "sleigh"),
         "-a", str(sleigh_languages_dir)],
        capture_output=True, text=True, timeout=120,
    )
    assert "failed to compile" not in result.stdout, (
        f"At least one variant failed:\n{result.stdout}"
    )
