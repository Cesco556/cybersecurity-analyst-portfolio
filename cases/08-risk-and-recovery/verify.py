#!/usr/bin/env python3
"""Reproduce the checked recovery outputs and test tamper rejection."""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "analyze.py"), *map(str, args)], capture_output=True, text=True)


def main():
    with tempfile.TemporaryDirectory(prefix="recovery-verify-") as temporary:
        base = Path(temporary)
        output = base / "output"
        result = run("--out-dir", output)
        if result.returncode:
            print(result.stderr, file=sys.stderr)
            return 1
        for name in ("report.json", "timeline.csv"):
            if (output / name).read_bytes() != (ROOT / "examples" / name).read_bytes():
                print(f"Mismatch: {name}", file=sys.stderr)
                return 1
        modified = base / "tampered-input"
        shutil.copytree(ROOT / "inputs", modified)
        milestones = modified / "milestones.csv"
        milestones.write_bytes(milestones.read_bytes().replace(b"10:18:00Z", b"10:19:00Z", 1))
        rejection = run("--input-dir", modified, "--out-dir", base / "tampered-output")
        if rejection.returncode == 0 or "SHA-256 mismatch" not in rejection.stderr:
            print("Tampered milestones were not rejected", file=sys.stderr)
            return 1
    print("PASS: outputs match checked examples; changed milestones are rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
