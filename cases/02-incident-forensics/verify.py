#!/usr/bin/env python3
"""Reproduce the checked outputs and test evidence tampering rejection."""

import csv
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from datetime import datetime, timedelta

ROOT = Path(__file__).resolve().parent


def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "analyze.py"), *map(str, args)], capture_output=True, text=True)


def main():
    from analyze import investigate, load_evidence
    events, digest = load_evidence(ROOT / "inputs")
    for field, wrong in (("host", "other.lab.test"), ("session_ref", "OTHER")):
        changed = [dict(e, **{field: wrong}) if e["event_type"] == "outbound_flow" else e for e in events]
        try:
            investigate(changed, digest)
        except ValueError as err:
            if "lacks" not in str(err):
                raise
        else:
            raise AssertionError("Unrelated outbound activity must not establish the incident flow")
    with tempfile.TemporaryDirectory(prefix="incident-verify-") as temporary:
        base = Path(temporary)
        output = base / "output"
        result = run("--out-dir", output, "--timesketch")
        if result.returncode:
            print(result.stderr, file=sys.stderr)
            return 1
        for name in ("report.json", "timeline.csv", "timesketch.csv"):
            if (output / name).read_bytes() != (ROOT / "examples" / name).read_bytes():
                print(f"Mismatch: {name}", file=sys.stderr)
                return 1
        with (output / "timesketch.csv").open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            expected_header = ["message", "datetime", "timestamp_desc", "record_id", "source", "event_type", "actor", "host"]
            if reader.fieldnames != expected_header:
                print("Timesketch header mismatch", file=sys.stderr)
                return 1
            rows = list(reader)
        source_records = [json.loads(line) for line in (ROOT / "inputs" / "events.jsonl").read_text(encoding="utf-8").splitlines()]
        by_id = {event["record_id"]: event for event in source_records}
        if len(rows) != len(source_records) or {row["record_id"] for row in rows} != set(by_id):
            print("Timesketch record IDs do not match evidence", file=sys.stderr)
            return 1
        for row in rows:
            try:
                when = datetime.fromisoformat(row["datetime"])
            except ValueError:
                print("Timesketch datetime is not ISO8601", file=sys.stderr)
                return 1
            if not row["message"] or not row["timestamp_desc"] or when.utcoffset() != timedelta(0) or row["source"] != by_id[row["record_id"]]["source"]:
                print("Timesketch mandatory field or source mapping failed", file=sys.stderr)
                return 1

        modified = base / "tampered-input"
        shutil.copytree(ROOT / "inputs", modified)
        evidence = modified / "events.jsonl"
        evidence.write_bytes(evidence.read_bytes().replace(b"320 file reads", b"321 file reads", 1))
        rejection = run("--input-dir", modified, "--out-dir", base / "tampered-output")
        if rejection.returncode == 0 or "SHA-256 mismatch" not in rejection.stderr:
            print("Tampered evidence was not rejected", file=sys.stderr)
            return 1
    print("PASS: outputs match checked examples; Timesketch CSV fields map to evidence; changed evidence is rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
