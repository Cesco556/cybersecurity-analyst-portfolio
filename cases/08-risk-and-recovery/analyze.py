#!/usr/bin/env python3
"""Calculate timed recovery outcomes from a synthetic exercise record."""

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INPUT_NAMES = ("exercise.json", "milestones.csv", "decisions.csv", "risks.csv")


def instant(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError(f"expected UTC timestamp: {value}")
    return parsed


def checked_inputs(input_dir):
    manifest = json.loads((input_dir / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("case_id") != "LAB-BC-08" or manifest.get("origin") != "synthetic exercise":
        raise ValueError("unexpected input manifest")
    if set(manifest.get("sha256", {})) != set(INPUT_NAMES):
        raise ValueError("unexpected input inventory")
    content = {}
    for name in INPUT_NAMES:
        raw = (input_dir / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != manifest["sha256"][name]:
            raise ValueError(f"SHA-256 mismatch for {name}")
        content[name] = raw.decode("utf-8")
    return manifest, content


def csv_rows(text, expected):
    reader = csv.DictReader(text.splitlines())
    if reader.fieldnames != expected:
        raise ValueError("unexpected CSV columns")
    rows = list(reader)
    if any(None in row for row in rows):
        raise ValueError("CSV row has extra fields")
    return rows


def minutes_between(start, end):
    value = (end - start).total_seconds() / 60
    if value < 0:
        raise ValueError("recovery chronology is inconsistent")
    return int(value) if value.is_integer() else round(value, 2)


def analyze(manifest, content):
    exercise = json.loads(content["exercise.json"])
    if exercise.get("case_id") != manifest["case_id"] or exercise.get("origin") != "synthetic exercise":
        raise ValueError("exercise identity does not match manifest")
    milestones = csv_rows(content["milestones.csv"], ["milestone_id", "at_utc", "record_id", "source", "observation"])
    decisions = csv_rows(content["decisions.csv"], ["decision_id", "at_utc", "owner_role", "decision", "status", "reason", "linked_record"])
    risks = csv_rows(content["risks.csv"], ["risk_id", "risk", "likelihood", "impact", "rating", "owner_role", "treatment", "verification", "status"])
    if not milestones or not decisions or not risks:
        raise ValueError("an exercise register is empty")
    ids = [row["milestone_id"] for row in milestones]
    record_ids = [row["record_id"] for row in milestones]
    if len(ids) != len(set(ids)) or len(record_ids) != len(set(record_ids)):
        raise ValueError("duplicate milestone or source record")
    if any(not all(row.values()) for row in milestones + decisions + risks):
        raise ValueError("a required register field is blank")
    if len({row["decision_id"] for row in decisions}) != len(decisions) or len({row["risk_id"] for row in risks}) != len(risks):
        raise ValueError("duplicate decision or risk identifier")
    if any(row["linked_record"] not in record_ids for row in decisions):
        raise ValueError("a decision lacks a matching evidence record")
    for row in milestones + decisions:
        row["_time"] = instant(row["at_utc"])
    by_id = {row["milestone_id"]: row for row in milestones}
    measure = exercise["measurement"]
    if set(measure) != {"rto_start", "rto_end", "rpo_start", "rpo_end"}:
        raise ValueError("incomplete measurement definition")
    try:
        rto_start, rto_end, rpo_start, rpo_end = (by_id[measure[key]] for key in ("rto_start", "rto_end", "rpo_start", "rpo_end"))
    except KeyError as exc:
        raise ValueError(f"missing measurement milestone: {exc}") from exc
    if rto_start["milestone_id"] != rpo_end["milestone_id"] or rpo_start["_time"] > rto_start["_time"]:
        raise ValueError("RPO and RTO must share the outage milestone")
    if by_id["read_only_ready"]["_time"] > rto_end["_time"]:
        raise ValueError("validation precedes read-only readiness")
    targets = exercise["targets_minutes"]
    if any(type(targets[key]) is not int or targets[key] <= 0 for key in ("rto", "rpo")):
        raise ValueError("targets must be positive whole minutes")
    rto_actual = minutes_between(rto_start["_time"], rto_end["_time"])
    rpo_actual = minutes_between(rpo_start["_time"], rpo_end["_time"])
    if not any(row["status"] == "pending" and "write" in row["decision"].lower() for row in decisions):
        raise ValueError("full-write reopening gate is not recorded")

    report = {
        "case_id": exercise["case_id"],
        "simulation": True,
        "service": exercise["service"],
        "minimum_service": exercise["minimum_service"],
        "input_integrity": {
            "sha256": manifest["sha256"],
            "meaning": "Local exercise-file integrity check; not independent provenance."
        },
        "measurements": {
            "rto": {
                "basis": "Outage to validated minimum read-only service",
                "start_record": rto_start["record_id"],
                "end_record": rto_end["record_id"],
                "start_at": rto_start["at_utc"],
                "end_at": rto_end["at_utc"],
                "actual_minutes": rto_actual,
                "target_minutes": targets["rto"],
                "result": "pass" if rto_actual <= targets["rto"] else "fail"
            },
            "rpo": {
                "basis": "Latest recoverable commit to outage; possible data exposure window",
                "start_record": rpo_start["record_id"],
                "end_record": rpo_end["record_id"],
                "start_at": rpo_start["at_utc"],
                "end_at": rpo_end["at_utc"],
                "actual_minutes": rpo_actual,
                "target_minutes": targets["rpo"],
                "result": "pass" if rpo_actual <= targets["rpo"] else "fail",
                "actual_records_lost": "unknown"
            }
        },
        "reopening_gate": "Read-only service is validated; full writes remain closed pending reconciliation and risk-owner acceptance.",
        "decision_register": [{key: value for key, value in row.items() if key != "_time"} for row in decisions],
        "risk_treatment_register": risks
    }
    return report, milestones


def write_outputs(out_dir, report, milestones):
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    with (out_dir / "timeline.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(("at_utc", "milestone_id", "record_id", "source", "observation"))
        for row in sorted(milestones, key=lambda item: (item["_time"], item["milestone_id"])):
            writer.writerow(tuple(row[key] for key in ("at_utc", "milestone_id", "record_id", "source", "observation")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, default=ROOT / "inputs")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "output")
    args = parser.parse_args()
    try:
        manifest, content = checked_inputs(args.input_dir)
        report, milestones = analyze(manifest, content)
        write_outputs(args.out_dir, report, milestones)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"RTO {report['measurements']['rto']['actual_minutes']} min: {report['measurements']['rto']['result']}; RPO {report['measurements']['rpo']['actual_minutes']} min: {report['measurements']['rpo']['result']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
