#!/usr/bin/env python3
"""Correlate a small synthetic incident record after checking its file hash."""

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def instant(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError(f"expected UTC timestamp: {value}")
    return parsed


def load_evidence(input_dir):
    manifest = json.loads((input_dir / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("case_id") != "LAB-IR-02" or manifest.get("origin") != "synthetic exercise":
        raise ValueError("unexpected evidence manifest")
    artifact = manifest["artifact"]
    if artifact["path"] != "events.jsonl":
        raise ValueError("unexpected artifact path")
    evidence = (input_dir / artifact["path"]).read_bytes()
    digest = hashlib.sha256(evidence).hexdigest()
    if digest != artifact["sha256"]:
        raise ValueError("SHA-256 mismatch for events.jsonl")
    events = [json.loads(line) for line in evidence.decode("utf-8").splitlines() if line.strip()]
    ids = [event["record_id"] for event in events]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate record_id")
    for event in events:
        event["_time"] = instant(event["observed_at"])
        for key in ("source", "event_type", "actor", "host", "detail"):
            if not isinstance(event.get(key), str) or not event[key]:
                raise ValueError(f"invalid {key} in {event['record_id']}")
    events.sort(key=lambda item: (item["_time"], item["record_id"]))
    return events, digest


def record_ids(events):
    return [event["record_id"] for event in events]


def investigate(events, digest):
    successes = [e for e in events if e["event_type"] == "login_success"]
    candidate = None
    for success in successes:
        failures = [
            e for e in events
            if e["event_type"] == "login_failed"
            and e["actor"] == success["actor"]
            and e.get("src_ip") == success.get("src_ip")
            and success["_time"] - timedelta(minutes=5) <= e["_time"] < success["_time"]
        ]
        count = sum(e.get("attempts", 1) for e in failures)
        if count >= 8:
            candidate = (success, failures, count)
            break
    if candidate is None:
        raise ValueError("exercise correlation not found: eight failures and a same-source success")
    success, failures, count = candidate
    if not all(isinstance(e.get("attempts", 1), int) and e.get("attempts", 1) > 0 for e in failures):
        raise ValueError("invalid failure attempt count")

    session = success.get("session_ref")
    client = success.get("client_host")
    if not session or not client:
        raise ValueError("missing session or client host evidence")

    def following(event_type, predicate=lambda _e: True):
        return next((
            e for e in events
            if e["event_type"] == event_type and e["actor"] == success["actor"]
            and success["_time"] < e["_time"] <= success["_time"] + timedelta(minutes=10)
            and e.get("session_ref") == session
            and e.get("client_host", e["host"]) == client
            and predicate(e)
        ), None)

    process = following("process_start", lambda e: e.get("encoded_command") is True)
    share = following("share_read")
    flow = following("outbound_flow")
    alert = following("alert")
    isolation = next((e for e in events if e["event_type"] == "host_isolated" and process and e["host"] == process["host"] and alert and e["_time"] >= alert["_time"]), None)
    disabled = next((e for e in events if e["event_type"] == "account_disabled" and e.get("target_actor") == success["actor"]), None)
    revoked = next((e for e in events if e["event_type"] == "sessions_revoked" and e.get("target_actor") == success["actor"]), None)
    handoff = next((e for e in events if e["event_type"] == "handoff"), None)
    if not all((process, share, flow, alert, isolation, disabled, revoked, handoff)):
        raise ValueError("exercise lacks one or more required investigation or response records")
    if type(share.get("read_count")) is not int or share["read_count"] < 0:
        raise ValueError("invalid share read count")
    if type(flow.get("bytes_out")) is not int or flow["bytes_out"] < 0:
        raise ValueError("invalid outbound byte count")
    if not all(alert["_time"] <= event["_time"] <= handoff["_time"] for event in (isolation, disabled, revoked)):
        raise ValueError("response chronology is inconsistent")

    return {
        "case_id": "LAB-IR-02",
        "simulation": True,
        "evidence_verification": {
            "artifact": "inputs/events.jsonl",
            "sha256": digest,
            "record_count": len(events),
            "meaning": "Local file-integrity check against the supplied manifest; not proof of external authenticity."
        },
        "assessment": {
            "classification": "suspected service-account compromise",
            "confidence": "moderate",
            "data_exfiltration": "unconfirmed",
            "reason": "The account, client host, synthetic session reference and timing correlate the records. The flow has no payload or destination attribution."
        },
        "findings": [
            {
                "finding": "Password-attempt burst followed by a same-source success",
                "observed": f"{count} failed attempts in five minutes before sign-in for {success['actor']} from {success['src_ip']}.",
                "records": record_ids(failures) + [success["record_id"]]
            },
            {
                "finding": "Post-sign-in host and share activity",
                "observed": f"Encoded PowerShell launch and {share['read_count']} share reads occurred after the sign-in; authorisation and baseline are unknown.",
                "records": [process["record_id"], share["record_id"]]
            },
            {
                "finding": "Outbound flow merits review",
                "observed": f"{flow['bytes_out']} outbound bytes were logged to {flow['dst_ip']}; content and data impact are unknown.",
                "records": [flow["record_id"]]
            }
        ],
        "response": {
            "alert_at": alert["observed_at"],
            "host_isolated_at": isolation["observed_at"],
            "alert_to_isolation_minutes": int((isolation["_time"] - alert["_time"]).total_seconds() / 60),
            "account_disabled_at": disabled["observed_at"],
            "sessions_revoked_at": revoked["observed_at"],
            "handoff_at": handoff["observed_at"],
            "records": record_ids([alert, isolation, disabled, revoked, handoff])
        },
        "handoff_questions": [
            "Was the sign-in and script authorised by the service owner?",
            "What was the decoded command and its process ancestry?",
            "What do proxy/DNS and destination ownership show about the outbound flow?",
            "Which files were read, and does a business baseline explain the count?",
            "What evidence is needed before impact, eradication, and recovery decisions?"
        ]
    }


def write_outputs(events, report, out_dir, timesketch=False):
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    with (out_dir / "timeline.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(("observed_at", "record_id", "source", "event_type", "actor", "host", "detail"))
        for event in events:
            writer.writerow(tuple(event[key] for key in ("observed_at", "record_id", "source", "event_type", "actor", "host", "detail")))
    if timesketch:
        # Timesketch accepts these three required fields plus arbitrary extra columns.
        with (out_dir / "timesketch.csv").open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(("message", "datetime", "timestamp_desc", "record_id", "source", "event_type", "actor", "host"))
            for event in events:
                writer.writerow((
                    f"{event['event_type']}: {event['detail']}",
                    event["_time"].isoformat(),
                    "Observed event time",
                    event["record_id"],
                    event["source"],
                    event["event_type"],
                    event["actor"],
                    event["host"],
                ))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, default=ROOT / "inputs")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "output")
    parser.add_argument("--timesketch", action="store_true", help="also export a Timesketch-compatible CSV")
    args = parser.parse_args()
    try:
        events, digest = load_evidence(args.input_dir)
        write_outputs(events, investigate(events, digest), args.out_dir, args.timesketch)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    suffix = ", and timesketch.csv" if args.timesketch else ""
    print(f"Verified {len(events)} synthetic records; wrote {args.out_dir}/report.json and timeline.csv{suffix}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
