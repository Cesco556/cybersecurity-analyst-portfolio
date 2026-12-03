"""Evaluate candidate rules against a separately labelled exercise shift."""
import csv
import sqlite3
from pathlib import Path
from datetime import datetime

HERE = Path(__file__).resolve().parent


def rows(name):
    with (HERE / name).open(newline="") as source:
        return list(csv.DictReader(source))


SCHEMAS = {
    "events": ("event_id", "time_utc", "host", "service", "publisher", "package_digest"),
    "approvals": ("ticket", "host", "service", "publisher", "package_digest", "start_utc", "end_utc"),
}


def check_time(value):
    try:
        canonical = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError) as exc:
        raise ValueError("Expected a UTC timestamp in YYYY-MM-DDTHH:MM:SSZ format") from exc
    if canonical != value:
        raise ValueError("Noncanonical UTC timestamp")


def replay(events, approvals):
    with sqlite3.connect(":memory:") as db:
        for name, data in (("events", events), ("approvals", approvals)):
            keys = SCHEMAS[name]
            for row in data:
                if set(row) != set(keys):
                    raise ValueError(f"Unexpected fields in {name}")
                for key in keys:
                    if key.endswith("_utc"):
                        check_time(row[key])
            if name == "approvals" and any(r["start_utc"] >= r["end_utc"] for r in data):
                raise ValueError("A change window must end after it starts")
            columns = ", ".join(keys)
            db.execute(f"CREATE TABLE {name} ({columns})")
            params = ", ".join("?" for _ in keys)
            db.executemany(f"INSERT INTO {name} VALUES ({params})", [[r[k] for k in keys] for r in data])
        return {r[0] for r in db.execute((HERE / "rule.sql").read_text())}


def report():
    events = rows("events.csv")
    labels = rows("dispositions.csv")
    ids = {r["event_id"] for r in events}
    if len(ids) != len(events) or ids != {r["event_id"] for r in labels} or len(ids) != len(labels):
        raise ValueError("Each event needs a unique ID and one disposition")
    if any(r["requires_review"] not in {"0", "1"} for r in labels):
        raise ValueError("Unknown disposition label")
    required = {r["event_id"] for r in labels if r["requires_review"] == "1"}
    approvals = rows("approvals.csv")
    publishers = {approval["publisher"] for approval in approvals}
    publisher_only = {e["event_id"] for e in events if e["publisher"] not in publishers}
    tuned = replay(events, approvals)
    result = ["# Shift replay", "", "| Rule | Alerts | Required reviews found | Benign alerts | Required reviews missed |",
              "| --- | ---: | ---: | ---: | ---: |"]
    candidates = [("All installations", ids), ("Trust change-listed publishers", publisher_only),
                  ("Match against approved changes", tuned)]
    for name, flagged in candidates:
        result.append(f"| {name} | {len(flagged)} | {len(flagged & required)} | {len(flagged - required)} | {len(required - flagged)} |")
    result += ["", "## Analyst queue", ""]
    for r in labels:
        if r["event_id"] in tuned:
            result.append(f"- {r['event_id']}. {r['reviewer_note']}.")
    return "\n".join(result) + "\n"


if __name__ == "__main__":
    print(report(), end="")
