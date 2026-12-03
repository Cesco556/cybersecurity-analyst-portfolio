"""Create a time-bounded briefing from synthetic, offline intelligence observations."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path


HERE = Path(__file__).resolve().parent
ORDER = {"ESCALATE": 0, "VALIDATE": 1, "DECONFLICT": 2, "COLLECT": 3, "EXPIRE": 4}
ACTION_BY_DECISION = {
    "ESCALATE": "Scope assets and the time window behind the independent direct observations; preserve source records before containment.",
    "VALIDATE": "Seek another independent direct source and confirm destination ownership before containment or blocking.",
    "DECONFLICT": "Verify that the approved change covers the observed asset, destination and time; escalate if any element differs.",
    "COLLECT": "Seek an internal sighting or independent primary source; do not block from a reported tip alone.",
    "EXPIRE": "Retire from the active watchlist; reopen only when fresh evidence arrives.",
}


def timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp needs a timezone: {value}")
    return parsed


def utc_text(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def assess(data: dict[str, object]) -> list[dict[str, object]]:
    as_of = timestamp(str(data["as_of"]))
    seen_ids: set[str] = set()
    results: list[dict[str, object]] = []
    for indicator in data["indicators"]:
        observations = indicator["observations"]
        for observation in observations:
            event_id = observation["id"]
            if event_id in seen_ids:
                raise ValueError(f"Duplicate observation ID: {event_id}")
            seen_ids.add(event_id)
            if timestamp(observation["expires_at"]) < timestamp(observation["observed_at"]):
                raise ValueError(f"Expiry before observation: {event_id}")
        live = [
            item for item in observations
            if timestamp(item["observed_at"]) <= as_of < timestamp(item["expires_at"])
        ]
        stale = [item for item in observations if timestamp(item["expires_at"]) <= as_of]
        suspicious = [item for item in live if item["stance"] == "suspicious"]
        benign = [item for item in live if item["stance"] == "benign"]
        direct_groups = {
            item["independence_group"] for item in suspicious if item["basis"] == "direct"
        }
        if not suspicious:
            decision, confidence = "EXPIRE", "none"
            reason = "No current supporting suspicious observation"
        elif benign:
            decision, confidence = "DECONFLICT", "mixed"
            reason = "Observed anomaly overlaps a current approved-change record; verify its scope"
        elif len(direct_groups) >= 2:
            decision, confidence = "ESCALATE", "high for activity"
            reason = f"{len(direct_groups)} independent direct collection groups corroborate activity"
        elif direct_groups:
            decision, confidence = "VALIDATE", "medium for activity"
            reason = "One direct collection group; reported claims add context, not independent confirmation"
        else:
            decision, confidence = "COLLECT", "low"
            reason = "Only unverified reported intelligence is current"
        decision_evidence = live if decision == "DECONFLICT" else suspicious
        next_expiry = min((timestamp(item["expires_at"]) for item in decision_evidence), default=None)
        review_by = utc_text(next_expiry) if next_expiry else "none"
        results.append(
            {
                "indicator": indicator["value"],
                "question": indicator["question"],
                "decision": decision,
                "confidence": confidence,
                "reason": reason,
                "active_evidence": [item["id"] for item in live],
                "expired_evidence": [item["id"] for item in stale],
                "review_by": review_by,
                "next_step": ACTION_BY_DECISION[decision],
            }
        )
    return sorted(results, key=lambda item: (ORDER[str(item["decision"])], str(item["indicator"])))


def render(data: dict[str, object], results: list[dict[str, object]]) -> str:
    current = [item for item in results if item["decision"] != "EXPIRE"]
    if current:
        queue = "; ".join(f"{str(item['decision']).lower()} `{item['indicator']}`" for item in current)
        assessment = f"Current decisions: {queue}. These prioritise follow-up on the supplied observations, not malicious intent or actor attribution."
    else:
        assessment = "No indicator has current suspicious support at this as-of time. Retire the expired entries from active watchlists unless fresh evidence appears."
    lines = [
        "# Time-bounded threat intelligence briefing",
        "",
        f"**As of:** {data['as_of']}", "",
        "**Source:** Original synthetic exercise data. Domains use `.example`; IPs use documentation ranges.",
        "",
        "## Assessment",
        "",
        assessment,
        "",
        "| Decision | Indicator | Confidence | Active / expired evidence | Review by | Reason |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in results:
        evidence = f"{', '.join(item['active_evidence']) or 'none'} / {', '.join(item['expired_evidence']) or 'none'}"
        lines.append(
            f"| {item['decision']} | `{item['indicator']}` | {item['confidence']} | {evidence} | {item['review_by']} | {item['reason']} |"
        )
    lines.extend(["", "## Actions", ""])
    for item in results:
        lines.append(f"- **{item['indicator']} · {item['decision']}:** {item['next_step']}")
    lines.extend(
        [
            "",
            "## Confidence and gaps",
            "",
            "Confidence describes whether activity was observed in the supplied lab records. It is not a probability of maliciousness. Repeated events from one collection group do not count as independent corroboration. The simulated community tip has no supplied source artefact. No evidence here identifies an actor, proves data content, or justifies blocking an IP or domain across an organisation.",
            "",
            "Evidence is current from its observation time up to, but not including, its expiry time. Review-by times use the earliest actual UTC expiry of evidence supporting each current decision, including approved-change evidence for deconfliction. Reassess sooner if new evidence arrives.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print structured assessments")
    args = parser.parse_args()
    data = json.loads((HERE / "observations.json").read_text(encoding="utf-8"))
    results = assess(data)
    print(json.dumps(results, indent=2) if args.json else render(data, results), end="\n" if args.json else "")


if __name__ == "__main__":
    main()
