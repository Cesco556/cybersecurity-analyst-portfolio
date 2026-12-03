"""Correlate a small, synthetic DNS and network-flow investigation."""

from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime, timedelta
from pathlib import Path


HERE = Path(__file__).resolve().parent
WINDOW = timedelta(minutes=20)
PRIORITY = {"INVESTIGATE": 0, "MONITOR": 1, "REVIEW": 2, "EXPECTED": 3}


def read_csv(path: Path, required: set[str]) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if not required.issubset(reader.fieldnames or []):
            raise ValueError(f"{path.name} lacks columns: {sorted(required - set(reader.fieldnames or []))}")
        return list(reader)


def timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def matching_flows(
    queries: list[dict[str, str]], flows: list[dict[str, str]]
) -> list[dict[str, str]]:
    """A flow must have the same source and resolved IP within 20 minutes of a DNS answer."""
    matched: dict[str, dict[str, str]] = {}
    for query in queries:
        if query["response_code"] != "NOERROR" or not query["answer_ip"]:
            continue
        start = timestamp(query["timestamp"])
        for flow in flows:
            if (
                flow["source_ip"] == query["source_ip"]
                and flow["destination_ip"] == query["answer_ip"]
                and start <= timestamp(flow["timestamp"]) <= start + WINDOW
            ):
                matched[flow["event_id"]] = flow
    return sorted(matched.values(), key=lambda item: item["event_id"])


def analyse(folder: Path = HERE) -> list[dict[str, object]]:
    assets = {
        row["source_ip"]: row
        for row in read_csv(folder / "assets.csv", {"asset_id", "source_ip", "role", "business_context"})
    }
    approved = {
        (row["domain"].lower(), row["destination_ip"], row["role"]): row["reason"]
        for row in read_csv(folder / "approved_services.csv", {"domain", "destination_ip", "role", "reason"})
    }
    dns = read_csv(
        folder / "dns.csv",
        {"event_id", "timestamp", "source_ip", "query", "answer_ip", "response_code"},
    )
    flows = read_csv(
        folder / "flows.csv",
        {"event_id", "timestamp", "source_ip", "destination_ip", "bytes_out", "bytes_in"},
    )
    grouped: dict[tuple[str, str], list[dict[str, str]]] = {}
    for query in dns:
        if query["source_ip"] not in assets:
            raise ValueError(f"Unknown source asset for {query['event_id']}")
        grouped.setdefault((query["source_ip"], query["query"].lower()), []).append(query)

    results: list[dict[str, object]] = []
    correlated_ids: set[str] = set()
    for (source_ip, domain), queries in grouped.items():
        asset = assets[source_ip]
        relevant = matching_flows(queries, flows)
        correlated_ids.update(flow["event_id"] for flow in relevant)
        out = sum(int(flow["bytes_out"]) for flow in relevant)
        inbound = sum(int(flow["bytes_in"]) for flow in relevant)
        ratio = round(out / max(inbound, 1), 1)
        answer_ips = {query["answer_ip"] for query in queries if query["answer_ip"]}
        approval = (
            approved.get((domain, next(iter(answer_ips)), asset["role"]))
            if len(answer_ips) == 1 else None
        )
        if approval:
            decision = "EXPECTED"
            rationale = approval
            action = "Retain as approved baseline; recheck if asset role or destination changes."
        elif not relevant:
            decision = "MONITOR"
            rationale = "DNS answer exists, but no matching flow in the supplied window"
            action = "Check proxy and endpoint logs for a connection; DNS resolution alone does not prove transfer."
        elif len(queries) >= 2 and out >= 1_000_000 and ratio >= 10:
            decision = "INVESTIGATE"
            rationale = "Repeated DNS plus matched, strongly outbound traffic from an unapproved endpoint"
            action = "Preserve DNS, flow and endpoint records; verify process and destination before containment."
        else:
            decision = "REVIEW"
            rationale = "Unapproved resolved destination with matched traffic; transfer threshold not met"
            action = "Validate service ownership and compare with normal traffic before escalation."
        results.append(
            {
                "asset": asset["asset_id"],
                "context": asset["business_context"],
                "domain": domain,
                "decision": decision,
                "rationale": rationale,
                "dns_events": [query["event_id"] for query in queries],
                "flow_events": [flow["event_id"] for flow in relevant],
                "bytes_out": out,
                "bytes_in": inbound,
                "out_in_ratio": ratio,
                "action": action,
            }
        )
    for flow in flows:
        if flow["event_id"] in correlated_ids:
            continue
        out = int(flow["bytes_out"])
        inbound = int(flow["bytes_in"])
        ratio = round(out / max(inbound, 1), 1)
        if out < 1_000_000 or ratio < 10:
            continue
        asset = assets.get(flow["source_ip"])
        if asset is None:
            raise ValueError(f"Unknown source asset for {flow['event_id']}")
        results.append(
            {
                "asset": asset["asset_id"],
                "context": asset["business_context"],
                "domain": f"unresolved {flow['destination_ip']}",
                "decision": "INVESTIGATE",
                "rationale": "Strongly outbound flow without a same-host DNS answer in supplied records",
                "dns_events": [],
                "flow_events": [flow["event_id"]],
                "bytes_out": out,
                "bytes_in": inbound,
                "out_in_ratio": ratio,
                "action": "Preserve flow and endpoint records; check direct-IP use and resolver coverage before containment.",
            }
        )
    return sorted(results, key=lambda item: (PRIORITY[str(item["decision"])], str(item["asset"])))


def render(results: list[dict[str, object]]) -> str:
    lines = [
        "# Network investigation briefing",
        "",
        "Synthetic lab evidence from 30 November 2026. Domains use `.example` and public IPs use documentation ranges.",
        "",
        "| Decision | Asset | Domain or destination | DNS / flow events | Out / in | Analyst reason |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in results:
        ids = f"{', '.join(item['dns_events']) or 'none'} / {', '.join(item['flow_events']) or 'none'}"
        traffic = f"{int(item['bytes_out']):,} / {int(item['bytes_in']):,} bytes"
        lines.append(
            f"| {item['decision']} | {item['asset']} | `{item['domain']}` | {ids} | {traffic} | {item['rationale']} |"
        )
    lines.extend(["", "## Next actions", ""])
    for item in results:
        lines.append(f"- **{item['asset']} · {item['decision']}:** {item['action']}")
    lines.extend(
        [
            "",
            "## Limits",
            "",
            "A DNS answer and a matching flow support a connection hypothesis, not process identity, data content, intent or attribution. Flow coverage and the approved-service list may be incomplete. The large backup flow is approved context; F005 is from another host and must not be attributed to ENG-LT-04 or its DNS query.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print structured findings")
    args = parser.parse_args()
    findings = analyse()
    print(json.dumps(findings, indent=2) if args.json else render(findings), end="\n" if args.json else "")


if __name__ == "__main__":
    main()
