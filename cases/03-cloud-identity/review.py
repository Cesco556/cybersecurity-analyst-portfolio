"""Review a synthetic multi-account identity and entitlement snapshot."""

import argparse
import json
from collections import defaultdict, deque
from datetime import date
from pathlib import Path


def validate(snapshot):
    identities = {item["id"]: item for item in snapshot["identities"]}
    groups = {item["id"]: item for item in snapshot["groups"]}
    resources = {item["id"]: item for item in snapshot["resources"]}
    if len(identities) != len(snapshot["identities"]) or len(groups) != len(snapshot["groups"]):
        raise ValueError("Duplicate identity or group ID")
    if set(identities) & set(groups):
        raise ValueError("Identity and group IDs overlap")
    if len(resources) != len(snapshot["resources"]):
        raise ValueError("Duplicate resource ID")
    accounts = {item["account"] for item in snapshot["resources"]}
    if not set(snapshot["target_accounts"]) <= accounts:
        raise ValueError("Unknown target account")
    for membership in snapshot["memberships"]:
        member = identities.get(membership["member"]) or groups.get(membership["member"])
        group = groups.get(membership["group"])
        if member is None or group is None:
            raise ValueError("Membership references an unknown node")
        if member["account"] != group["account"]:
            raise ValueError("Cross-account membership requires explicit trust evidence")
    for grant in snapshot["grants"]:
        group = groups.get(grant["group"])
        resource = resources.get(grant["resource"])
        if group is None or resource is None:
            raise ValueError("Grant references an unknown node")
        if group["account"] != resource["account"]:
            raise ValueError("Cross-account grant requires explicit trust evidence")
    date.fromisoformat(snapshot["as_of"])
    for identity in identities.values():
        date.fromisoformat(identity["last_used"])
    for exception in snapshot["exceptions"]:
        if exception["identity"] not in identities or exception["resource"] not in resources:
            raise ValueError("Exception references an unknown node")
        date.fromisoformat(exception["expires"])


def analyze(snapshot):
    validate(snapshot)
    as_of = date.fromisoformat(snapshot["as_of"])
    identities = {item["id"]: item for item in snapshot["identities"]}
    resources = {item["id"]: item for item in snapshot["resources"]}
    memberships = defaultdict(list)
    grants = defaultdict(list)
    for edge in snapshot["memberships"]:
        memberships[edge["member"]].append(edge["group"])
    for grant in snapshot["grants"]:
        grants[grant["group"]].append(grant)
    entitlements = []
    findings = []
    for identity_id in sorted(identities):
        identity = identities[identity_id]
        if identity["status"] != "active":
            continue
        days_idle = (as_of - date.fromisoformat(identity["last_used"])).days
        if days_idle < 0:
            raise ValueError("Last-used date is in the future")
        queue = deque([(identity_id, [identity_id])])
        while queue:
            node, path = queue.popleft()
            for group_id in sorted(memberships[node]):
                if group_id in path:
                    continue
                group_path = path + [group_id]
                queue.append((group_id, group_path))
                for grant in sorted(grants[group_id], key=lambda g: (g["resource"], g["action"])):
                    resource = resources[grant["resource"]]
                    exception = next((e for e in snapshot["exceptions"]
                                      if e["identity"] == identity_id
                                      and e["resource"] == resource["id"]
                                      and e["action"] == grant["action"]
                                      and date.fromisoformat(e["expires"]) >= as_of), None)
                    row = {
                        "identity": identity_id,
                        "account": identity["account"],
                        "path": group_path + [resource["id"] + "#" + grant["action"]],
                        "resource": resource["id"],
                        "action": grant["action"],
                        "critical": resource["critical"],
                        "target_account": resource["account"] in snapshot["target_accounts"],
                        "exception": None if exception is None else {
                            "approved_by": exception["approved_by"],
                            "expires": exception["expires"],
                            "reason": exception["reason"],
                        },
                    }
                    entitlements.append(row)
                    if not (row["critical"] and row["target_account"]):
                        continue
                    flags = []
                    if days_idle > 90:
                        flags.append("dormant_over_90_days")
                    if identity["kind"] == "human" and identity["mfa"] is not True:
                        flags.append("mfa_missing")
                    if not identity["owner"]:
                        flags.append("owner_missing")
                    if not flags:
                        continue
                    severity = ("critical" if {"dormant_over_90_days", "mfa_missing"} <= set(flags)
                                else "high" if "owner_missing" in flags else "medium")
                    decision = ("Suspend access pending vendor review and remove inherited admin grant"
                                if severity == "critical" else
                                "Assign a named owner and reapprove or remove this entitlement"
                                if "owner_missing" in flags else
                                "Revalidate need and remediate identity hygiene")
                    findings.append({
                        "identity": identity_id, "resource": resource["id"],
                        "action": grant["action"], "path": row["path"],
                        "days_idle": days_idle, "flags": flags,
                        "severity": severity, "owner": identity["owner"],
                        "exception": row["exception"], "decision": decision,
                    })
    entitlements.sort(key=lambda r: (r["identity"], r["resource"], r["action"], r["path"]))
    rank = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda f: (rank[f["severity"]], f["identity"], f["resource"], f["path"]))
    for index, finding in enumerate(findings, 1):
        finding["id"] = f"ID-{index:02d}"
    return {"as_of": snapshot["as_of"], "target_accounts": snapshot["target_accounts"],
            "entitlements": entitlements, "findings": findings}


def render(result):
    lines = ["# Cloud identity entitlement review", "",
             f"Snapshot: {result['as_of']}. Scope: {', '.join(result['target_accounts'])}.",
             "All accounts are traversed, but findings are raised only for critical resources in scope.",
             "", "## Findings", ""]
    for finding in result["findings"]:
        lines += [f"### {finding['id']} | {finding['severity'].upper()} | {finding['identity']}", "",
                  f"- Effective path: `{' -> '.join(finding['path'])}`",
                  f"- Evidence: {', '.join(finding['flags'])}; last used {finding['days_idle']} days before the snapshot.",
                  f"- Owner: {finding['owner'] or 'missing'}.",
                  f"- Exception: {finding['exception']['approved_by'] + ', expires ' + finding['exception']['expires'] if finding['exception'] else 'none'}.",
                  f"- Decision: {finding['decision']}.", ""]
    if not result["findings"]:
        lines += ["No risky critical entitlement in the selected accounts.", ""]
    lines += ["## Effective entitlement paths", "",
              "| Identity | Account | Path | In scope |", "| --- | --- | --- | --- |"]
    for row in result["entitlements"]:
        lines.append(f"| {row['identity']} | {row['account']} | `{' -> '.join(row['path'])}` | {'yes' if row['target_account'] else 'no'} |")
    lines += ["", "## Method and limits", "",
              "Memberships are traversed as a directed graph. Cycles are ignored per path. Cross-account edges are rejected without trust evidence. Active exceptions are shown but do not clear dormant, MFA, or ownership risk.",
              "This is a synthetic point-in-time review. It does not query a cloud tenant, validate live sign-ins, or prove that a role can be assumed at runtime.", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("data/access_snapshot.json"))
    parser.add_argument("--output", type=Path, default=Path("outputs"))
    args = parser.parse_args()
    result = analyze(json.loads(args.input.read_text()))
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "findings.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    (args.output / "report.md").write_text(render(result))
    print(f"Wrote {len(result['findings'])} findings and {len(result['entitlements'])} entitlement paths")


if __name__ == "__main__":
    main()
