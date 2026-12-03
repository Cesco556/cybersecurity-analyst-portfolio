"""Offline change review for one AWS CloudFormation log archive stack."""
import argparse
import hashlib
import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIELDS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def read_json(path):
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON field {k}")
            obj[k] = v
        return obj
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def review(candidate, baseline, change, as_of):
    manifest = read_json(ROOT / "change-record.json")
    if digest(baseline) != manifest["rollback_sha256"]:
        raise ValueError("baseline differs from the recorded rollback artifact")
    known, proposed = read_json(baseline), read_json(candidate)
    if not isinstance(proposed, dict):
        raise ValueError("expected a CloudFormation template object")
    blockers = []
    resources = proposed.get("Resources", {})
    if not isinstance(resources, dict) or set(resources) != {"LogArchive"}:
        return "HOLD", ["SCOPE: expected one LogArchive resource"], []
    bucket = resources["LogArchive"]
    if not isinstance(bucket, dict):
        raise ValueError("invalid resource declaration")
    attrs = bucket.get("Properties", {})
    if not isinstance(attrs, dict):
        raise ValueError("invalid resource properties")
    original = known["Resources"]["LogArchive"]
    # An unattended review may only decide on this small set of literal controls.
    if {k:v for k,v in proposed.items() if k != "Resources"} != {k:v for k,v in known.items() if k != "Resources"}:
        blockers.append("SCOPE: template-level change requires platform review")
    if {k:v for k,v in bucket.items() if k != "Properties"} != {k:v for k,v in original.items() if k != "Properties"}:
        blockers.append("RETENTION: resource identity and retain policies must be preserved")
    controls = {"PublicAccessBlockConfiguration", "VersioningConfiguration", "Tags"}
    if {k:v for k,v in attrs.items() if k not in controls} != {k:v for k,v in original["Properties"].items() if k not in controls}:
        blockers.append("SCOPE: additional property or changed encryption requires platform review")
    public = attrs.get("PublicAccessBlockConfiguration")
    if not isinstance(public, dict) or set(public) != set(FIELDS) or any(public[k] is not True for k in FIELDS):
        blockers.append("PUBLIC_ACCESS: all four public-access blocks must be explicitly enabled")
    if attrs.get("VersioningConfiguration") != {"Status":"Enabled"}:
        blockers.append("VERSIONING: evidence objects require versioning")
    tags = {}
    for item in attrs.get("Tags", []):
        if not isinstance(item, dict) or set(item) != {"Key","Value"} or not isinstance(item["Key"], str) or not isinstance(item["Value"], str) or item["Key"] in tags:
            raise ValueError("invalid or duplicate tag")
        tags[item["Key"]] = item["Value"]
    if tags.get("Owner") != "PlatformSecurity" or set(tags) - {"Owner", "CostCentre"}:
        blockers.append("OWNERSHIP: unknown tags or missing accountable team")
    conditions = []
    if tags.get("CostCentre") != "SEC-OPS":
        waiver = manifest["exception"]
        if (waiver["rule"] == "COST_TAG" and waiver["resource"] == "LogArchive"
                and waiver["approver_role"] == "Cloud Finance Owner" and waiver["ticket"] == change
                and waiver["candidate_sha256"] == digest(candidate)
                and date.fromisoformat(waiver["effective"]) <= as_of < date.fromisoformat(waiver["expires"])):
            conditions.append(f"COST_TAG: {change} expires {waiver['expires']} (exclusive)")
        else:
            blockers.append("COST_TAG: expected SEC-OPS or an active exception bound to these exact bytes")
    decision = "HOLD" if blockers else "CONDITIONAL" if conditions else "PASS"
    return decision, blockers, conditions


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("candidate", type=Path)
    p.add_argument("--baseline", type=Path, default=ROOT/"templates"/"last-approved.json")
    p.add_argument("--ticket", default="")
    p.add_argument("--as-of", type=date.fromisoformat, default=datetime.now(timezone.utc).date())
    args = p.parse_args()
    try:
        verdict, blockers, conditions = review(args.candidate, args.baseline, args.ticket, args.as_of)
    except (ValueError, OSError, TypeError, KeyError) as err:
        print(json.dumps({"decision":"HOLD", "error":str(err)}))
        return 2
    print(json.dumps({"decision":verdict,"blockers":blockers,"conditions":conditions}, indent=2))
    # Conditional candidates require a human decision in the release process.
    return {"PASS":0,"HOLD":1,"CONDITIONAL":3}[verdict]


if __name__ == "__main__":
    sys.exit(main())
