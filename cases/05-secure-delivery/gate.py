"""Evaluate synthetic SBOM and build evidence for a release decision."""

import argparse
import json
import re
from datetime import date
from pathlib import Path


DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SEVERITIES = {"low", "medium", "high", "critical"}


def validate(evidence):
    date.fromisoformat(evidence["as_of"])
    ids = [release["id"] for release in evidence["releases"]]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate release ID")
    for release in evidence["releases"]:
        if not DIGEST.fullmatch(release["artifact_digest"]):
            raise ValueError("Invalid artifact digest format")
        for section in (release.get("sbom"), release.get("provenance")):
            if section is not None and not DIGEST.fullmatch(section["subject_digest"]):
                raise ValueError("Invalid evidence subject digest format")
        if release.get("sbom"):
            for component in release["sbom"].get("components", []):
                if "vulnerability" not in component:
                    raise ValueError("Missing component vulnerability assessment")
                vulnerability = component["vulnerability"]
                if vulnerability is not None and (not isinstance(vulnerability, dict)
                                                  or not vulnerability.get("id")
                                                  or vulnerability.get("severity") not in SEVERITIES):
                    raise ValueError("Unrecognised vulnerability severity")
        for exception in release["exceptions"]:
            date.fromisoformat(exception["expires"])
            if exception["control"] != "high_vulnerability" or not DIGEST.fullmatch(exception["artifact_digest"]):
                raise ValueError("Unrecognised exception control or digest")


def exception_for(release, component, vulnerability, as_of, policy):
    for item in release["exceptions"]:
        if (item["control"] != "high_vulnerability"
                or item["component"] != component["name"]
                or item["component_version"] != component["version"]
                or item["advisory"] != vulnerability["id"]
                or item["release_id"] != release["id"]
                or item["artifact_digest"] != release["artifact_digest"]):
            continue
        if (item["approver_role"] == policy["security_approver_role"]
                and item["ticket"] and item["reason"]
                and date.fromisoformat(item["expires"]) >= as_of):
            return item
    return None


def evaluate_release(release, policy, as_of):
    blockers = []
    accepted = []
    digest = release["artifact_digest"]
    source = release["source"]
    sbom = release.get("sbom")
    if not sbom:
        blockers.append("SBOM missing")
    elif sbom["subject_digest"] != digest:
        blockers.append("SBOM subject digest does not match release artifact")
    if sbom and not sbom.get("components"):
        blockers.append("SBOM has no components")

    provenance = release.get("provenance")
    if not provenance:
        blockers.append("Build provenance missing")
    else:
        verification = provenance.get("verification") or {}
        if verification.get("status") != "verified" or not verification.get("verifier"):
            blockers.append("Provenance verification evidence missing or failed")
        if provenance["subject_digest"] != digest:
            blockers.append("Provenance subject digest does not match release artifact")
        if provenance["builder"] not in policy["allowed_builders"]:
            blockers.append("Builder is not approved")
        if provenance["source"] != source:
            blockers.append("Provenance source does not match release source")
    if source["ref"] not in policy["allowed_refs"]:
        blockers.append("Source ref is not approved")

    if sbom:
        for component in sbom.get("components", []):
            name = component["name"]
            if component["license"] in policy["blocked_licenses"]:
                blockers.append(f"Blocked license on {name}: {component['license']}")
            vulnerability = component["vulnerability"]
            if vulnerability is not None and vulnerability["severity"] in ("high", "critical"):
                waiver = exception_for(release, component, vulnerability, as_of, policy)
                if waiver:
                    accepted.append({"component": name, "advisory": vulnerability["id"],
                                     "component_version": component["version"],
                                     "release_id": release["id"], "artifact_digest": digest,
                                     "ticket": waiver["ticket"], "expires": waiver["expires"]})
                else:
                    blockers.append(f"Unwaived {vulnerability['severity']} vulnerability on {name}: {vulnerability['id']}")
    decision = "BLOCK" if blockers else "CONDITIONAL_PASS" if accepted else "PASS"
    return {"release": release["id"], "decision": decision, "artifact_digest": digest,
            "source": source, "components": len(sbom["components"]) if sbom else 0,
            "blockers": blockers, "accepted_exceptions": accepted,
            "next_action": ("Do not promote; repair evidence or components and rerun gate"
                            if blockers else "Promote only under the approved exception before expiry"
                            if accepted else "Eligible for promotion under this offline policy")}


def analyze(evidence):
    validate(evidence)
    as_of = date.fromisoformat(evidence["as_of"])
    return {"as_of": evidence["as_of"], "releases": [evaluate_release(r, evidence["policy"], as_of)
                                                     for r in evidence["releases"]]}


def render(result):
    lines = ["# Secure delivery release gate", "",
             f"Evidence date: {result['as_of']}. All artifacts, hashes, vulnerabilities, and attestations are synthetic.", "",
             "## Decisions", "",
             "| Release | Gate | Evidence issue or exception | Action |",
             "| --- | --- | --- | --- |"]
    for release in result["releases"]:
        issues = "; ".join(release["blockers"]) or "; ".join(
            f"{e['ticket']} for {e['component']} through {e['expires']}" for e in release["accepted_exceptions"]) or "none"
        lines.append(f"| {release['release']} | {release['decision']} | {issues} | {release['next_action']} |")
    lines += ["", "## Evidence trail", ""]
    for release in result["releases"]:
        lines += [f"### {release['release']}: {release['decision']}", "",
                  f"- Artifact: `{release['artifact_digest']}`.",
                  f"- Source: `{release['source']['repository']}` at `{release['source']['ref']}` / `{release['source']['commit']}`.",
                  f"- SBOM components listed: {release['components']}.",
                  f"- Blockers: {'; '.join(release['blockers']) or 'none'}.",
                  f"- Accepted exceptions: {', '.join(e['ticket'] + ' (' + e['component'] + '@' + e['component_version'] + ', ' + e['advisory'] + ', digest ' + e['artifact_digest'][7:19] + '...)' for e in release['accepted_exceptions']) or 'none'}.", ""]
    lines += ["## Policy boundary and limits", "",
              "Missing or failed provenance, mismatched artifact digests, unapproved builders or refs, missing SBOMs, and blocked licenses cannot be waived by a dependency exception. A high or critical component vulnerability needs a matching, unexpired Product Security exception bound to the advisory, component version, release ID, and artifact digest, with a ticket and reason; then the result is conditional. Unknown severity labels are rejected.",
              "The `verification.status` field represents a fictional upstream verifier result. This program does not verify signatures, compute hashes, fetch advisories, establish SBOM completeness, or deploy artifacts. A real gate must ingest trusted verifier output and independently bind it to the release digest.", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("data/release_evidence.json"))
    parser.add_argument("--output", type=Path, default=Path("outputs"))
    args = parser.parse_args()
    result = analyze(json.loads(args.input.read_text()))
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "decisions.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    (args.output / "report.md").write_text(render(result))
    print(" ".join(f"{r['release']}={r['decision']}" for r in result["releases"]))


if __name__ == "__main__":
    main()
