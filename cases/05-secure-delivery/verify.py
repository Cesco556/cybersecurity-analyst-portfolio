"""Exercise release-gate boundaries and compare checked artifacts."""

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
import gate  # noqa: E402


ROOT = Path(__file__).resolve().parent
evidence = json.loads((ROOT / "data/release_evidence.json").read_text())
result = gate.analyze(evidence)
decisions = {r["release"]: r for r in result["releases"]}

assert {name: record["decision"] for name, record in decisions.items()} == {
    "rc1-missing-provenance": "BLOCK",
    "rc2-accepted-exception": "CONDITIONAL_PASS",
    "rc3-clean": "PASS",
    "rc4-digest-mismatch": "BLOCK",
}
assert "Build provenance missing" in decisions["rc1-missing-provenance"]["blockers"]
assert decisions["rc1-missing-provenance"]["accepted_exceptions"]
assert decisions["rc2-accepted-exception"]["accepted_exceptions"][0]["artifact_digest"] == decisions["rc2-accepted-exception"]["artifact_digest"]
assert any("digest" in blocker for blocker in decisions["rc4-digest-mismatch"]["blockers"])

for field, wrong in (("advisory", "SIM-ADV-999"), ("component_version", "1.4.1"),
                     ("release_id", "rc3-clean"),
                     ("artifact_digest", "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")):
    wrong_scope = copy.deepcopy(evidence)
    next(r for r in wrong_scope["releases"] if r["id"] == "rc2-accepted-exception")["exceptions"][0][field] = wrong
    scoped = {r["release"]: r for r in gate.analyze(wrong_scope)["releases"]}["rc2-accepted-exception"]
    assert scoped["decision"] == "BLOCK" and any("Unwaived" in blocker for blocker in scoped["blockers"]), field

expired = copy.deepcopy(evidence)
next(r for r in expired["releases"] if r["id"] == "rc2-accepted-exception")["exceptions"][0]["expires"] = "2026-12-02"
assert {r["release"]: r for r in gate.analyze(expired)["releases"]}["rc2-accepted-exception"]["decision"] == "BLOCK"

failed_verification = copy.deepcopy(evidence)
next(r for r in failed_verification["releases"] if r["id"] == "rc3-clean")["provenance"]["verification"]["status"] = "failed"
assert {r["release"]: r for r in gate.analyze(failed_verification)["releases"]}["rc3-clean"]["decision"] == "BLOCK"

blocked_license = copy.deepcopy(evidence)
next(r for r in blocked_license["releases"] if r["id"] == "rc2-accepted-exception")["sbom"]["components"][1]["license"] = "GPL-3.0-only"
item = {r["release"]: r for r in gate.analyze(blocked_license)["releases"]}["rc2-accepted-exception"]
assert item["decision"] == "BLOCK" and any("Blocked license" in blocker for blocker in item["blockers"])

unknown_severity = copy.deepcopy(evidence)
next(r for r in unknown_severity["releases"] if r["id"] == "rc2-accepted-exception")["sbom"]["components"][1]["vulnerability"]["severity"] = "severe-ish"
try:
    gate.analyze(unknown_severity)
except ValueError as exc:
    assert "severity" in str(exc)
else:
    raise AssertionError("Unrecognised severity was accepted")

missing_assessment = copy.deepcopy(evidence)
next(r for r in missing_assessment["releases"] if r["id"] == "rc3-clean")["sbom"]["components"][0].pop("vulnerability")
try:
    gate.analyze(missing_assessment)
except ValueError as exc:
    assert "Missing component" in str(exc)
else:
    raise AssertionError("Missing vulnerability assessment was accepted")

with tempfile.TemporaryDirectory() as temp:
    output = Path(temp)
    subprocess.run([sys.executable, str(ROOT / "gate.py"), "--input",
                    str(ROOT / "data/release_evidence.json"), "--output", str(output)],
                   check=True, capture_output=True, text=True)
    for name in ("decisions.json", "report.md"):
        assert (output / name).read_bytes() == (ROOT / "outputs" / name).read_bytes(), name

print("Secure delivery gate checks passed; outputs reproduce exactly.")
