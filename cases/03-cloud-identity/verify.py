"""Run boundary checks and compare regenerated artifacts with checked outputs."""

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
import review  # noqa: E402


ROOT = Path(__file__).resolve().parent
snapshot = json.loads((ROOT / "data/access_snapshot.json").read_text())
result = review.analyze(snapshot)

assert [(f["identity"], f["severity"]) for f in result["findings"]] == [
    ("contractor-legacy", "critical"), ("svc-ledger-export", "high")
]
assert result["findings"][0]["path"] == [
    "contractor-legacy", "prod-ops", "prod-admin", "prod-finance/secrets#secrets:read"
]
assert not any(f["identity"] == "dev-ops" for f in result["findings"])
assert any(e["identity"] == "dev-ops" and not e["target_account"] for e in result["entitlements"])

cleaned = copy.deepcopy(snapshot)
next(i for i in cleaned["identities"] if i["id"] == "contractor-legacy")["mfa"] = True
next(i for i in cleaned["identities"] if i["id"] == "contractor-legacy")["last_used"] = "2026-12-02"
assert not any(f["identity"] == "contractor-legacy" for f in review.analyze(cleaned)["findings"])

cyclic = copy.deepcopy(snapshot)
cyclic["memberships"].append({"member": "prod-admin", "group": "prod-ops"})
assert len(review.analyze(cyclic)["entitlements"]) == 4

invalid = copy.deepcopy(snapshot)
invalid["memberships"].append({"member": "dev-ops", "group": "prod-admin"})
try:
    review.analyze(invalid)
except ValueError as exc:
    assert "Cross-account" in str(exc)
else:
    raise AssertionError("Cross-account membership was accepted")

with tempfile.TemporaryDirectory() as temp:
    output = Path(temp)
    subprocess.run([sys.executable, str(ROOT / "review.py"), "--input",
                    str(ROOT / "data/access_snapshot.json"), "--output", str(output)],
                   check=True, capture_output=True, text=True)
    for name in ("findings.json", "report.md"):
        assert (output / name).read_bytes() == (ROOT / "outputs" / name).read_bytes(), name

print("Cloud identity checks passed; outputs reproduce exactly.")
