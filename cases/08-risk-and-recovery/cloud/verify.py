"""Run scope, negative, unknown-state and reproducibility checks."""

import copy
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
import assess  # noqa: E402


ROOT = Path(__file__).resolve().parent
data = assess.load_inputs(ROOT / "inputs")
result = assess.assess(data)
assert result["case_id"] == "LAB-CL-08"
assert result["overall"] == "NOT_READY"
assert result["counts"] == {"PASS": 6, "FAIL": 5, "UNKNOWN": 3}
assert len(result["checks"]) == 14


def check(report, control, subject_ending):
    return next(item for item in report["checks"]
                if item["control_id"] == control and item["subject"].endswith(subject_ending))


assert check(result, "CL-01", "atlas-audit")["status"] == "FAIL"
assert check(result, "CL-02", "atlas-audit")["status"] == "PASS"
assert check(result, "CL-03", "atlas-audit")["status"] == "PASS"
assert check(result, "CL-04", "atlas-prod-export")["status"] == "FAIL"
assert check(result, "CL-04", "atlas-prod-archive")["status"] == "UNKNOWN"
assert check(result, "CL-05", "statlasexports")["status"] == "FAIL"
assert check(result, "CL-05", "statlasarchive")["status"] == "UNKNOWN"
assert check(result, "CL-06", "statlasarchive/blobServices/default")["status"] == "UNKNOWN"
assert check(result, "CL-08", "kv-atlas-prod")["status"] == "FAIL"

not_logging = copy.deepcopy(data)
not_logging["trail_status"]["response"]["IsLogging"] = False
assert check(assess.assess(not_logging), "CL-03", "atlas-audit")["status"] == "FAIL"

no_status = copy.deepcopy(data)
no_status["trail_status"]["response"].pop("IsLogging")
assert check(assess.assess(no_status), "CL-03", "atlas-audit")["status"] == "UNKNOWN"

recovered_evidence = copy.deepcopy(data)
recovered_evidence["s3"]["records"].append({"bucket": "atlas-prod-archive", "response": {
    "PublicAccessBlockConfiguration": {flag: True for flag in assess.S3_FLAGS}}})
assert check(assess.assess(recovered_evidence), "CL-04", "atlas-prod-archive")["status"] == "PASS"

partial = copy.deepcopy(data)
next(r for r in partial["diagnostics"]["value"] if "statlasevidence/" in r["id"])["properties"].pop("logs")
assert check(assess.assess(partial), "CL-06", "statlasevidence/blobServices/default")["status"] == "UNKNOWN"

extra = copy.deepcopy(data)
extra["storage"]["value"].append({"id": "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-dev/providers/Microsoft.Storage/storageAccounts/stother",
                                  "type": "Microsoft.Storage/storageAccounts", "properties": {"allowBlobPublicAccess": True}})
assert assess.assess(extra)["counts"] == result["counts"]

invalid = copy.deepcopy(data)
invalid["s3"]["records"].append(copy.deepcopy(invalid["s3"]["records"][0]))
try:
    assess.assess(invalid)
except ValueError as exc:
    assert "Duplicate" in str(exc)
else:
    raise AssertionError("Duplicate S3 evidence accepted")

invalid = copy.deepcopy(data)
invalid["storage"]["subscription_id"] = "00000000-0000-0000-0000-000000000000"
try:
    assess.assess(invalid)
except ValueError as exc:
    assert "subscription mismatch" in str(exc)
else:
    raise AssertionError("Wrong subscription accepted")

invalid = copy.deepcopy(data)
invalid["s3"]["records"][1]["response"]["PublicAccessBlockConfiguration"]["RestrictPublicBuckets"] = "false"
try:
    assess.assess(invalid)
except ValueError as exc:
    assert "Invalid boolean" in str(exc)
else:
    raise AssertionError("Malformed boolean accepted")

with tempfile.TemporaryDirectory() as temp:
    subprocess.run([sys.executable, str(ROOT / "assess.py"), "--input-dir", str(ROOT / "inputs"),
                    "--out-dir", temp], check=True, capture_output=True, text=True)
    for filename in ("assessment.json", "report.md"):
        assert (Path(temp) / filename).read_bytes() == (ROOT / "examples" / filename).read_bytes(), filename

print("Cloud control checks passed; scoped reports reproduce exactly.")
