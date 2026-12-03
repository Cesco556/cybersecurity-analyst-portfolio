"""Validate freshness, independence, conflicting context and the checked briefing."""

import copy
import json
from pathlib import Path

from assess import assess, render


def main() -> None:
    root = Path(__file__).resolve().parent
    data = json.loads((root / "observations.json").read_text(encoding="utf-8"))
    findings = {item["indicator"]: item for item in assess(data)}
    assert findings["cdn-sync.example"]["decision"] == "ESCALATE"
    assert findings["cdn-sync.example"]["confidence"] == "high for activity"
    assert findings["198.51.100.44"]["decision"] == "VALIDATE"
    assert findings["reset-helpdesk.example"]["decision"] == "COLLECT"
    assert findings["legacy-c2.example"]["decision"] == "EXPIRE"
    assert findings["legacy-c2.example"]["expired_evidence"] == ["T07", "T08"]
    assert findings["backup-gateway.example"]["decision"] == "DECONFLICT"
    assert findings["backup-gateway.example"]["review_by"] == "2026-12-05T12:00:00Z"

    same_sensor = copy.deepcopy(data)
    same_sensor["indicators"][0]["observations"][1]["independence_group"] = "resolver"
    downgraded = {item["indicator"]: item for item in assess(same_sensor)}
    assert downgraded["cdn-sync.example"]["decision"] == "VALIDATE", "Duplicate sensor cannot create high confidence"

    after_approval = copy.deepcopy(data)
    after_approval["as_of"] = "2026-12-06T12:00:00Z"
    rechecked = {item["indicator"]: item for item in assess(after_approval)}
    assert rechecked["backup-gateway.example"]["decision"] == "VALIDATE", "Expired approval cannot deconflict current traffic"

    expected = (root / "expected_briefing.md").read_text(encoding="utf-8")
    assert render(data, assess(data)) == expected, "Briefing differs from reviewed example"
    print("Verified five intelligence decisions, source independence, expiry, deconfliction and briefing output.")


if __name__ == "__main__":
    main()
