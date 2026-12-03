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
    assert rechecked["backup-gateway.example"]["next_step"].startswith("Seek another independent direct source")

    on_expiry = copy.deepcopy(data)
    on_expiry["as_of"] = "2026-12-04T12:00:00Z"
    boundary = {item["indicator"]: item for item in assess(on_expiry)}
    assert boundary["198.51.100.44"]["decision"] == "COLLECT", "Evidence expires at the boundary, not a moment after"
    assert "T04" in boundary["198.51.100.44"]["expired_evidence"]

    offset_expiry = copy.deepcopy(data)
    offset_expiry["indicators"][0]["observations"][1]["expires_at"] = "2026-12-07T13:00:00+02:00"
    offset_result = {item["indicator"]: item for item in assess(offset_expiry)}
    assert offset_result["cdn-sync.example"]["review_by"] == "2026-12-07T11:00:00Z", "Review date must use chronological UTC order"

    after_all = copy.deepcopy(data)
    after_all["as_of"] = "2026-12-11T12:00:00Z"
    expired_results = assess(after_all)
    assert all(item["decision"] == "EXPIRE" for item in expired_results)
    expired_briefing = render(after_all, expired_results)
    assert "No indicator has current suspicious support" in expired_briefing
    assert "Current decisions:" not in expired_briefing
    assert all(item["next_step"].startswith("Retire from the active watchlist") for item in expired_results)

    expected = (root / "expected_briefing.md").read_text(encoding="utf-8")
    assert render(data, assess(data)) == expected, "Briefing differs from reviewed example"
    print("Verified five intelligence decisions, dynamic actions, half-open expiry, chronological review dates and briefing output.")


if __name__ == "__main__":
    main()
