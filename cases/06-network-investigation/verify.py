"""Run case-specific checks and compare the generated briefing with the reviewed example."""

import shutil
import tempfile
from pathlib import Path

from investigate import analyse, matching_flows, render


def main() -> None:
    root = Path(__file__).resolve().parent
    findings = analyse(root)
    by_key = {(str(item["asset"]), str(item["domain"])): item for item in findings}
    assert len(findings) == 5, "Expected correlated DNS cases and one network-only lead"
    finance = by_key["FIN-WS-17", "cdn-sync.example"]
    assert finance["decision"] == "INVESTIGATE"
    assert finance["flow_events"] == ["F001", "F002"]
    assert finance["bytes_out"] == 5_900_000
    assert by_key["BKP-01", "backup-gateway.example"]["decision"] == "EXPECTED", "Approved backup is a deliberate high-volume control"
    engineering = by_key["ENG-LT-04", "account-check.example"]
    assert engineering["decision"] == "MONITOR"
    assert engineering["flow_events"] == [], "Other host's F005 must never correlate"
    orphan = by_key["OPS-WS-09", "unresolved 198.51.100.99"]
    assert orphan["decision"] == "INVESTIGATE" and orphan["flow_events"] == ["F005"]

    query = {"event_id": "TEST-DNS", "timestamp": "2026-11-30T09:00:00Z", "source_ip": "10.20.10.17", "answer_ip": "198.51.100.44", "response_code": "NOERROR"}
    late_flow = {"event_id": "TEST-FLOW", "timestamp": "2026-11-30T09:21:00Z", "source_ip": "10.20.10.17", "destination_ip": "198.51.100.44"}
    assert matching_flows([query], [late_flow]) == [], "A late flow must not be correlated"

    with tempfile.TemporaryDirectory() as temporary:
        changed = Path(temporary)
        for name in ("assets.csv", "approved_services.csv", "dns.csv", "flows.csv"):
            shutil.copyfile(root / name, changed / name)
        approval = (changed / "approved_services.csv").read_text(encoding="utf-8")
        (changed / "approved_services.csv").write_text(
            approval.replace("backup-gateway.example,203.0.113.20", "backup-gateway.example,203.0.113.21"),
            encoding="utf-8",
        )
        changed_findings = {(str(item["asset"]), str(item["domain"])): item for item in analyse(changed)}
        assert changed_findings["BKP-01", "backup-gateway.example"]["decision"] != "EXPECTED", "An approved name with a changed IP must be reviewed"
    expected = (root / "expected_report.md").read_text(encoding="utf-8")
    actual = render(findings)
    assert actual == expected, "Briefing differs from the reviewed example"
    print("Verified five decisions, time/source/IP correlation, approval scope, network-only lead and report output.")


if __name__ == "__main__":
    main()
