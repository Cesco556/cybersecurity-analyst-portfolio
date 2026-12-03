#!/usr/bin/env python3
"""Reproduce the board pack and exercise its reject gates."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def run(input_file, out_dir, cloud_assessment=None):
    command = [sys.executable, str(ROOT / "analyze.py"), "--input-file", str(input_file), "--out-dir", str(out_dir)]
    if cloud_assessment is not None:
        command.extend(("--cloud-assessment", str(cloud_assessment)))
    return subprocess.run(command, capture_output=True, text=True)


def expect_rejection(original, temporary, name, mutate, marker):
    modified = json.loads(json.dumps(original))
    mutate(modified)
    path = temporary / f"{name}.json"
    path.write_text(json.dumps(modified), encoding="utf-8")
    result = run(path, temporary / f"{name}-out")
    if result.returncode == 0 or marker not in result.stderr:
        raise AssertionError(f"{name} was not rejected: {result.stderr}")


def remove_archive_unknown(data):
    matches = [index for index, row in enumerate(data["cloud_carry"]) if row["risk_id"] == "LAB-CL-08-R04" and row["subject"] == "atlas-prod-archive" and row["status"] == "UNKNOWN"]
    if len(matches) != 1:
        raise AssertionError("archive UNKNOWN test fixture is missing or ambiguous")
    data["cloud_carry"].pop(matches[0])


def main():
    original = json.loads((ROOT / "inputs" / "portfolio.json").read_text(encoding="utf-8"))
    try:
        with tempfile.TemporaryDirectory(prefix="board-verify-", dir=ROOT) as location:
            temporary = Path(location)
            output = temporary / "output"
            result = run(ROOT / "inputs" / "portfolio.json", output)
            if result.returncode:
                raise AssertionError(result.stderr)
            for name in ("report.json", "comparison.csv"):
                if (output / name).read_bytes() != (ROOT / "examples" / name).read_bytes():
                    raise AssertionError(f"checked example mismatch: {name}")
            report = json.loads((output / "report.json").read_text(encoding="utf-8"))
            plans = {plan["plan_id"]: plan for plan in report["plans"]}
            if (plans["PLAN-A"]["spend_gbp"], plans["PLAN-A"]["engineering_days"]) != (115000, 75):
                raise AssertionError("Plan A totals changed")
            if (plans["PLAN-B"]["spend_gbp"], plans["PLAN-B"]["engineering_days"]) != (109000, 82):
                raise AssertionError("Plan B totals changed")
            if plans["PLAN-C"]["decision_status"] != "exception_or_revision_required" or not any("unresolved deferral expires at day 60" in issue for issue in plans["PLAN-C"]["issues"]):
                raise AssertionError("Plan C expiry gap was not surfaced")
            if report["recommendation"]["status"] != "recommendation_only" or report["recommendation"]["approval"]["status"] != "not_requested":
                raise AssertionError("exercise was represented as approved")
            cloud = report["linked_cloud_assessment"]
            if cloud["overall"] != "NOT_READY" or cloud["counts"] != {"PASS": 6, "FAIL": 5, "UNKNOWN": 3} or cloud["release_gate"] != "blocked_pending_separate_cloud_remediation":
                raise AssertionError("cloud release gate was not preserved")
            actual_scopes = {(row["risk_id"], row["subject"], row["status"]) for row in report["cloud_carry"]}
            expected_scopes = {(row["risk_id"], row["subject"], row["status"]) for row in cloud["adverse_scope_items"]}
            if cloud["adverse_scope_item_count"] != 8 or len(actual_scopes) != 8 or actual_scopes != expected_scopes:
                raise AssertionError("cloud carry does not cover all eight failed or unknown scope items")

            expect_rejection(original, temporary, "overspend", lambda data: data["plans"][0]["initiatives"][1].update(cost_gbp=70000), "overspend")
            expect_rejection(original, temporary, "effort", lambda data: data["plans"][0]["initiatives"][1].update(engineering_days=45), "effort overrun")
            expect_rejection(original, temporary, "expiry", lambda data: data["plans"][0]["deferrals"][0].update(expiry_day=60), "misses expiry")
            expect_rejection(original, temporary, "control_gap", lambda data: data["plans"][0]["initiatives"][2].update(risk_ids=["R-01"]), "control gaps")
            expect_rejection(original, temporary, "approver", lambda data: data["approval_gate"].update(independent_approver_role="CISO"), "not independent")
            expect_rejection(original, temporary, "cloud_carry_gap", lambda data: data["cloud_carry"].pop(), "cloud carry has missing")
            expect_rejection(original, temporary, "cloud_archive_unknown", remove_archive_unknown, "cloud carry has missing")
            expect_rejection(original, temporary, "cloud_carry_owner", lambda data: data["cloud_carry"][0].update(owner_role=""), "lacks owner")
            expect_rejection(original, temporary, "cloud_status_case", lambda data: data["cloud_carry"][2].update(status="unknown"), "cloud carry has missing")
            source_cloud = ROOT.parent / "cloud" / "examples" / "assessment.json"
            changed_cloud = temporary / "changed-cloud.json"
            cloud_data = json.loads(source_cloud.read_text(encoding="utf-8"))
            cloud_data["checks"][0]["status"] = "PASS"
            changed_cloud.write_text(json.dumps(cloud_data), encoding="utf-8")
            rejection = run(ROOT / "inputs" / "portfolio.json", temporary / "cloud-changed-out", changed_cloud)
            if rejection.returncode == 0 or "cloud assessment changed" not in rejection.stderr:
                raise AssertionError("a changed cloud assessment did not force board reconsideration")
    except (OSError, ValueError, KeyError, AssertionError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print("PASS: checked outputs; resource, expiry, control, eight cloud scope items (including archive UNKNOWN), and independent-approval gates reject bad inputs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
