#!/usr/bin/env python3
"""Check synthetic board alternatives against resource and risk gates."""

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RECOVERY_REPORT = ROOT.parent / "examples" / "report.json"
CLOUD_ASSESSMENT = ROOT.parent / "cloud" / "examples" / "assessment.json"
PHASES = (30, 60, 90)


def whole_number(value, label, allow_zero=False):
    if type(value) is not int or value < (0 if allow_zero else 1):
        raise ValueError(f"{label} must be a positive whole number")
    return value


def linked_recovery(path):
    raw = path.read_bytes()
    report = json.loads(raw)
    rto = report["measurements"]["rto"]
    rpo = report["measurements"]["rpo"]
    if report.get("case_id") != "LAB-BC-08" or report.get("simulation") is not True:
        raise ValueError("linked recovery report is not the expected synthetic case")
    if (rto["actual_minutes"], rto["target_minutes"], rto["result"]) != (78, 90, "pass"):
        raise ValueError("linked RTO baseline changed; review board brief")
    if (rpo["actual_minutes"], rpo["target_minutes"], rpo["result"]) != (10, 5, "fail"):
        raise ValueError("linked RPO baseline changed; review board brief")
    return {
        "case_id": report["case_id"],
        "report_sha256": hashlib.sha256(raw).hexdigest(),
        "rto_actual_minutes": rto["actual_minutes"],
        "rto_target_minutes": rto["target_minutes"],
        "rto_result": rto["result"],
        "rpo_actual_minutes": rpo["actual_minutes"],
        "rpo_target_minutes": rpo["target_minutes"],
        "rpo_result": rpo["result"],
        "actual_records_lost": rpo["actual_records_lost"]
    }


def linked_cloud(path, reference):
    if reference.get("case_id") != "LAB-CL-08" or reference.get("path") != "../cloud/examples/assessment.json":
        raise ValueError("unexpected cloud assessment reference")
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != reference.get("sha256"):
        raise ValueError("cloud assessment changed; board reconsideration required")
    assessment = json.loads(raw)
    if assessment.get("case_id") != reference["case_id"] or assessment.get("overall") != "NOT_READY":
        raise ValueError("linked cloud verdict changed; board reconsideration required")
    checks = assessment["checks"]
    counts = {status: sum(check["status"] == status for check in checks) for status in ("PASS", "FAIL", "UNKNOWN")}
    if counts != assessment.get("counts") or counts != {"PASS": 6, "FAIL": 5, "UNKNOWN": 3}:
        raise ValueError("linked cloud check counts changed; board reconsideration required")
    adverse = [
        {key: check[key] for key in ("risk_id", "subject", "status", "control_id", "evidence_id", "action")}
        for check in checks if check["status"] in ("FAIL", "UNKNOWN")
    ]
    keys = [(item["risk_id"], item["subject"], item["status"]) for item in adverse]
    if len(adverse) != 8 or len(keys) != len(set(keys)) or any(not check.get("control_id") or not check.get("evidence_id") for check in checks):
        raise ValueError("linked cloud controls or evidence IDs are incomplete")
    return {
        "case_id": assessment["case_id"],
        "report_sha256": digest,
        "overall": assessment["overall"],
        "counts": counts,
        "adverse_scope_items": adverse,
        "adverse_scope_item_count": len(adverse),
        "release_gate": "blocked_pending_separate_cloud_remediation"
    }


def check_cloud_carry(rows, cloud, horizon):
    expected = {(item["risk_id"], item["subject"], item["status"]): item for item in cloud["adverse_scope_items"]}
    keys = [(row["risk_id"], row["subject"], row["status"]) for row in rows]
    if len(keys) != len(set(keys)) or set(keys) != set(expected):
        raise ValueError("cloud carry has missing, duplicate, or unsupported FAIL/UNKNOWN scope items")
    for row in rows:
        key = (row["risk_id"], row["subject"], row["status"])
        observed = expected[key]
        if row.get("control_id") != observed["control_id"] or row.get("evidence_id") != observed["evidence_id"]:
            raise ValueError(f"cloud carry {key} has mismatched control or evidence ID")
        if not row.get("owner_role") or not row.get("compensating_control") or not row.get("escalate_if") or not row.get("targeted_action"):
            raise ValueError(f"cloud carry {key} lacks owner, control, action, or escalation")
        required_disposition = "separate_remediation_funding" if row["status"] == "FAIL" else "evidence_collection_deferral"
        if row.get("funding_disposition") != required_disposition:
            raise ValueError(f"cloud carry {key} lacks the correct funding or evidence deferral disposition")
        expiry = whole_number(row["expiry_day"], "cloud carry expiry")
        if expiry > horizon:
            raise ValueError(f"cloud carry {key} expires beyond the board horizon")
    return rows


def check_plan(plan, constraints, risks, horizon):
    plan_id = plan["plan_id"]
    if not plan_id or not plan.get("name") or not plan.get("investment_thesis") or not plan.get("residual_risk"):
        raise ValueError("a plan lacks its identity, thesis, or residual-risk statement")
    work = plan["initiatives"]
    if not work or len({item["work_id"] for item in work}) != len(work):
        raise ValueError(f"{plan_id} has no initiatives or duplicate work IDs")
    issues = []
    phase_days = {phase: 0 for phase in PHASES}
    covered = set()
    total_spend = 0
    total_effort = 0
    for item in work:
        phase = whole_number(item["phase_day"], "phase day")
        if phase not in PHASES:
            raise ValueError(f"{plan_id} has an unsupported delivery phase")
        total_spend += whole_number(item["cost_gbp"], "cost", allow_zero=True)
        days = whole_number(item["engineering_days"], "engineering days")
        total_effort += days
        phase_days[phase] += days
        if not item.get("deliverable") or not item.get("completion_evidence"):
            raise ValueError(f"{plan_id} has a work item without an evidence gate")
        covered.update(item["risk_ids"])
    if total_spend > constraints["budget_gbp"]:
        issues.append(f"overspend: £{total_spend - constraints['budget_gbp']:,} over budget")
    if total_effort > constraints["engineering_days"]:
        issues.append(f"effort overrun: {total_effort - constraints['engineering_days']} days")
    for phase in PHASES:
        cap = constraints["phase_capacity_days"][str(phase)]
        if phase_days[phase] > cap:
            issues.append(f"day-{phase} capacity exceeded by {phase_days[phase] - cap} days")

    deferral_checks = []
    for deferral in plan["deferrals"]:
        risk_id = deferral["risk_id"]
        covered.add(risk_id)
        issue = []
        if risk_id not in risks:
            issue.append("unknown risk")
        if not deferral.get("owner_role") or (risk_id in risks and deferral["owner_role"] != risks[risk_id]["owner_role"]):
            issue.append("missing or mismatched risk owner")
        if not deferral.get("compensating_control"):
            issue.append("missing compensating control")
        if not deferral.get("escalate_if"):
            issue.append("missing escalation trigger")
        expiry = whole_number(deferral["expiry_day"], "deferral expiry")
        if expiry > horizon:
            issue.append("expiry is beyond decision horizon")
        resolution = deferral.get("resolution_day")
        if resolution is None:
            issue.append(f"unresolved deferral expires at day {expiry}")
        else:
            resolution = whole_number(resolution, "planned resolution day")
            if resolution > expiry:
                issue.append(f"planned resolution day {resolution} misses expiry day {expiry}")
            if not any(item["phase_day"] == resolution and risk_id in item["risk_ids"] for item in work):
                issue.append("no evidence-gated work resolves the deferred risk by its planned day")
        if issue:
            issues.extend(f"{risk_id}: {reason}" for reason in issue)
        deferral_checks.append({"risk_id": risk_id, "expiry_day": expiry, "resolution_day": resolution, "issues": issue})
    unknown = covered - set(risks)
    if unknown:
        issues.append("unknown risk IDs: " + ", ".join(sorted(unknown)))
    gaps = set(risks) - covered
    if gaps:
        issues.append("control gaps: " + ", ".join(sorted(gaps)))

    return {
        "plan_id": plan_id,
        "name": plan["name"],
        "investment_thesis": plan["investment_thesis"],
        "residual_risk": plan["residual_risk"],
        "spend_gbp": total_spend,
        "budget_headroom_gbp": constraints["budget_gbp"] - total_spend,
        "engineering_days": total_effort,
        "engineering_headroom_days": constraints["engineering_days"] - total_effort,
        "phase_days": {str(phase): phase_days[phase] for phase in PHASES},
        "delivery": [{key: value for key, value in item.items()} for item in work],
        "deferrals": deferral_checks,
        "issues": issues,
        "decision_status": "eligible_for_independent_approval" if not issues else "exception_or_revision_required"
    }


def analyze(portfolio, baseline, cloud):
    if portfolio.get("case_id") != "LAB-BRD-08" or portfolio.get("origin") != "synthetic board exercise":
        raise ValueError("unexpected board exercise identity")
    if portfolio.get("linked_recovery_case_id") != baseline["case_id"]:
        raise ValueError("board exercise does not link to the recovery case")
    horizon = whole_number(portfolio["decision_horizon_days"], "decision horizon")
    if horizon != 90:
        raise ValueError("board brief assumes a 90-day horizon")
    constraints = portfolio["constraints"]
    whole_number(constraints["budget_gbp"], "budget")
    whole_number(constraints["engineering_days"], "engineering capacity")
    if set(constraints["phase_capacity_days"]) != {"30", "60", "90"}:
        raise ValueError("phase capacity schedule is incomplete")
    if sum(whole_number(value, "phase capacity") for value in constraints["phase_capacity_days"].values()) != constraints["engineering_days"]:
        raise ValueError("phase capacities do not sum to total engineering capacity")
    risk_list = portfolio["risk_register"]
    risks = {item["risk_id"]: item for item in risk_list}
    if not risks or len(risks) != len(risk_list) or any(not item.get("owner_role") or not item.get("acceptance_evidence") for item in risk_list):
        raise ValueError("risk register lacks unique IDs, owners, or acceptance evidence")
    cloud_carry = check_cloud_carry(portfolio["cloud_carry"], cloud, horizon)
    approval = portfolio["approval_gate"]
    if approval.get("status") != "not_requested" or not approval.get("required_record"):
        raise ValueError("approval gate must remain unapproved and have a required record")
    if not approval.get("independent_approver_role") or approval["independent_approver_role"] in {approval.get("recommendation_owner_role"), *(item["owner_role"] for item in risk_list)}:
        raise ValueError("independent approver is missing or not independent")
    plans = portfolio["plans"]
    if len(plans) < 2 or len({plan["plan_id"] for plan in plans}) != len(plans):
        raise ValueError("alternative plans are missing or have duplicate IDs")
    checked = [check_plan(plan, constraints, risks, horizon) for plan in plans]
    recommended = next((plan for plan in checked if plan["plan_id"] == portfolio["recommended_plan_id"]), None)
    if recommended is None or recommended["issues"]:
        detail = "; ".join(recommended["issues"]) if recommended else "missing plan"
        raise ValueError(f"recommended plan is ineligible: {detail}")
    return {
        "case_id": portfolio["case_id"],
        "simulation": True,
        "linked_recovery": baseline,
        "linked_cloud_assessment": cloud,
        "cloud_carry": cloud_carry,
        "constraints": constraints,
        "risk_register": risk_list,
        "recommendation": {
            "plan_id": recommended["plan_id"],
            "status": "recommendation_only",
            "approval": approval
        },
        "plans": checked
    }


def write_outputs(report, out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    with (out_dir / "comparison.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(("plan_id", "spend_gbp", "engineering_days", "budget_headroom_gbp", "engineering_headroom_days", "day_30_days", "day_60_days", "day_90_days", "decision_status", "issues"))
        for plan in report["plans"]:
            writer.writerow((plan["plan_id"], plan["spend_gbp"], plan["engineering_days"], plan["budget_headroom_gbp"], plan["engineering_headroom_days"], plan["phase_days"]["30"], plan["phase_days"]["60"], plan["phase_days"]["90"], plan["decision_status"], "; ".join(plan["issues"])))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-file", type=Path, default=ROOT / "inputs" / "portfolio.json")
    parser.add_argument("--cloud-assessment", type=Path, default=CLOUD_ASSESSMENT)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "output")
    args = parser.parse_args()
    try:
        portfolio = json.loads(args.input_file.read_text(encoding="utf-8"))
        cloud = linked_cloud(args.cloud_assessment, portfolio["linked_cloud_assessment"])
        report = analyze(portfolio, linked_recovery(RECOVERY_REPORT), cloud)
        write_outputs(report, args.out_dir)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    for plan in report["plans"]:
        print(f"{plan['plan_id']}: £{plan['spend_gbp']:,}, {plan['engineering_days']} days, {plan['decision_status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
