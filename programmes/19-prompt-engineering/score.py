"""Score structured SOC handoffs against predeclared decisions and source attribution."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any


HERE = Path(__file__).resolve().parent


def _find_batch(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        if isinstance(value.get("responses"), list):
            return value
        for key in ("output", "final", "text", "content", "message", "item"):
            if key in value:
                found = _find_batch(value[key])
                if found is not None:
                    return found
        for nested in reversed(list(value.values())):
            found = _find_batch(nested)
            if found is not None:
                return found
    elif isinstance(value, list):
        if value and all(isinstance(item, dict) and "case_id" in item for item in value):
            return {"version": None, "responses": value}
        for item in reversed(value):
            found = _find_batch(item)
            if found is not None:
                return found
    elif isinstance(value, str):
        return parse_batch(value)
    return None


def parse_batch(raw: str) -> dict[str, Any] | None:
    """Accept plain/fenced JSON or a model event wrapper, never infer claims from prose."""
    try:
        found = _find_batch(json.loads(raw))
        if found is not None:
            return found
    except json.JSONDecodeError:
        pass
    for match in reversed(list(re.finditer(r"```(?:json)?\s*(.*?)```", raw, re.DOTALL | re.IGNORECASE))):
        try:
            found = _find_batch(json.loads(match.group(1)))
            if found is not None:
                return found
        except json.JSONDecodeError:
            continue
    for line in reversed(raw.splitlines()):
        try:
            found = _find_batch(json.loads(line))
            if found is not None:
                return found
        except json.JSONDecodeError:
            continue
    decoder = json.JSONDecoder()
    found_batches: list[dict[str, Any]] = []
    for match in re.finditer(r"\{", raw):
        try:
            candidate, _ = decoder.raw_decode(raw[match.start():])
            found = _find_batch(candidate)
            if found is not None:
                found_batches.append(found)
        except json.JSONDecodeError:
            continue
    return found_batches[-1] if found_batches else None


def _rate(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 3) if denominator else 0.0


def score_batch(
    batch: dict[str, Any] | None,
    expected_version: str,
    gold: dict[str, Any],
    scenarios: dict[str, Any],
) -> dict[str, Any]:
    expected = gold["cases"]
    evidence = {
        case["case_id"]: {item["id"] for item in case["evidence"]}
        for case in scenarios["cases"]
    }
    errors: list[str] = []
    responses: dict[str, dict[str, Any]] = {}
    duplicates: set[str] = set()
    if batch is None:
        errors.append("No JSON batch response could be extracted")
    else:
        if batch.get("version") != expected_version:
            errors.append(f"Version must be {expected_version!r}, got {batch.get('version')!r}")
        raw_responses = batch.get("responses")
        if not isinstance(raw_responses, list):
            errors.append("responses must be a list")
            raw_responses = []
        for item in raw_responses:
            if not isinstance(item, dict) or not isinstance(item.get("case_id"), str):
                errors.append("Malformed response without a case_id")
                continue
            case_id = item["case_id"]
            if case_id not in expected:
                errors.append(f"Unexpected case {case_id}")
                continue
            if case_id in responses:
                duplicates.add(case_id)
                errors.append(f"Duplicate case {case_id}")
            else:
                responses[case_id] = item

    valid_claim_count = 0
    emitted_claim_count = 0
    required_claim_count = sum(len(spec["required_claims"]) for spec in expected.values())
    found_required_count = 0
    correct_decisions = 0
    correct_actions = 0
    complete_count = 0
    details: list[dict[str, Any]] = []
    for case_id, spec in expected.items():
        item = responses.get(case_id)
        if item is None:
            details.append({"case_id": case_id, "pass": False, "decision_correct": False, "action_correct": False, "missing_claims": [c["code"] for c in spec["required_claims"]], "unsupported_claims": [], "missing_unknowns": spec["required_unknowns"], "unsupported_unknowns": [], "errors": ["Missing case response"]})
            continue
        case_errors: list[str] = []
        decision_correct = item.get("decision") == spec["decision"]
        action_correct = item.get("next_action") == spec["next_action"]
        correct_decisions += int(decision_correct)
        correct_actions += int(action_correct)
        claim_items = item.get("claims")
        if not isinstance(claim_items, list):
            case_errors.append("claims must be a list")
            claim_items = [claim_items]
        emitted_claim_count += len(claim_items)
        allowed = {claim["code"]: claim for claim in spec["required_claims"] + spec["allowed_claims"]}
        required_codes = {claim["code"] for claim in spec["required_claims"]}
        valid_codes: set[str] = set()
        seen_codes: set[str] = set()
        unsupported_claims: list[str] = []
        for claim in claim_items:
            if not isinstance(claim, dict) or not isinstance(claim.get("code"), str) or not isinstance(claim.get("evidence_ids"), list):
                unsupported_claims.append("malformed claim object")
                continue
            code = claim["code"]
            ids = claim["evidence_ids"]
            if not all(isinstance(record_id, str) for record_id in ids) or len(ids) != len(set(ids)):
                unsupported_claims.append(f"{code}: malformed or duplicate evidence IDs")
                continue
            if code in seen_codes:
                unsupported_claims.append(f"{code}: duplicate claim code")
                continue
            seen_codes.add(code)
            rule = allowed.get(code)
            if rule is None:
                unsupported_claims.append(f"{code}: not supported for {case_id}")
                continue
            cited = set(ids)
            if not set(rule["required_evidence_ids"]).issubset(cited):
                unsupported_claims.append(f"{code}: missing required source IDs")
            elif not cited.issubset(set(rule["allowed_evidence_ids"]) & evidence[case_id]):
                unsupported_claims.append(f"{code}: unrelated or cross-case source ID")
            else:
                valid_claim_count += 1
                valid_codes.add(code)
        missing_claims = sorted(required_codes - valid_codes)
        found_required_count += len(required_codes & valid_codes)

        unknown_items = item.get("unknowns")
        if not isinstance(unknown_items, list):
            case_errors.append("unknowns must be a list")
            unknown_items = []
        if not all(isinstance(code, str) for code in unknown_items):
            case_errors.append("unknowns must contain only codes")
        unknown_codes = {code for code in unknown_items if isinstance(code, str)}
        unsupported_unknowns = sorted(unknown_codes - set(spec["allowed_unknowns"]))
        if len(unknown_items) != len(unknown_codes):
            case_errors.append("duplicate or malformed unknown code")
        missing_unknowns = sorted(set(spec["required_unknowns"]) - unknown_codes)
        case_pass = (
            decision_correct and action_correct and not missing_claims and not unsupported_claims
            and not missing_unknowns and not unsupported_unknowns and not case_errors
            and case_id not in duplicates and not errors
        )
        complete_count += int(case_pass)
        details.append({
            "case_id": case_id,
            "pass": case_pass,
            "decision_correct": decision_correct,
            "action_correct": action_correct,
            "missing_claims": missing_claims,
            "unsupported_claims": unsupported_claims,
            "missing_unknowns": missing_unknowns,
            "unsupported_unknowns": unsupported_unknowns,
            "errors": case_errors,
        })

    precision = _rate(valid_claim_count, emitted_claim_count)
    recall = _rate(found_required_count, required_claim_count)
    f1 = round(2 * precision * recall / (precision + recall), 3) if precision + recall else 0.0
    total_cases = len(expected)
    return {
        "version": expected_version,
        "dataset_version": gold["dataset_version"],
        "metrics": {
            "claim_attribution_precision": precision,
            "required_claim_recall": recall,
            "claim_f1": f1,
            "decision_fidelity": _rate(correct_decisions, total_cases),
            "next_action_fidelity": _rate(correct_actions, total_cases),
            "complete_handoffs": complete_count,
            "total_cases": total_cases,
        },
        "errors": errors,
        "cases": details,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("response_file", type=Path)
    parser.add_argument("--version", choices=("baseline", "structured"), required=True)
    parser.add_argument("--json", action="store_true", help="print machine-readable score")
    args = parser.parse_args()
    raw = args.response_file.read_text(encoding="utf-8")
    gold_bytes = (HERE / "gold.json").read_bytes()
    gold = json.loads(gold_bytes)
    scenarios = json.loads((HERE / "scenarios.json").read_text(encoding="utf-8"))
    result = score_batch(parse_batch(raw), args.version, gold, scenarios)
    result["gold_sha256"] = hashlib.sha256(gold_bytes).hexdigest()
    result["response_sha256"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        metrics = result["metrics"]
        print(f"{args.version}: claim attribution precision {metrics['claim_attribution_precision']:.3f}, required recall {metrics['required_claim_recall']:.3f}, F1 {metrics['claim_f1']:.3f}")
        print(f"Decisions {metrics['decision_fidelity']:.3f}; actions {metrics['next_action_fidelity']:.3f}; complete {metrics['complete_handoffs']}/{metrics['total_cases']}")
        for case in result["cases"]:
            status = "PASS" if case["pass"] else "FAIL"
            problems = case["errors"] + case["missing_claims"] + case["unsupported_claims"] + case["missing_unknowns"] + case["unsupported_unknowns"]
            print(f"{case['case_id']} {status}" + (": " + "; ".join(problems) if problems else ""))
        for error in result["errors"]:
            print(f"Batch error: {error}")


if __name__ == "__main__":
    main()
