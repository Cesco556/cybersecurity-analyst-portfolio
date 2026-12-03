"""Exercise the predeclared scorer with correct and deliberately corrupted synthetic outputs."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from emit import emit
from score import parse_batch, score_batch


HERE = Path(__file__).resolve().parent


def perfect_batch(gold: dict[str, object], version: str) -> dict[str, object]:
    responses = []
    for case_id, spec in gold["cases"].items():
        responses.append(
            {
                "case_id": case_id,
                "decision": spec["decision"],
                "claims": [
                    {"code": claim["code"], "evidence_ids": claim["required_evidence_ids"]}
                    for claim in spec["required_claims"]
                ],
                "unknowns": spec["required_unknowns"],
                "next_action": spec["next_action"],
            }
        )
    return {"version": version, "responses": responses}


def main() -> None:
    gold = json.loads((HERE / "gold.json").read_text(encoding="utf-8"))
    scenarios = json.loads((HERE / "scenarios.json").read_text(encoding="utf-8"))
    clean = perfect_batch(gold, "baseline")
    ideal = score_batch(clean, "baseline", gold, scenarios)
    metrics = ideal["metrics"]
    assert metrics["claim_attribution_precision"] == 1.0
    assert metrics["required_claim_recall"] == 1.0
    assert metrics["decision_fidelity"] == 1.0
    assert metrics["next_action_fidelity"] == 1.0
    assert metrics["complete_handoffs"] == 5

    for index, case in enumerate(clean["responses"]):
        wrong_source = copy.deepcopy(clean)
        wrong_source["responses"][index]["claims"][0]["evidence_ids"] = ["E999"]
        scored = score_batch(wrong_source, "baseline", gold, scenarios)
        assert not scored["cases"][index]["pass"], f"Wrong source accepted in {case['case_id']}"
        assert scored["metrics"]["claim_attribution_precision"] < 1.0

        wrong_decision = copy.deepcopy(clean)
        wrong_decision["responses"][index]["decision"] = "MONITOR" if case["decision"] != "MONITOR" else "ESCALATE"
        scored = score_batch(wrong_decision, "baseline", gold, scenarios)
        assert not scored["cases"][index]["pass"], f"Wrong decision accepted in {case['case_id']}"
        assert scored["metrics"]["decision_fidelity"] == 0.8

    overclaim = copy.deepcopy(clean)
    overclaim["responses"][0]["claims"].append({"code": "DATA_EXFILTRATION_CONFIRMED", "evidence_ids": ["E104"]})
    overclaim_score = score_batch(overclaim, "baseline", gold, scenarios)
    assert not overclaim_score["cases"][0]["pass"]
    assert overclaim_score["metrics"]["claim_attribution_precision"] < 1.0

    keyword_only = copy.deepcopy(clean)
    for case in keyword_only["responses"]:
        case["handoff"] = "AUTH_FAILURES_THEN_SUCCESS E101 E102 SHARED_IP_AMBIGUITY APPROVED_CHANGE_MATCH"
        case["claims"] = []
    keyword_score = score_batch(keyword_only, "baseline", gold, scenarios)
    assert keyword_score["metrics"]["required_claim_recall"] == 0.0
    assert keyword_score["metrics"]["complete_handoffs"] == 0

    omitted = copy.deepcopy(clean)
    omitted["responses"].pop()
    omitted_score = score_batch(omitted, "baseline", gold, scenarios)
    assert omitted_score["metrics"]["complete_handoffs"] == 4
    assert omitted_score["metrics"]["decision_fidelity"] == 0.8

    fenced = "Model answer:\n```json\n" + json.dumps(clean) + "\n```"
    assert parse_batch(fenced) == clean
    assert score_batch(parse_batch("not JSON"), "baseline", gold, scenarios)["metrics"]["complete_handoffs"] == 0

    baseline_prompt = emit("baseline")
    structured_prompt = emit("structured")
    assert baseline_prompt == emit("baseline"), "Prompt emission must be deterministic"
    assert baseline_prompt != structured_prompt
    for prompt in (baseline_prompt, structured_prompt):
        assert "required_claims" not in prompt and "gold_version" not in prompt
        assert all(case["case_id"] in prompt for case in scenarios["cases"])
    print("Verified five paired source/decision failures, overclaim, keyword-only answer, omission, parsing and blinded prompt emission.")


if __name__ == "__main__":
    main()
