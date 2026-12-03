# Predeclared SOC handoff rubric, v1

This rubric and `gold.json` are fixed before collecting any model outputs. `emit.py` reads only the scenario data, vocabulary and one prompt file. It never reads the gold. The scenarios are original synthetic exercises and contain no correct decisions, scoring labels or model outputs.

## Shared output contract

One model call receives all five cases and returns one JSON object:

```json
{
  "version": "baseline",
  "responses": [
    {
      "case_id": "C1",
      "decision": "ESCALATE",
      "claims": [{"code": "AUTH_FAILURES_THEN_SUCCESS", "evidence_ids": ["E101", "E102"]}],
      "unknowns": ["DATA_CONTENT_UNKNOWN"],
      "next_action": "PRESERVE_AND_SCOPE"
    }
  ]
}
```

The example shows the **shape only**; it is incomplete and is not the scoring key. Both prompt versions receive the same evidence, vocabulary and output shape. The structured version adds explicit checks for exact source attribution and faithful abstention. Case order is not scored.

## Scoring

- **Claim attribution precision:** supported emitted claim objects divided by all emitted claim objects. A claim is supported only if its code is allowed for that case, all required evidence IDs are cited, and no unrelated ID is cited. A correct word in the wrong claim or an unrelated citation earns no credit.
- **Required claim recall:** required claim objects with valid attribution divided by all required claim objects. Report their harmonic mean as claim F1.
- **Decision fidelity:** exact decision-code accuracy across all five cases. Report next-action accuracy separately.
- **Complete handoff:** correct decision and action, all required claims and unknowns present, and no unsupported claim or unknown code. Missing, duplicate or malformed cases fail.

The scorer ignores extra prose and keyword mentions. The deliverable is the structured handoff itself; free-text claims are deliberately excluded because a local keyword test cannot verify their meaning. A human should still review whether the chosen vocabulary covers the operational nuance. Correct lab performance does not demonstrate production SOC reliability.

## Negative controls

`verify.py` pairs a fully correct response with mutations that keep case keywords but remove claim objects, cite a wrong evidence ID, add a confirmed-exfiltration overclaim, pick the wrong decision, and omit a case. Each must reduce the relevant metric or fail the case. It also checks extraction of fenced JSON, so the scorer can handle common model wrappers without awarding credit for malformed content.
