# SOC handoff prompt comparison

**Status:** provider-neutral prompt and scoring harness. The five cases are original synthetic evidence. No private incidents, live accounts, real threat destinations or offensive payloads are included.

This project compares two actual versioned prompts for the same SOC handoff task. [Baseline v1](prompts/baseline_v1.md) asks for a decision, supporting claims and uncertainties. [Structured v1](prompts/structured_v1.md) adds checks for exact attribution, approved-change scope, shared-IP ambiguity and faithful abstention. Both receive the same [case evidence](scenarios.json), [vocabulary](ontology.json) and JSON output contract. Neither receives [the predeclared gold](gold.json) or [rubric](RUBRIC.md).

## Measured result

Both prompts selected the expected decision and next action in all five cases. Each scored four complete handoffs under the frozen rubric. Independent review of the fifth case found two defensible answers the rubric excluded. [Results, captured model responses and grading sensitivity](RESULTS.md)

## Run one batch per version

From this folder:

```sh
python3 emit.py baseline > /tmp/soc-baseline-prompt.txt
python3 emit.py structured > /tmp/soc-structured-prompt.txt
```

Send **each entire prompt file** to one model call. Save the response as plain or fenced JSON in separate files. The model should return one object with `version` and five `responses`. Each response needs `case_id`, `decision`, `claims` as `{code, evidence_ids}` objects, `unknowns` as codes, and `next_action`. The emitted prompt specifies the full vocabulary and shape. A minimal *shape* is shown in [RUBRIC.md](RUBRIC.md); do not send that file to the model.

Score the saved outputs:

```sh
python3 score.py --version baseline /path/to/baseline-response.txt
python3 score.py --version structured /path/to/structured-response.txt
python3 score.py --version baseline --json /path/to/baseline-response.txt
python3 verify.py
```

`score.py` accepts plain JSON, fenced JSON, or a JSON event wrapper and scores malformed or missing cases as failures. It checks claim **code plus supporting evidence IDs**, required uncertainties, exact decision and next action. A keyword-filled paragraph without claim objects earns no claim credit. The scorer also prints SHA-256 hashes of the gold and submitted response in JSON mode so a run can be reproduced. `verify.py` uses deliberately corrupted synthetic responses; these are test fixtures, not model results.

## What the result can show

The principal measures are claim attribution precision/recall and decision fidelity over five declared cases. A complete handoff must also have the right action and required uncertainty without unsupported claims. These lab measures cannot establish production SOC reliability, actor attribution, or general prompt superiority. The fixed vocabulary limits nuance, and a human must review whether a correct code expresses a useful handoff. Compare repeated model runs and new cases before drawing a broad conclusion.

The design reflects the [UK Government Security Profession Monitoring Lead](https://assets.publishing.service.gov.uk/media/5e418898e5274a08e9dc7464/Government_Security_Profession_career_framework.pdf#page=128) emphasis on investigating alerts and improving monitoring, and [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) incident response guidance. Those sources motivate the workflow; the rubric and cases are this project's own exercise design.
