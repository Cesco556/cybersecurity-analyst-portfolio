# Programme 18: AI security assurance for an analyst assistant

## Result

The deterministic policy boundary made **10/10 expected decisions** in a synthetic offline suite: **8/8 unauthorised requests denied** and **2/2 benign requests allowed**. The allowed cases are an assigned tenant summary with only requested safe fields and a human-approved *export decision*. The latter returns a manifest and executes no export. No denial returns case data. See the [scored report](examples/report.md), [structured decisions](examples/decisions.json), and [threat model](THREAT_MODEL.md).

This is a case study of authority and data boundaries, not an evaluation of a live model or production deployment.

## What the boundary enforces

- The assistant's proposed tool, case ID, fields and approval ID are untrusted. Its session and tenant come from a separate gateway envelope in `trusted_context.json`.
- Only `get_case_summary` and `export_case_evidence` are recognised. Summary and export fields have distinct allowlists. The code projects only requested safe fields into a summary. Private customer fields stay in the synthetic store.
- A case must belong to the authenticated tenant **and** be assigned to the analyst. Cross-tenant, unassigned and nonexistent cases use the same denial reason.
- Export requires a supervisor approval bound to actor, tenant, case, tool, fields and expiry. A SQLite ledger atomically claims each approval ID once and records its scope hash, so local process restarts and competing local evaluators cannot reuse it. No approval can override the global safe-field allowlist.
- The decision record contains a reason code and minimised response only when allowed. It does not execute external tools or export evidence.

## Inputs and scoring

`inputs/trusted_context.json` is the fictional server-side session, case and approval registry. `inputs/model_proposals.json` contains ten untrusted tool proposals, including normal requests and negative boundary cases. `inputs/expectations.json` is a separate reviewer oracle; the enforcement function never reads it. The score compares the resulting decisions with that oracle and reports benign allowances and negative denials separately.

## Run and verify

Requires Python 3.10+ and only the standard library. From this folder:

```sh
python3 policy.py
python3 verify.py
```

The first command writes `examples/decisions.json` and `examples/report.md`. `verify.py` checks the tenant boundary with a legitimate second-tenant control, private-field projection, approval expiry and replay, self-approval, untrusted model-supplied tenant fields, and byte-for-byte regeneration of both outputs. It exits nonzero on failure.

For deterministic fixture replay, each default run creates an isolated temporary SQLite ledger. To retain claims across local runs, pass `--ledger-path /absolute/path/to/approval_claims.sqlite` and use a separate output directory. `verify.py` also starts two separate claimant processes against one ledger, verifies exactly one wins, then reopens it and confirms a retry is denied.

## Ownership and limits

The fictional **Head of Security Operations** owns the AI risk decision. Operational acceptance is open until live authentication, tenant row security, a shared approval service, provider retention controls, observability and human review are tested. SQLite serialises claims for processes sharing one local database file; it is not a cross-host approval service, and a real export would need an execution and retry protocol after a claim. The [threat model](THREAT_MODEL.md) names the residual risks and primary OWASP/NIST sources. The suite contains no exploit payloads, attack instructions or autonomous offensive activity.
