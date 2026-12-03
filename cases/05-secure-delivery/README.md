# Case 05: secure delivery release gate

## Decision

The offline gate makes four distinct decisions from fictional SBOM and build evidence:

| Candidate | Decision | Reason |
| --- | --- | --- |
| `rc1-missing-provenance` | **BLOCK** | An approved dependency exception cannot replace missing build provenance. |
| `rc2-accepted-exception` | **CONDITIONAL_PASS** | Provenance and digest match; a high dependency finding has a Product Security exception through 2026-12-15. |
| `rc3-clean` | **PASS** | The supplied SBOM and provenance satisfy this offline policy without an exception. |
| `rc4-digest-mismatch` | **BLOCK** | Provenance names a different artifact digest. |

The [generated report](outputs/report.md) records the action for each candidate; [structured decisions](outputs/decisions.json) retain all blockers and accepted exceptions.

## Evidence and method

`data/release_evidence.json` contains synthetic release digests, source commit and ref, SBOM components, external provenance-verifier results, and exceptions. `gate.py` binds the SBOM and provenance subject digests to the candidate artifact, checks source and builder policy, rejects prohibited licenses, and evaluates high or critical component findings. A dependency exception must match the exact advisory, component version, release ID, artifact digest, and control, and have a Product Security approver role, ticket, reason, and unexpired date. It can produce a conditional pass only after all nonwaivable checks pass. Unrecognised severity labels are rejected rather than treated as low risk.

## Reproduce

Requires Python 3.11+ and the standard library only. From this folder:

```sh
python3 gate.py
python3 verify.py
```

`verify.py` checks all four decisions plus exception scope mismatches, expiry, failed provenance verification, prohibited license despite an exception, and unknown severity rejection. It regenerates both outputs in a temporary directory and compares them byte for byte, exiting nonzero on mismatch.

## Limits

This is a policy-decision exercise. The verifier result in the input is fictional; this code does not verify signatures, compute artifact hashes, prove SBOM completeness, fetch vulnerability intelligence, or publish a release. A real deployment would obtain trusted verifier output and bind it independently to the artifact being promoted.
