# Case 03: cloud identity entitlement review

## Decision

The synthetic `prod-finance` account has one **critical** inherited secret-reading path for a dormant contractor without MFA. Suspend that access pending owner review. A service identity can export the production ledger through a direct group grant. Its approved exception is active, but it lacks an accountable owner, so assign one before reapproving the entitlement.

| Finding | Effective path | Evidence | Action |
| --- | --- | --- | --- |
| ID-01 | `contractor-legacy → prod-ops → prod-admin → prod-finance/secrets` | 171 days idle; no MFA | Suspend and remove inherited admin membership |
| ID-02 | `svc-ledger-export → prod-export → prod-finance/ledger` | No owner; exception expires 2026-12-31 | Assign owner and reapprove or remove grant |

The sandbox administrator reaches a critical *sandbox* resource, but no production finding is raised. This scope distinction prevents a misleading production escalation. [Full generated report](outputs/report.md) and [machine-readable paths](outputs/findings.json) preserve the evidence for review.

## Evidence and method

`data/access_snapshot.json` is a fictional snapshot with identities, account-scoped groups, nested memberships, resources, grants, last-use dates, MFA state, and one exception. `review.py` traverses group membership as a directed graph, records the complete identity-to-resource path, and flags risky access to critical resources in the selected account. It rejects undocumented cross-account edges and stops membership cycles per path. An exception is visible in the output but does not erase an ownership or identity-hygiene concern.

## Reproduce

Requires Python 3.11+ and the standard library only. From this folder:

```sh
python3 review.py
python3 verify.py
```

`verify.py` checks the expected paths and severity, a remediated identity, sandbox scope, cycle handling, cross-account validation, and byte-for-byte regeneration of both outputs. It exits nonzero on failure.

## Limits

All accounts, people, and resources are synthetic. This does not connect to an identity provider, inspect live sign-ins, prove that a role can be assumed, or validate the business need for access. A real review would obtain policy, trust, session, and owner evidence before making a production access change.
