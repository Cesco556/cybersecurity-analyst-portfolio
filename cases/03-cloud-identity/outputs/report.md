# Cloud identity entitlement review

Snapshot: 2026-12-03. Scope: prod-finance.
All accounts are traversed, but findings are raised only for critical resources in scope.

## Findings

### ID-01 | CRITICAL | contractor-legacy

- Effective path: `contractor-legacy -> prod-ops -> prod-admin -> prod-finance/secrets#secrets:read`
- Evidence: dormant_over_90_days, mfa_missing; last used 171 days before the snapshot.
- Owner: Vendor Management.
- Exception: none.
- Decision: Suspend access pending vendor review and remove inherited admin grant.

### ID-02 | HIGH | svc-ledger-export

- Effective path: `svc-ledger-export -> prod-export -> prod-finance/ledger#billing:export`
- Evidence: owner_missing; last used 3 days before the snapshot.
- Owner: missing.
- Exception: Data Governance, expires 2026-12-31.
- Decision: Assign a named owner and reapprove or remove this entitlement.

## Effective entitlement paths

| Identity | Account | Path | In scope |
| --- | --- | --- | --- |
| analyst-01 | prod-finance | `analyst-01 -> prod-readonly -> prod-finance/cases#cases:read` | yes |
| contractor-legacy | prod-finance | `contractor-legacy -> prod-ops -> prod-admin -> prod-finance/secrets#secrets:read` | yes |
| dev-ops | sandbox | `dev-ops -> sandbox-admin -> sandbox/test-secrets#secrets:read` | no |
| svc-ledger-export | prod-finance | `svc-ledger-export -> prod-export -> prod-finance/ledger#billing:export` | yes |

## Method and limits

Memberships are traversed as a directed graph. Cycles are ignored per path. Cross-account edges are rejected without trust evidence. Active exceptions are shown but do not clear dormant, MFA, or ownership risk.
This is a synthetic point-in-time review. It does not query a cloud tenant, validate live sign-ins, or prove that a role can be assumed at runtime.
