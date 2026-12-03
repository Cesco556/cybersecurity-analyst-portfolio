# Board decision brief: Atlas recovery investment

**Simulation. Decision requested:** choose one of three mutually exclusive 90-day investment plans. No work is represented as deployed or approved.

## Evidence and constraint

The linked recovery exercise `LAB-BC-08` found a 78-minute read-only RTO against a 90-minute target, and a 10-minute possible data gap against a five-minute RPO target. The latter is a control miss; it is not proof that transactions were lost. The synthetic quarterly envelope is £120,000, 85 engineering days, and phase capacities of 25 days by day 30, 35 by day 60, and 25 by day 90.

| Option | Spend | Effort | Headroom | RPO treatment |
|---|---:|---:|---:|---|
| A: replicate, preserve, prove | £115,000 | 75 days | £5,000 / 10 days | Continuous commit replication plus immutable copy, verified at day 90 |
| B: short snapshots and replay | £109,000 | 82 days | £11,000 / 3 days | Five-minute backup schedule plus replay, verified at day 90 |
| C: contain and defer | £42,000 | 40 days | £78,000 / 45 days | No funded RPO remedy; deferral expires at day 60 |

**Recommendation: put Plan A forward for independent recovery-funding approval.** It fits all caps and leaves more engineering capacity for integration issues than Plan B. Its technical design still needs a timed drill; replication can carry corrupted data forward, so immutable copies and independent restore testing remain required. Plan B is a viable lower-spend alternative with less effort reserve and a replay dependency. Plan C is an exception request because its day-60 deferral has no planned resolution. Funding approval would not authorise service release while the separate cloud gate remains blocked.

This is the CISO's **recommendation**, not an approval. The independent approver in the exercise is the Risk committee chair. The approval status is `not_requested`; a signed decision would need to name the selected plan, residual risks, deferral expiry, and evidence gates.

## Separate cloud release gate

The companion synthetic cloud assessment `LAB-CL-08` has **6 PASS, 5 FAIL, and 3 UNKNOWN** scoped checks, with an overall `NOT_READY` verdict. These are **eight adverse scope items across five risk IDs**, not five completed remediation items. Three UNKNOWN rows concern separate archive subjects and cannot inherit a PASS or FAIL result from another resource with the same risk ID. None is funded by the recovery options. Recovery funding can be considered, but release remains blocked pending separate cloud remediation decisions and verified closure. The board analyzer checks the pinned assessment hash and requires a distinct carry keyed by risk ID, exact subject, and status for every adverse row.

| Scoped finding | Status | Owner | Targeted action | Decision deadline |
|---|---|---|---|---|
| `R01` `trail/atlas-audit` | FAIL | Cloud security lead | Enable and verify multi-region logging | Day 30 |
| `R04` `atlas-prod-export` | FAIL | AWS platform lead | Set all four S3 public access block flags | Day 7 |
| `R04` `atlas-prod-archive` | UNKNOWN | AWS platform lead | Collect the archive-bucket response | Day 7 |
| `R05` `statlasexports` | FAIL | Azure platform lead | Disable anonymous blob access and review containers | Day 7 |
| `R05` `statlasarchive` | UNKNOWN | Azure platform lead | Collect archive account properties | Day 7 |
| `R06` `statlasexports/blobServices/default` | FAIL | Azure platform lead | Enable StorageRead, StorageWrite and StorageDelete diagnostics | Day 30 |
| `R06` `statlasarchive/blobServices/default` | UNKNOWN | Azure platform lead | Collect complete archive diagnostic settings | Day 30 |
| `R08` `kv-atlas-prod` | FAIL | Key management lead | Enable purge protection after recovery impact review | Day 30 |

Every row has a compensating control and escalation trigger in `inputs/portfolio.json`. FAIL rows require a separate remediation-funding decision; UNKNOWN rows have a time-limited evidence-collection deferral and cannot be called compliant. These are proposed interim controls, not actions taken in AWS or Azure. The independent approver must decide the treatment before each deadline; an expired carry cannot be treated as approval to proceed.

## Plan A delivery and evidence gates

| By | Owner | Delivery | Board evidence |
|---|---|---|---|
| Day 30 | Service owner | Reconciliation runbook and exception log | Dry-run comparison of source ledger and restored orders |
| Day 60 | Data platform lead | Lab commit replication and immutable recovery copy | Lag monitor and independent copy-restore record |
| Day 90 | Platform lead with risk owner | Timed alternate restore and RPO/RTO test | Reproducible timings showing RPO at most five minutes and minimum-service RTO at most 90 minutes |

Until a passing day-90 test, **R-01 remains open**. The Data platform lead owns the deferral. Compensating controls are a write pause during recovery and daily order-ledger reconciliation. The deferral expires on day 90. Escalate immediately after another outage or failed reconciliation, and at day 90 if the drill misses the target. The Service owner owns reconciliation risk R-02; the Platform lead owns restore-path risk R-03. Full write reopening still requires reconciliation and risk-owner acceptance in the simulated recovery case.

## Decision record to request

Record the selected plan, named risk owners, funding and engineering capacity, the day-90 acceptance criteria, and whether any RPO miss is accepted before verification. If the board selects Plan C, require an explicit time-limited exception with a funded remedy before its day-60 expiry. The exercise does not presume approval.
