# Board exercise: choose a recovery investment

**Synthetic CISO decision exercise.** This case is a proposed investment comparison for a fictional service. It does not claim a real board role, deployment, budget, incident, or achieved remediation.

The [parent recovery exercise](../README.md) measured a **78-minute RTO against 90 minutes (pass)** for validated read-only service and a **10-minute potential data gap against a 5-minute RPO (fail)**. This board case reads the checked parent report directly and fails if those baseline numbers change without review. Its proposals are future work, not measured outcomes.

## Decision

Put **Plan A** forward for independent recovery-funding approval within a synthetic quarterly cap of **£120,000 and 85 engineering days**. Plan A uses £115,000 and 75 days, leaving £5,000 and 10 days of capacity. Plan B uses £109,000 and 82 days, leaving £11,000 and three days. Both require a day-90 drill before anyone can claim the RPO is met. Plan C uses £42,000 and 40 days, but its RPO deferral expires at day 60 with no funded remedy. It requires an explicit exception or a revised plan.

The [board brief](BOARD-BRIEF.md) gives the decision, 30/60/90-day gates, owners, compensating controls, and escalation. It also links the separate synthetic cloud assessment `LAB-CL-08`: **5 FAIL, 3 UNKNOWN, NOT_READY**. All eight adverse scoped findings, including the three unknown archive subjects, are carried separately with an owner, targeted action, funding or evidence deferral, and short expiry. Their remediation is outside these recovery budgets and release remains blocked. The input register is in `inputs/portfolio.json`.

## Reproduce

Requires Python 3.10+ and only the standard library. Run from this directory:

```bash
python3 analyze.py --out-dir output
python3 verify.py
```

The analyzer checks total and phase capacity, spend, risk coverage, deferral ownership, compensating controls, expiry, planned resolution, independent approval, and exact `(risk_id, subject, status)` coverage for all eight adverse cloud rows. It pins the cloud assessment hash, so a changed cloud result requires board-pack review. It writes `output/report.json` and `output/comparison.csv`. `verify.py` compares fresh output with `examples/`, exercises budget, effort, expiry, control, approver, and cloud-change reject gates, and proves that removing only an archive UNKNOWN row is rejected. It exits nonzero on mismatch.
