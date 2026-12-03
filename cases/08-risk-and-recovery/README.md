# Cloud security leadership and service recovery

The [board investment brief](board/BOARD-BRIEF.md) asks the risk committee to choose among three costed plans. The [cloud assessment](cloud/examples/report.md) reports on AWS and Azure control evidence, including unknowns. The timed exercise below provides the recovery evidence behind that decision.

## Timed service restore

**Synthetic resilience exercise.** Atlas order intake, its records, roles, timestamps, and decisions are invented for this portfolio. The measured values are exercise values, not production performance or employer experience.

## Analyst question

Can the agreed minimum service return within 90 minutes while keeping the potential data loss window within five minutes? What should happen when only one target passes?

The minimum service is **read-only order lookup with a validated restored database**. The exercise measures RTO from service unavailability at 09:00 UTC to validated read-only service at 10:18 UTC: **78 minutes, pass**. RPO is the time from the latest recoverable commit at 08:50 UTC to unavailability at 09:00 UTC: **10 minutes of possible exposure, fail** against five minutes. This is a potential data gap, not evidence that records were actually lost.

The separate decision register leaves full write reopening pending reconciliation and risk-owner acceptance. The risk register names three treatments, owners, and evidence needed to close them.

## Run and verify

Requires Python 3.10+ and only the standard library.

```bash
python3 analyze.py --out-dir output
python3 verify.py
```

The first command writes `output/report.json` and `output/timeline.csv`. `verify.py` regenerates them in a temporary directory, compares them with `examples/`, and checks that a changed milestone file fails input hash verification. It exits nonzero on mismatch.

Inputs are the exercise definition, milestone log, decision register, risk register, and SHA-256 manifest in `inputs/`. The manifest checks the local lab files against their recorded hashes; it does not establish independent provenance. Checked outputs are in `examples/`.
