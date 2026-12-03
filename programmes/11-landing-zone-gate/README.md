# Change approval for an AWS audit archive

**Platform decision.** Retain the last approved S3 archive configuration. Hold the candidate that weakens a public-access setting. Send the cost-tag-only change to the cloud finance owner for a time-limited exception. The sample approval record and all decisions are fictional.

| Candidate | Decision on 3 December 2026 | Reason |
| --- | --- | --- |
| [Last approved](templates/last-approved.json) | Pass the offline review | Versioning, encryption, all four public access blocks, team ownership and both retention policies match the contract. |
| [Transition](templates/transition.json) | Conditional | The cost tag is missing. CAB-104 covers only these template bytes until 15 December, exclusive. The tool still returns a nonzero exit status. |
| [Regression](templates/regression.json) | Hold | A public access block is off. The finance exception applies only to the named cost-tag change. |

The platform owner owns the rollout. Cloud finance can recommend a cost-tag exception. A separate security architect reviews the evidence-preservation controls before promotion. The offline check trusts the independently supplied change record and known baseline. Both reside in this repository for replay. An operational deployment would need a separately protected approval source and authenticated reviewers.

## Run the check

Use Python 3.12 from this directory. The normal entry point evaluates the date in UTC. Supplying a historical date reproduces the exercise.

```sh
python3 gate.py templates/last-approved.json
python3 gate.py templates/transition.json --ticket CAB-104 --as-of 2026-12-03
python3 verify.py
```

Exit 0 means the static checks passed, 1 means hold, 2 means an input or evidence error and 3 requires a manual exception decision. The policy supports this single literal CloudFormation resource and routes other template changes to review. It compares the candidate with the recorded rollback artifact and evaluates declared settings. The controls are documented in the [AWS S3 resource reference](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-s3-bucket.html) and [replacement retention guidance](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatereplacepolicy.html).

All three example templates passed static schema linting for eu-west-2 using cfn-lint 1.61.0. A schema-valid change can still weaken a control, as the regression candidate demonstrates.

## Operational acceptance

Before applying a change, the platform owner needs a change set from an isolated account, a current drift check, an enforced separation between authors and approvers, and a test showing the log writer and reader retain the access they need. Retaining a bucket protects the physical resource on certain CloudFormation operations. It does not prove log delivery or immutability. Rehearse rollback with an alarm, verify object reads and new log delivery after recovery, and attach the observed cost and times. This project currently provides static evidence only.
