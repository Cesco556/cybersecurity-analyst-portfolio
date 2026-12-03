# Cybersecurity analyst portfolio

**Francesco Ojoko · Aberdeen, Scotland**

Eight investigations and decision exercises using synthetic evidence, plus two financial crime applications. Each exercise gives the reader the source records, a decision someone has to make, and a way to reproduce the analysis.

Start with the [Windows alert queue](cases/01-detection-engineering/result.md) to see what changed after tuning. For incident response, follow the [forensic investigation](cases/02-incident-forensics/). For risk management, read the [service recovery exercise](cases/08-risk-and-recovery/).

## Ten projects

| Project | Finding or decision to inspect |
| --- | --- |
| 1. [Windows service detection tuning](cases/01-detection-engineering/) | Change matching cut a simulated queue from 12 to six alerts and retained all three events needing investigation. |
| 2. [Incident response and digital forensics](cases/02-incident-forensics/) | Thirteen records support containment of a suspected account compromise. Outbound bytes alone leave data loss unconfirmed. Includes a Timesketch CSV export. |
| 3. [Cloud identity and access review](cases/03-cloud-identity/) | A dormant contractor inherited secret-reading access through two groups. A second production grant had an exception but no owner. |
| 4. [Vulnerability remediation and retesting](cases/04-vulnerability-management/) | Three version findings led to three decisions. Assign an owner, reopen a failed fix, and close the finding with a verified fixed version. |
| 5. [Software supply chain release review](cases/05-secure-delivery/) | Two of four release candidates were held for missing or mismatched provenance. A third qualified only under a time-limited exception. |
| 6. [Network traffic investigation](cases/06-network-investigation/) | A high-volume backup had an approved destination. A separate 9 MB outbound flow lacked a matching DNS answer from the same host and went to investigation. |
| 7. [Threat intelligence assessment](cases/07-threat-intelligence/) | Two independent collection sources justified scoping one domain. An expired indicator was retired and a backup-related report needed an owner check. |
| 8. [Service recovery and risk treatment](cases/08-risk-and-recovery/) | Read-only service returned in 78 minutes against a 90-minute target. The recoverable data point missed its target, so write access remained pending. |
| 9. [AML Transaction Monitoring Engine](https://github.com/Cesco556/aml-transaction-monitoring-engine) | The rule register, model, tuning playbook and audit trail show how financial alerts are produced and reviewed. |
| 10. [Argus Investigator](https://github.com/Cesco556/argus-investigator) | A case workspace puts transactions, citations and analyst dispositions together. Its public demo uses fixture cases. |

## Reproduce the eight exercises

With Python 3.12 installed, run the following from the repository root.

```sh
python3 verify.py
```

Each folder includes its own inputs, analysis, saved output and checks. The checks run offline. Projects 9 and 10 have their own environments and setup instructions. The engine uses Python and FastAPI. Argus is a TypeScript and Next.js workspace with demo case data. [Open the Argus demo](https://argus-investigator.vercel.app/).

[GitHub Actions verification](https://github.com/Cesco556/cybersecurity-analyst-portfolio/actions/workflows/verify.yml) · [Professional profile](https://github.com/Cesco556) · [LinkedIn](https://www.linkedin.com/in/francesco-ojoko/)
