# Cybersecurity operations and cloud security leadership

**Francesco Ojoko · Cyber Security Analyst at TechForce Cyber · 5+ years across operations and risk · Aberdeen, Scotland**

## Featured case | A cloud risk decision for the board

A fictional payments business can restore read access within its 90-minute target, but its last recoverable data point is ten minutes old against a five-minute limit. Across its AWS and Azure evidence, five cloud control checks fail and three have missing evidence. Should the risk committee fund recovery, accept temporary exposure or delay reopening writes?

Read the [board brief](cases/08-risk-and-recovery/board/BOARD-BRIEF.md) for the funding options, staffing constraint and proposed decision. Inspect the [cloud control assessment](cases/08-risk-and-recovery/cloud/examples/report.md) and [recovery evidence](cases/08-risk-and-recovery/) to challenge the recommendation. All figures come from the simulated case.

For hands-on security operations, the [Windows shift replay](cases/01-detection-engineering/result.md) compares the review cases retained or missed by each rule. The [forensic investigation](cases/02-incident-forensics/) traces a containment decision back to its records.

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
| 8. [CISO cloud risk, investment and recovery](cases/08-risk-and-recovery/board/BOARD-BRIEF.md) | Compare three investment options against a £120,000 budget and 85 engineering days. Review the AWS and Azure findings, recovery shortfall, treatment owners and conditions for reopening writes. |
| 9. [AML Transaction Monitoring Engine](https://github.com/Cesco556/aml-transaction-monitoring-engine) | The rule register, model, tuning playbook and audit trail show how financial alerts are produced and reviewed. |
| 10. [Argus Investigator](https://github.com/Cesco556/argus-investigator) | A case workspace puts transactions, citations and analyst dispositions together. Its public demo uses fixture cases. |

## Operational readiness and the next ten

The [production-readiness review](READINESS.md) records the release decision for each project. The [next ten programmes](NEXT_TEN.md) start with a working [AWS landing zone change gate](programmes/11-landing-zone-gate/). Two further implementations cover [AI security assurance](programmes/18-ai-security-assurance/) and [advanced prompt engineering for SOC handoffs](programmes/19-prompt-engineering/). The remaining seven are design briefs with decision owners, failure tests and operational acceptance criteria.

## Reproduce the exercises

With Python 3.12 installed, run the following from the repository root.

```sh
python3 verify.py
```

The command also verifies the board options, cloud controls, landing zone gate, AI security decisions and captured model scores. Each analyst case includes its own inputs, analysis, saved output and checks. The checks run offline. Projects 9 and 10 have their own environments and setup instructions. The engine uses Python and FastAPI. Argus is a TypeScript and Next.js workspace with demo case data. [Open the Argus demo](https://argus-investigator.vercel.app/).

[GitHub Actions verification](https://github.com/Cesco556/cybersecurity-analyst-portfolio/actions/workflows/verify.yml) · [Professional profile](https://github.com/Cesco556) · [LinkedIn](https://www.linkedin.com/in/francesco-ojoko/)
