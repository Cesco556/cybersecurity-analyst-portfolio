# Network investigation: DNS to flow correlation

**Scenario:** In a fictional retail company, an analyst receives DNS and network-flow exports after an unusual outbound-transfer alert. All evidence is original synthetic lab data. `.example` domains and documentation IP ranges prevent accidental contact with real infrastructure.

## Decision

`FIN-WS-17` needs prompt investigation: three DNS answers for an unapproved domain correlate with two flows to the resolved IP, totalling 5.9 MB outbound and 105 KB inbound. `BKP-01` has an even larger outbound transfer, but its destination and asset role match an approved backup service. `ENG-LT-04` resolved an unapproved domain, yet the supplied flow log contains no matching connection from that host. A separate large flow from `OPS-WS-09` lacks a same-host DNS answer and remains a network-only lead. See [the checked briefing](expected_report.md) for record IDs and next actions.

This distinction matters: transfer volume alone would create a false positive, while DNS alone would overstate the evidence. The flow `F005` reaches the same IP as `ENG-LT-04`'s answer but comes from another host. It is investigated separately rather than falsely linked or ignored.

## Run

```sh
python3 investigate.py
python3 investigate.py --json
python3 verify.py
```

Python 3.10+ standard library only. No network access, credentials or services are required. `verify.py` exits nonzero if key decisions or the reviewed report change.

## Evidence and method

- `assets.csv`: asset roles and business context.
- `approved_services.csv`: narrow domain, resolved-IP and asset-role approvals, used to deconflict a backup transfer.
- `dns.csv`: resolver answers with event IDs and timestamps.
- `flows.csv`: directional byte counts with event IDs and timestamps.
- `investigate.py`: joins a flow only when its source, destination and time match a DNS answer from that same host within 20 minutes. An unapproved endpoint is escalated when repeated DNS, at least 1 MB outbound and an outbound/inbound ratio of at least 10:1 occur together. Large outbound flows without a same-host DNS answer become separate leads.

The thresholds are **triage rules for this lab**, not universal indicators of compromise. The analyst must still inspect process telemetry, destination ownership and data context before containment. Missing records are treated as a coverage limit, not proof of no connection. The synthetic case maps to [UK Government Security Profession Monitoring Lead](https://assets.publishing.service.gov.uk/media/5e418898e5274a08e9dc7464/Government_Security_Profession_career_framework.pdf#page=128) tasks: alert triage, log analysis, rule tuning and escalation.

## Originality and scope

The data, code, decisions and briefing were created for this portfolio case. No real incidents, customer data or threat infrastructure are included.
