# Network investigation briefing

Synthetic lab evidence from 30 November 2026. Domains use `.example` and public IPs use documentation ranges.

| Decision | Asset | Domain or destination | DNS / flow events | Out / in | Analyst reason |
| --- | --- | --- | --- | --- | --- |
| INVESTIGATE | FIN-WS-17 | `cdn-sync.example` | D001, D002, D003 / F001, F002 | 5,900,000 / 105,000 bytes | Repeated DNS plus matched, strongly outbound traffic from an unapproved endpoint |
| INVESTIGATE | OPS-WS-09 | `unresolved 198.51.100.99` | none / F005 | 9,000,000 / 1,000 bytes | Strongly outbound flow without a same-host DNS answer in supplied records |
| AMBIGUOUS | BKP-02 | `shared 203.0.113.21: archive-gateway.example, cdn-archive.example` | D007, D008 / F006 | 2,000,000 / 10,000 bytes | Same-host DNS aliases share one destination IP; an approved alias cannot identify which name caused the flow |
| MONITOR | ENG-LT-04 | `account-check.example` | D005 / none | 0 / 0 bytes | DNS answer exists, but no matching flow in the supplied window |
| EXPECTED | BKP-01 | `backup-gateway.example` | D004 / F003 | 12,500,000 / 80,000 bytes | Approved nightly backup transfer |
| EXPECTED | OPS-WS-09 | `updates.example` | D006 / F004 | 50,000 / 800,000 bytes | Approved operating system update service |

## Next actions

- **FIN-WS-17 · INVESTIGATE:** Preserve DNS, flow and endpoint records; verify process and destination before containment.
- **OPS-WS-09 · INVESTIGATE:** Preserve flow and endpoint records; check direct-IP use and resolver coverage before containment.
- **BKP-02 · AMBIGUOUS:** Keep the flow unsuppressed; inspect process, proxy and TLS metadata for the requested service.
- **ENG-LT-04 · MONITOR:** Check proxy and endpoint logs for a connection; DNS resolution alone does not prove transfer.
- **BKP-01 · EXPECTED:** Retain as approved baseline; recheck if asset role or destination changes.
- **OPS-WS-09 · EXPECTED:** Retain as approved baseline; recheck if asset role or destination changes.

## Limits

A DNS answer and a matching flow support a connection hypothesis, not process identity, data content, intent or attribution. Flow coverage and the approved-service list may be incomplete. F005 is from another host and must not be attributed to ENG-LT-04 or its DNS query. F006 has two same-host DNS aliases on a shared IP; the approved alias cannot suppress an ambiguous flow.
