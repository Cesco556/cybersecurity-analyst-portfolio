# Incident forensics: service-account compromise triage

**Synthetic tabletop lab.** This case shows how to turn four log sources and response records into a traceable incident timeline. Every account, host, address, event, and action is invented. The IPs use documentation ranges. It is not a report of an employer incident or academic case data.

## Analyst question

Did the service account's successful sign-in lead to suspicious host activity, and what can the available records actually prove?

The analysis correlates failed sign-ins with a success from the same account and IP within five minutes, then links process, file, and network records by account, client host, normalised session reference and time. The synthetic enrichment supplies those two cross-source identifiers. Missing or conflicting identifiers prevent the report from drawing the same conclusion. It verifies the evidence file's SHA-256 against `inputs/manifest.json` before analysis. This detects accidental changes to the supplied lab file; a manifest stored beside the file is **not** proof of external authenticity or a forensic chain of custody.

## Run and verify

Requires Python 3.10+ and only the standard library.

```bash
python3 analyze.py --out-dir output
python3 analyze.py --out-dir output --timesketch
python3 verify.py
```

The first command writes `output/report.json` and `output/timeline.csv`. The optional `--timesketch` flag also writes `output/timesketch.csv`. `verify.py` regenerates all three in a temporary directory, compares them with `examples/`, checks the Timesketch header, UTC timestamps, record IDs and source mapping, and confirms that a modified evidence file is rejected. It exits nonzero on any mismatch.

The optional CSV follows [Timesketch's upstream CSV import guide](https://github.com/google/timesketch/blob/master/docs/guides/user/import-from-json-csv.md): `message`, ISO8601 `datetime`, and `timestamp_desc` are the required fields; `record_id`, `source`, `event_type`, `actor`, and `host` are extra fields that preserve the lab source references. This is a **format-checked export**. It has not been uploaded to or tested in a running Timesketch instance.

## What the evidence supports

- Nine failed password attempts precede one successful sign-in from the same account and source IP.
- An encoded PowerShell launch, 320 file reads, and a 12 MB outbound flow follow within six minutes. Matched client and session records support correlation, but the records do not prove that the sign-in caused each activity.
- The flow record does not contain payload, file names, or destination ownership. **Data exfiltration is unconfirmed.** The file-read count has no baseline.
- In this simulation, the analyst isolates the host five minutes after the endpoint alert, disables the account, revokes sessions, and hands open questions to the incident lead. These are documented exercise actions, not real-world response claims.

## Handoff

Preserve original exports and acquisition metadata, validate whether the sign-in and script were authorised, identify the process tree and command contents, check proxy/DNS and destination ownership, reconcile share access with business records, then decide impact and recovery with the incident lead. The generated report separates observed records from unresolved questions.

Inputs: `inputs/events.jsonl` and its hash manifest. Checked outputs: `examples/report.json`, `examples/timeline.csv`, and `examples/timesketch.csv`.
