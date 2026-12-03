# Windows service installation alert tuning

**SOC decision.** Keep alerting on new Windows services in finance. Suppress an installation on an operations host only when its host, service, publisher, package identity and timestamp match an approved change. A publisher-only exception would hide the changed package on `ops-02`.

In this synthetic shift, sending every installation to the SOC produced 12 alerts. Checking approved changes reduced that to six and kept all three events the exercise reviewer marked for investigation. Three benign events still needed a person to review them. A simpler rule that trusted every publisher in the change ledger missed two of the three review cases. The result measures queue volume on this shift alone. [Read the shift results](result.md).

## Evidence and method

The [shift](events.csv) represents normalised Windows service installation events enriched with endpoint inventory. Package identifiers stand in for hashes and publisher identities. These two fields would need a trusted enrichment feed in a real deployment. The [change ledger](approvals.csv) defines the permitted scope and UTC window. The executable [SQL rule](rule.sql) uses those two sources alone. Separate [reviewer dispositions](dispositions.csv) score the result after the rule runs.

## Handoff

Escalate E08 to endpoint response to verify the executable and change owner. E07 needs a finance asset owner to explain why a package authorised for operations appeared on their host. E10 fell exactly on the end of a change window. Keep it in the queue until the owner confirms the delayed rollout. Expanding the window globally would also suppress unreviewed activity on other hosts.

## Reproduce

From this directory run `python3 analyze.py` for the shift report and `python3 verify.py` to check the report, expiry boundary and missing-evidence behaviour. Only the Python standard library is required.

This exercise tests one detection decision with constructed labels. It cannot estimate a production false-positive rate or establish malicious intent. The behaviour of interest maps to [MITRE ATT&CK T1543.003, Windows Service](https://attack.mitre.org/techniques/T1543/003/). The rule, data and labels were created for this portfolio.

For another way to prioritise service events, see the [Sigma community discussion of rare service installations](https://github.com/SigmaHQ/sigma/issues/4854). Its frequency-based approach is a useful follow-up for hosts with incomplete change records. The comparison above uses local rules and fixtures.
