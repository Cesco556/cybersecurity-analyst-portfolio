# Threat intelligence: confidence, expiry and action

**Scenario:** A fictional retail defence team must decide which indicators from lab telemetry and simulated tips deserve investigation. All data is original and synthetic. Domains use `.example`; IPs use documentation ranges. No live feeds, credentials or network access are involved.

## Decision

The team should scope observed `cdn-sync.example` activity, use `198.51.100.44` as a time-limited hunt lead, seek corroboration before acting on `reset-helpdesk.example`, retire `legacy-c2.example` after its evidence expires, and verify the approved backup context for `backup-gateway.example`. The [checked briefing](expected_briefing.md) includes evidence IDs, review times, next actions and limits.

The central distinction is between **confidence that activity occurred** and confidence that it was malicious. DNS and flow evidence corroborate an observation; they do not establish actor attribution, data content or a blanket block decision.

## Run

```sh
python3 assess.py
python3 assess.py --json
python3 verify.py
```

Python 3.10+ standard library only. `verify.py` exits nonzero if the core decisions, independence rule or reviewed briefing change.

## Evidence and method

- `observations.json` fixes the exercise's `as_of` time, so the assessment is reproducible. Every observation has a source, collection group, direct or reported basis, stance and expiry.
- `assess.py` treats evidence as current from its observation time up to, but not including, its expiry. Two independent **direct** collection groups support a high-confidence activity observation. A single direct group calls for validation. A single reported tip calls for collection. Current approved-change evidence triggers deconfliction. The briefing summary and action for each indicator are generated from its current decision, so they change when the `as_of` time changes.
- Repeated events from one sensor do not create independent corroboration. An expiry date gives the analyst a concrete review deadline instead of a permanent indicator list.

These are transparent exercise rules, not a universal intelligence scoring system. An analyst should revisit source reliability, telemetry coverage and service ownership before operational action. The case demonstrates [UK Government Security Profession Response Lead](https://assets.publishing.service.gov.uk/media/5e418898e5274a08e9dc7464/Government_Security_Profession_career_framework.pdf#page=134) work: communicate investigative significance, advise on mitigation, and use post-incident learning to improve monitoring.

## Originality and scope

All observations and tips are simulated for this portfolio case. No real threat infrastructure, client information or academic material is included.
