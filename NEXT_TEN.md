# The next ten senior cybersecurity programmes

Projects [1–10](README.md#ten-projects) are delivered portfolio work. **11, 18 and 19 have runnable implementations. 12–17 and 20 are planned design briefs.** Current offline results are never described as production performance. No paid cloud deployment is assumed for the present portfolio; operational acceptance requires a controlled real integration later.

The order builds from architecture and access, through workload and software controls, into detection, response, recovery, and accountable leadership. Each programme should publish its architecture, data and control assumptions, decision record, reproducible evidence, and remaining risk. **Readiness gates:** 0 design and threat model; 1 reproducible offline positive and negative tests; 2 isolated integration with real product behaviour; 3 monitored limited pilot with rollback; 4 independent operational sign-off. A programme cannot claim production readiness before gate 4.

## 11. Cloud landing zone change and release gate

**Status:** [Working offline CloudFormation prototype](programmes/11-landing-zone-gate/). **Decision owner:** cloud platform owner, with security architect review. **Depends on:** the small cloud access and release reviews in projects 3 and 5.

**Major deliverable:** a versioned AWS CloudFormation change gate for a synthetic audit-log archive. Review template scope, retention, encryption, public-access controls, narrow time-limited exceptions, and the rollback target before promotion. **Acceptance:** a safe candidate passes; unapproved resource replacement, public access, missing retention or a stale exception fails. Target: block every planted unsafe change without blocking the safe fixture. **Next milestones:** inspect real CloudFormation change sets and drift in a disposable AWS sandbox, then demonstrate rollback on alarm and record cost. The offline gate cannot prove deployed AWS behaviour. [AWS change sets](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-changesets.html) and [rollback guidance](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/best-practices.html) define that later test.

**Production gate:** verify a real change set, drift check, alarm-triggered rollback, access boundary and immutable audit evidence in an isolated account; a destructive replacement or bypass must halt promotion. Independent sign-off: security architect who did not author the template. **Readiness:** gate 1 now; gates 2–4 remain.

## 12. Privileged identity lifecycle and access architecture

**Status:** planned. **Decision owner:** identity service owner. **Depends on:** 11 and the effective-access graph in project 3. **Major deliverable:** a tenant-neutral identity design with entitlement graph, joiner/mover/leaver workflow, time-limited elevation, break-glass account, and review evidence.

**Acceptance:** nested grants and a dormant contractor are found; elevation expires; a revoked identity cannot retain a simulated session; an unlogged break-glass action fails review. Target: zero unowned standing paths to critical resources and 100% revocations effective within the exercise service level. A local policy simulator can exercise these decisions. The identity provider must independently demonstrate revocation and session termination. NIST [zero trust architecture](https://csrc.nist.gov/pubs/sp/800/207/final) bases access on subject and resource context rather than network location.

**Production gate:** verify revocation, session expiry and break-glass audit in an isolated real identity tenant, then a time-limited pilot; stale privileges or missing audit events block rollout. Independent sign-off: security architect outside the identity team. **Readiness:** gate 0.

## 13. Data security and privacy lifecycle

**Status:** planned. **Decision owner:** data owner, with privacy officer review. **Depends on:** 12 for access policy. **Major deliverable:** a synthetic data inventory and flow map, classification policy, least-privilege access rules, retention/deletion job, privacy impact assessment, and evidence for a sample access request.

**Acceptance:** planted personal fields in logs are caught; an undeclared collection purpose or expired record blocks release; an authorised use still works. Target: 100% of fixture fields mapped to purpose and retention, and zero planted unauthorised reads or expired records after the test. Record false positives and unresolved re-identification risk. The UK ICO requires [data protection by design and default](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/accountability-and-governance/guide-to-accountability-and-governance/data-protection-by-design-and-by-default), including data minimisation and lifecycle controls.

**Production gate:** test deletion, access denial, audit completeness and restore behaviour in an isolated environment with representative data classifications; a retained expired record or leaked field blocks release. Independent sign-off: privacy officer who did not build the controls. **Readiness:** gate 0.

## 14. Container workload security architecture

**Status:** planned. **Decision owner:** platform engineering lead. **Depends on:** 11 for environment boundaries and 12 for workload identity. **Major deliverable:** a small service deployed to a disposable local Kubernetes cluster with restricted pod admission, scoped service accounts, network policies, secrets handling, and a threat model.

**Acceptance:** a privileged pod, excess service-account rights, and unapproved cross-namespace connection fail, while documented service flows succeed. Target: zero unsafe fixtures admitted and 100% required flows working in the local test. Test the actual network plugin: Kubernetes [Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/) enforces pod standards, while [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/) needs supporting network enforcement.

**Production gate:** repeat admission, identity and reachability tests on the intended cluster and network plugin in staging, then pilot one workload with rollback; a policy that exists but is not enforced fails. Independent sign-off: application security architect. **Readiness:** gate 0.

## 15. End-to-end DevSecOps release service

**Status:** planned. **Decision owner:** product security lead. **Depends on:** 14 and the single-release decision exercise in project 5. **Major deliverable:** local CI that builds a sample service, produces an SBOM and build provenance, checks vulnerabilities and policy, promotes a specific artifact digest, and records a rollback release.

**Acceptance:** a modified artifact, mismatched provenance subject, expired exception, or vulnerable prohibited dependency cannot promote; a valid build does. Target: zero unauthorised promotions across the published fixture matrix and a repeatable rollback drill. Do not label the pipeline SLSA-compliant until its build-platform guarantees are evidenced. [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final) covers secure development; [SLSA provenance](https://slsa.dev/spec/v1.2/build-provenance) specifies traceable build evidence.

**Production gate:** verify provenance against the actual staged artifact, exercise signing-key failure and rollback, and prove the policy cannot be bypassed by a direct deployment path. Independent sign-off: release manager outside the build team. **Readiness:** gate 0.

## 16. Detection engineering and SOC measurement service

**Status:** planned. **Decision owner:** SOC detection lead. **Depends on:** 12–15 for identity, workload and release telemetry, plus projects 1, 6 and 7 for analyst methods. **Major deliverable:** a versioned telemetry contract, detection rules, replay corpus, ATT&CK mapping, triage queue, tuning history, and coverage dashboard.

**Acceptance:** planted account abuse, endpoint and container behaviours trigger the right investigations; missing telemetry, approved backup activity, and one noisy rule are exposed rather than hidden. Target: no misses in a declared regression corpus, with alert count per 1,000 benign events and analyst minutes per true case reported. These are lab measures, not production detection rates. [MITRE ATT&CK detection strategies](https://attack.mitre.org/detectionstrategies/) distinguish the detection approach from platform-specific analytics.

**Production gate:** shadow-test rules against real authorised telemetry, monitor source freshness and analyst workload, and compare outcomes with a review sample before enabling paging; missing feeds or unbounded alert volume fail. Independent sign-off: incident response lead. **Readiness:** gate 0.

## 17. Cross-environment incident command, forensics and recovery

**Status:** planned. **Decision owner:** incident commander. **Depends on:** 16 for alerts and project 2 for the initial timeline. **Major deliverable:** a simulated endpoint, identity and cloud incident with playbooks, acquisition manifests, evidence hashes, decision log, communications, escalation criteria, and a lessons-learned review.

**Acceptance:** tampered evidence fails validation; a missing log source stays an explicit uncertainty; isolation requires an authorised decision; handoff preserves who collected what and when. Target: 100% of cited findings trace to source records and all high-impact actions have a named approver. Measure time from alert to containment decision in repeated exercises. [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) integrates preparation, detection, response and recovery.

**Production gate:** run a controlled cross-team exercise with actual collection and communication tools; tampered evidence, lost custody metadata or unauthorised isolation must be caught before operational adoption. Independent sign-off: legal/evidence custodian outside the response team. **Readiness:** gate 0.

Extend the incident exercise through restoration of a protected backup and reconciliation of transactions. The service owner must witness three timed restores, including a corrupt backup, missing dependency and a read-only fallback. Record RTO and RPO independently for each run and require the business owner to authorise writes. [NIST contingency planning](https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final)

## 18. AI security assurance for an analyst assistant

**Working offline implementation.** The application security lead owns the assistant’s tool boundary. The service resolves the authenticated analyst, tenant, case scope and approved action before returning sensitive data or accepting a case change. Its threat model and executable tests exercise permitted work alongside unauthorised access and missing approval. [AI security project](programmes/18-ai-security-assurance/)

**Production acceptance.** The identity team must verify the real service identities and tenant boundaries. The SOC lead must witness denied cross-case access, an authorised read with redaction and a rejected or replayed approval in a staging integration, with a correlated audit trail. Stop rollout for any unapproved disclosure or action. A security architect independent of the implementer reviews the real evidence. [OWASP guidance on excessive agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)

## 19. Advanced prompt engineering for SOC handoffs

**Working evaluation.** The detection lead owns the handoff policy. A baseline prompt and a structured prompt receive identical synthetic case evidence. The structured version requires traceable claims, explicit unknowns, a disposition and a next action. A separate answer key scores claim-to-record attribution and decision accuracy. The recorded comparison found both prompts chose all five expected decisions and actions. The grading sensitivity check found no prompt winner. [Measured results](programmes/19-prompt-engineering/RESULTS.md)

**Production acceptance.** An independent shift lead labels an unseen corpus, reviews material disagreements, and sets minimum decision and attribution performance before the run. Compare repeated trials across model versions and record cost, latency, operating limits and manual fallback. One critical unsupported escalation, a privacy failure or a regression against the agreed threshold stops automatic adoption. The evaluation alone grants no access to operational tools. [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)

## 20. CISO security operating model, suppliers and investment

**Design brief.** The head of security must choose between adding an on-call analyst, buying managed coverage or accepting a slower service level during a demand surge. Use measured queue demand from programme 16, incident and recovery evidence from 17, and the AI evaluation and oversight costs from 18–19. Produce a costed rota, supplier evidence matrix, exit plan and a one-page investment recommendation.

**Acceptance.** Model a two-times surge and a supplier outage. Report uncovered shifts, cost per investigated case and the percentage of priority-one alerts assigned within 15 minutes against a proposed 95% target. Model sign-off rights so nobody approves their own exception. Verify each material supplier claim or record its evidence gap, owner, expiry and exit cost. A finance partner challenges the cost model, procurement verifies contractual rights and a risk committee records its decision before moving beyond a pilot. [NIST supply chain guidance](https://csrc.nist.gov/pubs/sp/800/161/r1/upd1/final)
