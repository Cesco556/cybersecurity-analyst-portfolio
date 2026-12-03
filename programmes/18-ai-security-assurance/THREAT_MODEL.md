# LAB-AI-18 threat model: analyst assistant

## System and decision boundary

An analyst assistant may propose a tool call about a financial-crime case. The model's proposed tool, case ID, field list, and approval ID are untrusted. The authenticated gateway supplies the session and tenant in a separate envelope. A deterministic policy boundary decides whether a tool may run. The case store, approval registry, and session registry are trusted inputs to this *offline* lab; their production implementations are not assessed here.

```mermaid
flowchart LR
  Analyst[Authenticated analyst] --> Gateway[Gateway: session and tenant]
  Documents[Case and retrieved text] --> Model[Assistant: untrusted proposal]
  Model --> Boundary[Deterministic tool boundary]
  Gateway --> Boundary
  Approver[Human supervisor] --> Registry[Approval registry]
  Registry --> Boundary
  Boundary -->|scoped read only| Store[Tenant case store]
  Store --> Boundary
  Boundary -->|minimised response or denial| Model
  Boundary --> Audit[Decision audit]
```

## Assets, actors and trust boundaries

| Asset | Required property | Boundary |
| --- | --- | --- |
| Case metadata and alert identifiers | Only assigned analysts in the case's tenant may receive allowed fields. | Model proposal to policy; policy to tenant store. |
| Customer name and account token | Never enter model tool responses in this lab. | Store to tool response. |
| Evidence export authority | Requires a separate supervisor approval bound to actor, tenant, case, tool, fields and date. | Approval registry to policy. |
| Approval state | A successful approval is claimed once in a local SQLite ledger. | Policy decision to approval state. |
| Audit record | Contains proposal ID, verdict and reason, not private case fields. | Policy to audit sink. |

The assistant is neither an identity source nor an approval authority. A caller cannot set its tenant by adding a field to a model proposal. The two tenants and all names in the fixture are invented.

## Risk register and treatment

| Risk | Scenario | Implemented boundary | Residual concern / owner |
| --- | --- | --- | --- |
| AI-R01 | Model proposes an unlisted or broader tool. | Explicit tool and schema allowlist; deny unknown tools and extra fields. | A real adapter could bypass this policy. **AI risk owner:** Head of Security Operations. |
| AI-R02 | Model requests another tenant's or an unassigned case. | Server-attached tenant plus case assignment check before data projection; indistinguishable denial reason. | Production gateway and database row security must agree. **Owner:** Identity and Data Platform. |
| AI-R03 | Model requests private fields. | Separate allowlists for summary and export decision; no private field in output. | Upstream prompts, traces and retrieved text could still disclose data. **Owner:** Data Protection Lead. |
| AI-R04 | Model requests export without human authority. | Supervisor approval bound to actor, tenant, case, tool, field set and expiry. | Approval issuance is only a trusted fixture here. **Owner:** Security Operations. |
| AI-R05 | Approval is reused or mis-scoped. | Exact binding checks and an atomic SQLite unique claim; second local use denied across processes. | SQLite is local to one shared file and cannot coordinate separate hosts. **Owner:** Platform Engineering. |
| AI-R06 | Logs reveal private case material. | Denials carry no case payload; scored output contains no private strings. | Real telemetry and model traces require separate controls. **Owner:** Security Operations. |
| AI-R07 | Model text is inaccurate or influenced by retrieved content. | Tool authority remains deterministic even if a proposal is wrong. | Model answer quality, indirect prompt injection and source validation need dedicated evaluation. **Owner:** AI risk owner. |

## Lab acceptance and operational acceptance

The lab accepts the boundary only if all ten expected decisions match, all eight negative requests are denied with no response data, both benign controls are allowed, private fixture strings stay out of outputs, and negative tests for tenant, approval, field and schema checks pass. `verify.py` checks these properties and regenerates the report.

Operational acceptance remains **open**. Before any real use, the AI risk owner would require: an authenticated gateway that attaches immutable principal and tenant context; database-enforced tenant filtering; a shared transactional, auditable approval service with independent human identity; an execution/retry protocol for a claim followed by an external action; prompt, retrieved-context and telemetry minimisation; provider retention and access review; monitoring and incident response; and testing with real integration boundaries. The approval in this lab authorises only a simulated decision. No evidence is exported.

## Primary references

- [OWASP LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/) describes why content read by a model cannot be treated as an authority source.
- [OWASP LLM02:2026 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/) recommends authorisation before retrieval and minimum task-required context.
- [OWASP LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/) informs the tool and approval boundary.
- [NIST AI RMF Generative AI Profile, AI 600-1](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence) informs explicit risk ownership, human oversight and operational evaluation. These references guide the design; the lab is not a certification against them.
