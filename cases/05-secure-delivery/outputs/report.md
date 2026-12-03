# Secure delivery release gate

Evidence date: 2026-12-03. All artifacts, hashes, vulnerabilities, and attestations are synthetic.

## Decisions

| Release | Gate | Evidence issue or exception | Action |
| --- | --- | --- | --- |
| rc1-missing-provenance | BLOCK | Build provenance missing | Do not promote; repair evidence or components and rerun gate |
| rc2-accepted-exception | CONDITIONAL_PASS | RISK-42 for yamlparse through 2026-12-15 | Promote only under the approved exception before expiry |
| rc3-clean | PASS | none | Eligible for promotion under this offline policy |
| rc4-digest-mismatch | BLOCK | Provenance subject digest does not match release artifact | Do not promote; repair evidence or components and rerun gate |

## Evidence trail

### rc1-missing-provenance: BLOCK

- Artifact: `sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`.
- Source: `example/ledger-service` at `refs/heads/main` / `1111111`.
- SBOM components listed: 2.
- Blockers: Build provenance missing.
- Accepted exceptions: RISK-42 (yamlparse@1.4.0, SIM-ADV-004, digest aaaaaaaaaaaa...).

### rc2-accepted-exception: CONDITIONAL_PASS

- Artifact: `sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`.
- Source: `example/ledger-service` at `refs/heads/main` / `2222222`.
- SBOM components listed: 2.
- Blockers: none.
- Accepted exceptions: RISK-42 (yamlparse@1.4.0, SIM-ADV-004, digest bbbbbbbbbbbb...).

### rc3-clean: PASS

- Artifact: `sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc`.
- Source: `example/ledger-service` at `refs/heads/main` / `3333333`.
- SBOM components listed: 2.
- Blockers: none.
- Accepted exceptions: none.

### rc4-digest-mismatch: BLOCK

- Artifact: `sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd`.
- Source: `example/ledger-service` at `refs/heads/main` / `4444444`.
- SBOM components listed: 1.
- Blockers: Provenance subject digest does not match release artifact.
- Accepted exceptions: none.

## Policy boundary and limits

Missing or failed provenance, mismatched artifact digests, unapproved builders or refs, missing SBOMs, and blocked licenses cannot be waived by a dependency exception. A high or critical component vulnerability needs a matching, unexpired Product Security exception bound to the advisory, component version, release ID, and artifact digest, with a ticket and reason; then the result is conditional. Unknown severity labels are rejected.
The `verification.status` field represents a fictional upstream verifier result. This program does not verify signatures, compute hashes, fetch advisories, establish SBOM completeness, or deploy artifacts. A real gate must ingest trusted verifier output and independently bind it to the release digest.
