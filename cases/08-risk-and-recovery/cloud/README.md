# LAB-CL-08: offline AWS and Azure control assessment

## Decision

**NOT_READY within the stated scope.** The synthetic 3 December 2026 exports produce **14 checks: 6 PASS, 5 FAIL, 3 UNKNOWN**. An unknown is a missing or incomplete scoped observation and cannot support a pass. This decision does not describe a real cloud tenant or production state.

| Risk ID | Failed control | Evidence | Decision |
| --- | --- | --- | --- |
| `LAB-CL-08-R01` | CloudTrail `IsMultiRegionTrail=false` | `E02` | Enable multi-region logging and verify the scoped trail. |
| `LAB-CL-08-R04` | S3 export bucket has `RestrictPublicBuckets=false` | `E04` | Set all four public access block flags. |
| `LAB-CL-08-R05` | Azure export storage has `allowBlobPublicAccess=true` | `E05` | Disable anonymous blob access and review container access. |
| `LAB-CL-08-R06` | Azure export blob diagnostics have `StorageDelete` disabled | `E06` | Enable read, write, and delete categories to the workspace. |
| `LAB-CL-08-R08` | Key Vault has `enablePurgeProtection=false` | `E07` | Enable purge protection after recovery impact review. |

The archive S3 public access block, Azure archive storage account, and Azure archive diagnostic settings are **UNKNOWN** because their scoped records are missing. They are evidence requests, not proof of misconfiguration. The [generated report](examples/report.md) lists every result and action; [assessment.json](examples/assessment.json) preserves exact resource IDs, evidence IDs, and the overall gate.

## Scope and evidence

`inputs/scope.json` (`LAB-CL-08-E01`) fixes one AWS account, its audit trail and three buckets, plus one Azure subscription, three storage accounts and blob services, and one vault. The other original synthetic exports model these concrete service responses:

| Evidence ID | File | Settings assessed |
| --- | --- | --- |
| `LAB-CL-08-E02` | `aws_describe_trails.json` | CloudTrail multi-region flag and log file validation. |
| `LAB-CL-08-E03` | `aws_get_trail_status.json` | CloudTrail `IsLogging`; latest delivery is retained as context, not scored. |
| `LAB-CL-08-E04` | `aws_s3_public_access.json` | All four S3 bucket public access block flags. |
| `LAB-CL-08-E05` | `azure_storage_accounts.json` | Storage account `allowBlobPublicAccess`. |
| `LAB-CL-08-E06` | `azure_diagnostic_settings.json` | Blob `StorageRead`, `StorageWrite`, `StorageDelete` and workspace destination. |
| `LAB-CL-08-E07` | `azure_vaults.json` | Soft delete, lab 90-day retention, and purge protection. |

Each report row has a control ID (`CL-01` to `CL-08`), stable risk ID, subject, status, observed setting, evidence ID, and action. Account and subscription IDs are fictional. The scenario is independent of the parent recovery exercise and its RTO/RPO metrics.

## Reproduce

Requires Python 3.10+ and only the standard library. From this folder:

```sh
python3 assess.py
python3 verify.py
```

`verify.py` checks all 14 scoped results, explicit false versus missing values, out-of-scope records, malformed booleans, duplicate evidence, wrong subscription, and byte-for-byte regeneration of the examples. It exits nonzero on failure. Duplicate or contradictory records and export scope mismatches fail validation. Any failed or unknown check makes the overall gate `NOT_READY`.

## Limits

These are fabricated offline exports, not retrieved AWS or Azure data. The evaluator does not authenticate to either cloud, verify export provenance, inspect policies outside the listed resources, test actual public reachability, or measure recovery. The 90-day soft-delete target is a lab policy threshold. A real assessment would collect fresh scoped exports, independent evidence of delivery and access, and owner approval before changing controls.
