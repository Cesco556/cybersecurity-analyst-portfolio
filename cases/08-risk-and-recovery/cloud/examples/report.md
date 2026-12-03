# Offline cloud control assessment

Case `LAB-CL-08` | snapshot 2026-12-03 | decision **NOT_READY**.
AWS account `111122223333`; Azure subscription `11111111-2222-3333-4444-555555555555`.
Checks: 6 pass, 5 fail, 3 unknown. Unknown is an evidence gap, never a pass.

## Control results

| Control / risk | Subject | State | Evidence | Observed |
| --- | --- | --- | --- | --- |
| CL-01 / LAB-CL-08-R01 | `atlas-audit` | FAIL | LAB-CL-08-E02 | IsMultiRegionTrail=false |
| CL-02 / LAB-CL-08-R02 | `atlas-audit` | PASS | LAB-CL-08-E02 | LogFileValidationEnabled=true |
| CL-03 / LAB-CL-08-R03 | `atlas-audit` | PASS | LAB-CL-08-E03 | IsLogging=true |
| CL-04 / LAB-CL-08-R04 | `atlas-prod-evidence` | PASS | LAB-CL-08-E04 | BlockPublicAcls=true, IgnorePublicAcls=true, BlockPublicPolicy=true, RestrictPublicBuckets=true |
| CL-04 / LAB-CL-08-R04 | `atlas-prod-export` | FAIL | LAB-CL-08-E04 | BlockPublicAcls=true, IgnorePublicAcls=true, BlockPublicPolicy=true, RestrictPublicBuckets=false |
| CL-04 / LAB-CL-08-R04 | `atlas-prod-archive` | UNKNOWN | LAB-CL-08-E04 | No get-public-access-block record for scoped bucket |
| CL-05 / LAB-CL-08-R05 | `statlasevidence` | PASS | LAB-CL-08-E05 | allowBlobPublicAccess=false |
| CL-05 / LAB-CL-08-R05 | `statlasexports` | FAIL | LAB-CL-08-E05 | allowBlobPublicAccess=true |
| CL-05 / LAB-CL-08-R05 | `statlasarchive` | UNKNOWN | LAB-CL-08-E05 | allowBlobPublicAccess not observed |
| CL-06 / LAB-CL-08-R06 | `statlasevidence/blob` | PASS | LAB-CL-08-E06 | missing/disabled=none; workspace=law-atlas |
| CL-06 / LAB-CL-08-R06 | `statlasexports/blob` | FAIL | LAB-CL-08-E06 | missing/disabled=StorageDelete; workspace=law-atlas |
| CL-06 / LAB-CL-08-R06 | `statlasarchive/blob` | UNKNOWN | LAB-CL-08-E06 | No diagnostic settings export for scoped blob service |
| CL-07 / LAB-CL-08-R07 | `kv-atlas-prod` | PASS | LAB-CL-08-E07 | enableSoftDelete=true, softDeleteRetentionInDays=90 |
| CL-08 / LAB-CL-08-R08 | `kv-atlas-prod` | FAIL | LAB-CL-08-E07 | enablePurgeProtection=false |

## Decisions

- **CL-01 atlas-audit (FAIL)**: Management events outside the home region may lack the scoped trail Action: Enable multi-region logging for the scoped trail and verify coverage. Evidence: LAB-CL-08-E02.
- **CL-04 atlas-prod-export (FAIL)**: A bucket policy or ACL may allow unintended public access Action: Set all four bucket public access block flags. Evidence: LAB-CL-08-E04.
- **CL-04 atlas-prod-archive (UNKNOWN)**: A bucket policy or ACL may allow unintended public access Action: Collect the scoped bucket response. Evidence: LAB-CL-08-E04.
- **CL-05 statlasexports (FAIL)**: Anonymous blob reads may be permitted at account level Action: Set allowBlobPublicAccess=false and review container access. Evidence: LAB-CL-08-E05.
- **CL-05 statlasarchive (UNKNOWN)**: Anonymous blob reads may be permitted at account level Action: Collect scoped storage account properties. Evidence: LAB-CL-08-E05.
- **CL-06 statlasexports/blob (FAIL)**: Blob reads, writes, or deletes may be absent from central telemetry Action: Enable StorageRead, StorageWrite and StorageDelete to the workspace. Evidence: LAB-CL-08-E06.
- **CL-06 statlasarchive/blob (UNKNOWN)**: Blob reads, writes, or deletes may be absent from central telemetry Action: Collect complete scoped diagnostic settings. Evidence: LAB-CL-08-E06.
- **CL-08 kv-atlas-prod (FAIL)**: A privileged actor may permanently purge soft-deleted secrets Action: Enable purge protection after recovery impact review. Evidence: LAB-CL-08-E07.

## Evidence and limits

All seven evidence IDs resolve to files in `inputs/`; E01 defines the exact account, subscription and resource scope. The remaining files model AWS CLI and Azure ARM control exports. Missing scoped records, null fields, and incomplete exports remain UNKNOWN; explicit false settings are FAIL. Duplicate or contradictory records and mismatched account/subscription exports are rejected.
This is synthetic offline evidence. It does not authenticate to AWS or Azure, verify export provenance, inspect policies outside the stated scope, test exploitability, or prove a recovery objective. The 90-day vault retention threshold is a lab policy value.
