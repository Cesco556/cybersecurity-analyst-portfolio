"""Assess synthetic AWS and Azure control exports within an explicit lab scope."""

import argparse
import json
from collections import Counter
from datetime import date, datetime
from pathlib import Path


FILES = {
    "scope": ("scope.json", "LAB-CL-08-E01"),
    "trails": ("aws_describe_trails.json", "LAB-CL-08-E02"),
    "trail_status": ("aws_get_trail_status.json", "LAB-CL-08-E03"),
    "s3": ("aws_s3_public_access.json", "LAB-CL-08-E04"),
    "storage": ("azure_storage_accounts.json", "LAB-CL-08-E05"),
    "diagnostics": ("azure_diagnostic_settings.json", "LAB-CL-08-E06"),
    "vaults": ("azure_vaults.json", "LAB-CL-08-E07"),
}
S3_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
STORAGE_LOGS = ("StorageRead", "StorageWrite", "StorageDelete")
DIAG_SUFFIX = "/providers/Microsoft.Insights/diagnosticSettings/"


def load_inputs(directory):
    return {key: json.loads((directory / filename).read_text())
            for key, (filename, _) in FILES.items()}


def distinct(records, field, label):
    values = [item[field] for item in records]
    if len(values) != len(set(values)):
        raise ValueError(f"Duplicate {label}")


def boolean(value, field):
    if value is not None and not isinstance(value, bool):
        raise ValueError(f"Invalid boolean for {field}")
    return value


def validate(data):
    scope = data["scope"]
    if scope["case_id"] != "LAB-CL-08":
        raise ValueError("Unexpected case ID")
    as_of = date.fromisoformat(scope["as_of"])
    for key, (_, expected) in FILES.items():
        item = data[key]
        if item["evidence_id"] != expected:
            raise ValueError(f"Wrong evidence ID for {key}")
        if key == "scope":
            continue
        if not item.get("source"):
            raise ValueError(f"Missing source label for {key}")
        captured = datetime.fromisoformat(item["captured_at"].replace("Z", "+00:00"))
        if captured.date() > as_of:
            raise ValueError(f"Future evidence capture for {key}")
    aws = scope["aws"]
    azure = scope["azure"]
    for key in ("trails", "trail_status", "s3"):
        if data[key]["account_id"] != aws["account_id"]:
            raise ValueError(f"AWS account mismatch in {key}")
    for key in ("storage", "diagnostics", "vaults"):
        if data[key]["subscription_id"] != azure["subscription_id"]:
            raise ValueError(f"Azure subscription mismatch in {key}")
    for label, values in (("AWS buckets", aws["buckets"]),
                          ("Azure storage scope", azure["storage_account_ids"]),
                          ("Azure diagnostic scope", azure["diagnostic_resource_ids"]),
                          ("Azure vault scope", azure["vault_ids"])):
        if len(values) != len(set(values)):
            raise ValueError(f"Duplicate {label}")
    prefix = "/subscriptions/" + azure["subscription_id"] + "/"
    if any(not resource.startswith(prefix) for key in ("storage_account_ids", "diagnostic_resource_ids", "vault_ids")
           for resource in azure[key]):
        raise ValueError("Azure resource outside scoped subscription")
    if any(not resource.endswith("/blobServices/default") or
           resource.removesuffix("/blobServices/default") not in azure["storage_account_ids"]
           for resource in azure["diagnostic_resource_ids"]):
        raise ValueError("Diagnostic scope is not a scoped storage account blob service")
    if aws["account_id"] not in aws["trail_arn"]:
        raise ValueError("CloudTrail ARN outside scoped account")
    distinct(data["trails"]["trailList"], "TrailARN", "CloudTrail ARN")
    distinct(data["s3"]["records"], "bucket", "S3 bucket record")
    for key in ("storage", "diagnostics", "vaults"):
        distinct(data[key]["value"], "id", key + " resource ID")
    for record in data["s3"]["records"]:
        if "response" in record and "error_code" in record:
            raise ValueError("Contradictory S3 public access block record")


def row(control, subject, status, evidence, observed, risk, action):
    return {"control_id": control, "risk_id": "LAB-CL-08-R" + control.split("-")[1],
            "subject": subject, "status": status, "evidence_id": evidence,
            "observed": observed, "risk": risk, "action": action}


def truth_status(value, field):
    value = boolean(value, field)
    return "UNKNOWN" if value is None else "PASS" if value else "FAIL"


def assess(data):
    validate(data)
    scope = data["scope"]
    aws = scope["aws"]
    azure = scope["azure"]
    rows = []
    trail = next((t for t in data["trails"]["trailList"] if t["TrailARN"] == aws["trail_arn"]), None)
    for control, field, risk, action in (
        ("CL-01", "IsMultiRegionTrail", "Management events outside the home region may lack the scoped trail", "Enable multi-region logging for the scoped trail and verify coverage"),
        ("CL-02", "LogFileValidationEnabled", "Delivered log files may lack validation digests", "Enable CloudTrail log file validation"),
    ):
        value = trail.get(field) if trail else None
        status = truth_status(value, field)
        rows.append(row(control, aws["trail_arn"], status, "LAB-CL-08-E02",
                        f"{field}={str(value).lower()}" if value is not None else f"{field} not observed",
                        risk, action if status == "FAIL" else "Collect a scoped trail export" if status == "UNKNOWN" else "Retain evidence"))
    status_export = data["trail_status"]
    logging = status_export.get("response", {}).get("IsLogging") if status_export.get("trail_arn") == aws["trail_arn"] else None
    state = truth_status(logging, "IsLogging")
    rows.append(row("CL-03", aws["trail_arn"], state, "LAB-CL-08-E03",
                    f"IsLogging={str(logging).lower()}" if logging is not None else "IsLogging not observed for scoped trail",
                    "The scoped trail may not be delivering logs",
                    "Start trail logging and verify delivery" if state == "FAIL" else "Collect targeted trail status" if state == "UNKNOWN" else "Retain evidence"))

    s3 = {r["bucket"]: r for r in data["s3"]["records"]}
    for bucket in aws["buckets"]:
        record = s3.get(bucket)
        if record is None:
            state, observed = "UNKNOWN", "No get-public-access-block record for scoped bucket"
        elif record.get("error_code") == "NoSuchPublicAccessBlockConfiguration":
            state, observed = "FAIL", "PublicAccessBlockConfiguration absent (explicit service error)"
        elif "error_code" in record:
            state, observed = "UNKNOWN", "Export error: " + record["error_code"]
        else:
            config = record.get("response", {}).get("PublicAccessBlockConfiguration", {})
            values = {key: boolean(config.get(key), key) for key in S3_FLAGS}
            state = "FAIL" if False in values.values() else "UNKNOWN" if None in values.values() else "PASS"
            observed = ", ".join(f"{key}={str(value).lower()}" for key, value in values.items())
        rows.append(row("CL-04", bucket, state, "LAB-CL-08-E04", observed,
                        "A bucket policy or ACL may allow unintended public access",
                        "Set all four bucket public access block flags" if state == "FAIL" else
                        "Collect the scoped bucket response" if state == "UNKNOWN" else "Retain evidence"))

    storage = {r["id"]: r for r in data["storage"]["value"]}
    for resource in azure["storage_account_ids"]:
        account = storage.get(resource)
        value = account.get("properties", {}).get("allowBlobPublicAccess") if account else None
        boolean(value, "allowBlobPublicAccess")
        state = "UNKNOWN" if value is None else "FAIL" if value else "PASS"
        rows.append(row("CL-05", resource, state, "LAB-CL-08-E05",
                        f"allowBlobPublicAccess={str(value).lower()}" if value is not None else "allowBlobPublicAccess not observed",
                        "Anonymous blob reads may be permitted at account level",
                        "Set allowBlobPublicAccess=false and review container access" if state == "FAIL" else
                        "Collect scoped storage account properties" if state == "UNKNOWN" else "Retain evidence"))

    settings = data["diagnostics"]["value"]
    for resource in azure["diagnostic_resource_ids"]:
        relevant = [item for item in settings if item["id"].startswith(resource + DIAG_SUFFIX)]
        if not relevant:
            state, observed = "UNKNOWN", "No diagnostic settings export for scoped blob service"
        else:
            complete = False
            partial = False
            observations = []
            for item in relevant:
                properties = item.get("properties", {})
                logs = properties.get("logs")
                workspace = properties.get("workspaceId")
                if not isinstance(logs, list) or workspace is None:
                    partial = True
                    observations.append("incomplete setting " + item["id"].split("/")[-1])
                    continue
                categories = {entry["category"]: boolean(entry.get("enabled"), "diagnostic category") for entry in logs}
                if len(categories) != len(logs):
                    raise ValueError("Contradictory diagnostic category entries")
                missing = [category for category in STORAGE_LOGS if categories.get(category) is not True]
                if any(categories.get(category) is None for category in STORAGE_LOGS if category in categories):
                    partial = True
                observations.append("missing/disabled=" + (",".join(missing) or "none") + "; workspace=" + workspace.split("/")[-1])
                if not missing:
                    complete = True
            state = "PASS" if complete else "UNKNOWN" if partial else "FAIL"
            observed = "; ".join(observations)
        rows.append(row("CL-06", resource, state, "LAB-CL-08-E06", observed,
                        "Blob reads, writes, or deletes may be absent from central telemetry",
                        "Enable StorageRead, StorageWrite and StorageDelete to the workspace" if state == "FAIL" else
                        "Collect complete scoped diagnostic settings" if state == "UNKNOWN" else "Retain evidence"))

    vaults = {r["id"]: r for r in data["vaults"]["value"]}
    for resource in azure["vault_ids"]:
        vault = vaults.get(resource)
        props = vault.get("properties", {}) if vault else {}
        soft = boolean(props.get("enableSoftDelete"), "enableSoftDelete")
        retention = props.get("softDeleteRetentionInDays")
        if retention is not None and (not isinstance(retention, int) or isinstance(retention, bool) or retention < 0):
            raise ValueError("Invalid soft-delete retention")
        if soft is False or (soft is True and retention is not None and retention < 90):
            state = "FAIL"
        elif soft is None or retention is None:
            state = "UNKNOWN"
        else:
            state = "PASS"
        rows.append(row("CL-07", resource, state, "LAB-CL-08-E07",
                        f"enableSoftDelete={str(soft).lower()}, softDeleteRetentionInDays={retention}",
                        "Deleted secrets may not remain recoverable for the lab's 90-day target",
                        "Enable soft delete and set 90-day retention" if state == "FAIL" else
                        "Collect vault recovery properties" if state == "UNKNOWN" else "Retain evidence"))
        purge = boolean(props.get("enablePurgeProtection"), "enablePurgeProtection")
        state = truth_status(purge, "enablePurgeProtection")
        rows.append(row("CL-08", resource, state, "LAB-CL-08-E07",
                        f"enablePurgeProtection={str(purge).lower()}" if purge is not None else "enablePurgeProtection not observed",
                        "A privileged actor may permanently purge soft-deleted secrets",
                        "Enable purge protection after recovery impact review" if state == "FAIL" else
                        "Collect vault purge-protection property" if state == "UNKNOWN" else "Retain evidence"))

    counts = Counter(item["status"] for item in rows)
    return {"case_id": scope["case_id"], "as_of": scope["as_of"],
            "scope": {"aws_account": aws["account_id"], "azure_subscription": azure["subscription_id"]},
            "overall": "NOT_READY" if counts["FAIL"] or counts["UNKNOWN"] else "READY_WITHIN_SCOPE",
            "counts": {status: counts[status] for status in ("PASS", "FAIL", "UNKNOWN")},
            "checks": rows,
            "evidence": {expected: filename for filename, expected in FILES.values()}}


def render(result):
    def label(subject):
        if "/storageAccounts/" in subject:
            name = subject.split("/storageAccounts/", 1)[1].split("/", 1)[0]
            return name + ("/blob" if "/blobServices/" in subject else "")
        return subject.rsplit("/", 1)[-1]

    counts = result["counts"]
    lines = ["# Offline cloud control assessment", "",
             f"Case `{result['case_id']}` | snapshot {result['as_of']} | decision **{result['overall']}**.",
             f"AWS account `{result['scope']['aws_account']}`; Azure subscription `{result['scope']['azure_subscription']}`.",
             f"Checks: {counts['PASS']} pass, {counts['FAIL']} fail, {counts['UNKNOWN']} unknown. Unknown is an evidence gap, never a pass.",
             "", "## Control results", "",
             "| Control / risk | Subject | State | Evidence | Observed |",
             "| --- | --- | --- | --- | --- |"]
    for item in result["checks"]:
        lines.append(f"| {item['control_id']} / {item['risk_id']} | `{label(item['subject'])}` | {item['status']} | {item['evidence_id']} | {item['observed']} |")
    lines += ["", "## Decisions", ""]
    for item in result["checks"]:
        if item["status"] != "PASS":
            lines += [f"- **{item['control_id']} {label(item['subject'])} ({item['status']})**: {item['risk']} "
                      f"Action: {item['action']}. Evidence: {item['evidence_id']}."]
    lines += ["", "## Evidence and limits", "",
              "All seven evidence IDs resolve to files in `inputs/`; E01 defines the exact account, subscription and resource scope. The remaining files model AWS CLI and Azure ARM control exports. Missing scoped records, null fields, and incomplete exports remain UNKNOWN; explicit false settings are FAIL. Duplicate or contradictory records and mismatched account/subscription exports are rejected.",
              "This is synthetic offline evidence. It does not authenticate to AWS or Azure, verify export provenance, inspect policies outside the stated scope, test exploitability, or prove a recovery objective. The 90-day vault retention threshold is a lab policy value.", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, default=Path("inputs"))
    parser.add_argument("--out-dir", type=Path, default=Path("examples"))
    args = parser.parse_args()
    result = assess(load_inputs(args.input_dir))
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "assessment.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    (args.out_dir / "report.md").write_text(render(result))
    print(f"{result['overall']}: {result['counts']}")


if __name__ == "__main__":
    main()
