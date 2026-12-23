import gzip
import io
import json
import time
from datetime import datetime, timezone
import boto3
import pandas as pd

target_session = boto3.Session(profile_name="mock-enterprise-target")
core_session = boto3.Session(profile_name="mock-security-core")

s3_target = target_session.client("s3", endpoint_url="http://localhost:4566")
s3_core = core_session.client("s3", endpoint_url="http://localhost:4566")

REQUIRED_OCSF_FIELDS = [
    "class_uid", "class_name", "category_uid", "time", "activity_name",
    "status", "actor_user_uid", "actor_user_type", "actor_account_uid",
    "src_endpoint_ip", "service_name", "is_management_event", "raw_event_id"
]

IAM_ACCOUNT_CHANGE_EVENTS = {
    "CreateAccessKey", "CreatePolicyVersion", "SetDefaultPolicyVersion",
    "PutRolePolicy", "AttachRolePolicy", "AttachUserPolicy", "CreateUser"
}

def parse_iso_to_epoch_ms(iso_str):
    dt = datetime.strptime(iso_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)

def map_event_to_ocsf(record):
    event_name = record.get("eventName", "Unknown")
    user_id = record.get("userIdentity", {})
    is_acct_change = event_name in IAM_ACCOUNT_CHANGE_EVENTS

    ocsf_record = {
        "metadata_version": "1.1.0",
        "class_uid": 3001 if is_acct_change else 6003,
        "class_name": "Account Change" if is_acct_change else "API Activity",
        "category_uid": 3 if is_acct_change else 6,
        "time": parse_iso_to_epoch_ms(record["eventTime"]),
        "event_date": record["eventTime"][:10],
        "activity_name": event_name,
        "status": "Success" if record.get("errorCode") is None else "Failure",
        "status_code": record.get("errorCode") or "200",
        "actor_user_uid": user_id.get("arn", "unknown"),
        "actor_user_type": user_id.get("type", "Unknown"),
        "actor_account_uid": user_id.get("accountId", "unknown"),
        "src_endpoint_ip": record.get("sourceIPAddress", "0.0.0.0"),
        "service_name": record.get("eventSource", "").split(".")[0],
        "is_management_event": bool(record.get("managementEvent", True)),
        "raw_event_id": record.get("eventID", ""),
        "raw_data": json.dumps(record)
    }
    return ocsf_record

def validate_ocsf_schema(records):
    valid_count = 0
    for r in records:
        if all(field in r and r[field] is not None and r[field] != "" for field in REQUIRED_OCSF_FIELDS):
            valid_count += 1
    accuracy = (valid_count / len(records)) * 100.0 if records else 0.0
    return round(accuracy, 2)

def run_etl_pipeline():
    etl_start_time = datetime.now(timezone.utc)
    print(f"--- Starting Serverless OCSF ETL Pipeline [{etl_start_time.isoformat()}] ---")

    # 1. Discover and extract raw CloudTrail .json.gz objects from Target Account
    target_buckets = [b["Name"] for b in s3_target.list_buckets().get("Buckets", [])]
    raw_records = []
    raw_bytes_total = 0

    for bucket in target_buckets:
        objs = s3_target.list_objects_v2(Bucket=bucket, Prefix="AWSLogs/").get("Contents", [])
        for obj in objs:
            if obj["Key"].endswith(".json.gz"):
                resp = s3_target.get_object(Bucket=bucket, Key=obj["Key"])
                compressed = resp["Body"].read()
                raw_bytes_total += len(compressed)
                decompressed = gzip.decompress(compressed)
                payload = json.loads(decompressed.decode("utf-8"))
                raw_records.extend(payload.get("Records", []))

    if not raw_records:
        print("[!] No raw CloudTrail logs found. Run generate_cloudtrail_events.py first.")
        return

    print(f"[+] Extracted {len(raw_records)} raw CloudTrail events ({raw_bytes_total} bytes gzipped)")

    # 2. Normalize into OCSF v1.1.0
    ocsf_records = [map_event_to_ocsf(r) for r in raw_records]
    mapping_accuracy = validate_ocsf_schema(ocsf_records)
    print(f"[+] OCSF v1.1.0 Mapping Accuracy: {mapping_accuracy}% (Target: >98.0%)")

    # Save sample normalized JSON for Supervisor Catch-Up inspection
    sample_out = "data/telemetry/sample_normalized_ocsf.json"
    with open(sample_out, "w", encoding="utf-8") as f:
        json.dump(ocsf_records[:2], f, indent=2)

    # 3. Convert to Columnar Apache Parquet & Load to Security Core S3 Bucket
    df = pd.DataFrame(ocsf_records)
    parquet_buffer = io.BytesIO()
    df.to_parquet(parquet_buffer, engine="pyarrow", compression="snappy", index=False)
    parquet_bytes = parquet_buffer.getvalue()

    # Save local Parquet copy for offline Neo4j / DuckDB / Athena inspection
    local_parquet = "data/normalized/cloudtrail_ocsf.parquet"
    with open(local_parquet, "wb") as f:
        f.write(parquet_bytes)

    core_buckets = [b["Name"] for b in s3_core.list_buckets().get("Buckets", [])]
    dest_bucket = core_buckets[0]
    for b in core_buckets:
        if "ocsf" in b or "parquet" in b or "curated" in b or "normalized" in b:
            dest_bucket = b
            break

    partition_date = ocsf_records[0]["event_date"]
    parquet_key = f"ocsf/v1.1.0/event_date={partition_date}/cloudtrail_normalized_{int(time.time())}.parquet"
    s3_core.put_object(Bucket=dest_bucket, Key=parquet_key, Body=parquet_bytes)

    etl_end_time = datetime.now(timezone.utc)
    processing_ms = round((etl_end_time - etl_start_time).total_seconds() * 1000, 2)

    # Calculate end-to-end ingestion latency from oldest event timestamp to S3 Parquet availability
    oldest_event_ms = min(r["time"] for r in ocsf_records)
    now_ms = int(etl_end_time.timestamp() * 1000)
    e2e_latency_sec = round((now_ms - oldest_event_ms) / 1000.0, 2)

    print(f"[+] Wrote Apache Parquet object: s3://{dest_bucket}/{parquet_key} ({len(parquet_bytes)} bytes)")
    print(f"[+] Local Parquet copy saved: {local_parquet}")
    print("\n--- Weeks 3-4 Pipeline Validation Metrics ---")
    print(f"    * ETL Execution Duration : {processing_ms} ms")
    print(f"    * End-to-End Latency     : {e2e_latency_sec} seconds (Target: < 300s / 5 min)")
    print(f"    * OCSF Schema Accuracy   : {mapping_accuracy}% (Target: > 98%)")
    print(f"    * Compression Ratio      : {len(json.dumps(raw_records))}B raw JSON -> {len(parquet_bytes)}B Snappy Parquet")

if __name__ == "__main__":
    run_etl_pipeline()