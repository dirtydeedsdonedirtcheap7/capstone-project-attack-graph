import gzip
import json
import uuid
from datetime import datetime, timezone, timedelta
import boto3

session = boto3.Session(profile_name="mock-enterprise-target")
s3 = session.client("s3", endpoint_url="http://localhost:4566")

def get_target_bucket():
    buckets = s3.list_buckets().get("Buckets", [])
    if not buckets:
        raise RuntimeError("No S3 buckets found in mock-enterprise-target.")
    # Prefer a cloudtrail/logs bucket if named, otherwise use the first bucket
    for b in buckets:
        if "trail" in b["Name"] or "log" in b["Name"]:
            return b["Name"]
    return buckets[0]["Name"]

def build_sample_cloudtrail_batch():
    now = datetime.now(timezone.utc)
    events = [
        {
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": "AIDA222222222BOB",
                "arn": "arn:aws:iam::222222222222:user/bob",
                "accountId": "222222222222",
                "userName": "bob"
            },
            "eventTime": (now - timedelta(seconds=45)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": "iam.amazonaws.com",
            "eventName": "PassRole",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.42",
            "userAgent": "aws-cli/2.15.0 Python/3.11.6",
            "requestParameters": {
                "roleArn": "arn:aws:iam::222222222222:role/AdminRole"
            },
            "responseElements": None,
            "eventID": str(uuid.uuid4()),
            "readOnly": False,
            "eventType": "AwsApiCall",
            "managementEvent": True
        },
        {
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": "AIDA222222222BOB",
                "arn": "arn:aws:iam::222222222222:user/bob",
                "accountId": "222222222222",
                "userName": "bob"
            },
            "eventTime": (now - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": "ec2.amazonaws.com",
            "eventName": "RunInstances",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.42",
            "userAgent": "aws-cli/2.15.0 Python/3.11.6",
            "requestParameters": {
                "iamInstanceProfile": {"name": "AdminInstanceProfile"},
                "instanceType": "t3.micro"
            },
            "responseElements": {"instancesSet": {"items": [{"instanceId": "i-7d2f7b8487fed921c"}]}},
            "eventID": str(uuid.uuid4()),
            "readOnly": False,
            "eventType": "AwsApiCall",
            "managementEvent": True
        },
        {
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": "AIDA222222222DAVID",
                "arn": "arn:aws:iam::222222222222:user/david",
                "accountId": "222222222222",
                "userName": "david"
            },
            "eventTime": (now - timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreatePolicyVersion",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "203.0.113.88",
            "userAgent": "Boto3/1.34.0 Python/3.11.6",
            "requestParameters": {
                "policyArn": "arn:aws:iam::222222222222:policy/PolicyEditorMisconfig",
                "setAsDefault": True
            },
            "responseElements": {"policyVersion": {"versionId": "v2", "isDefaultVersion": True}},
            "eventID": str(uuid.uuid4()),
            "readOnly": False,
            "eventType": "AwsApiCall",
            "managementEvent": True
        },
        {
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "AssumedRole",
                "principalId": "AROA222222222DEV:session-01",
                "arn": "arn:aws:sts::222222222222:assumed-role/DeveloperRole/session-01",
                "accountId": "222222222222"
            },
            "eventTime": (now - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "10.0.1.15",
            "userAgent": "aws-sdk-python/1.34.0",
            "requestParameters": {"bucketName": "enterprise-sensitive-data", "key": "financials/q3.csv"},
            "responseElements": None,
            "eventID": str(uuid.uuid4()),
            "readOnly": True,
            "eventType": "AwsApiCall",
            "managementEvent": False  # Data-plane event
        }
    ]
    return {"Records": events}

def ingest_raw_cloudtrail():
    bucket = get_target_bucket()
    payload = build_sample_cloudtrail_batch()
    
    # Save local copy for side-by-side Supervisor Catch-Up demo
    local_raw = "data/telemetry/sample_raw_cloudtrail.json"
    with open(local_raw, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    # Compress as .json.gz and upload to S3 (mimicking AWS CloudTrail delivery)
    gz_bytes = gzip.compress(json.dumps(payload).encode("utf-8"))
    date_prefix = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    s3_key = f"AWSLogs/222222222222/CloudTrail/us-east-1/{date_prefix}/222222222222_CloudTrail_us-east-1_{uuid.uuid4().hex[:8]}.json.gz"

    s3.put_object(Bucket=bucket, Key=s3_key, Body=gz_bytes, ContentType="application/gzip")
    print(f"[+] Saved local raw sample: {local_raw}")
    print(f"[+] Uploaded gzipped CloudTrail batch to s3://{bucket}/{s3_key} ({len(payload['Records'])} events)")

if __name__ == "__main__":
    ingest_raw_cloudtrail()