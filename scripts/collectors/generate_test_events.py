
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import ClientError, BotoCoreError

# Configuration
ENDPOINT = "http://localhost:4566"
REGION = "ap-southeast-5"
PROFILE = "mock-enterprise-target"

ROOT = Path(__file__).resolve().parents[1]
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

OUTPUT_DIR = PROJECT_ROOT / "data" / "raw" / "test-events"

CONTROLLED_DIR = OUTPUT_DIR / "controlled"
SIMULATED_DIR = OUTPUT_DIR / "simulated"

CONTROLLED_DIR.mkdir(parents=True, exist_ok=True)
SIMULATED_DIR.mkdir(parents=True, exist_ok=True)


for folder in (CONTROLLED, SIMULATED):
    folder.mkdir(parents=True, exist_ok=True)

session = boto3.Session(
    profile_name=PROFILE,
    region_name=REGION
)

def make_client(service):
    return session.client(
        service,
        endpoint_url=ENDPOINT,
        region_name=REGION
    )

def record_event(service, operation, function, expected=None):
    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "localstack",
        "simulation": False,
        "service": service,
        "event_name": operation,
        "expected_outcome": expected,
    }

    try:
        result = function()
        event["status"] = "SUCCESS"
        event["error_code"] = None
        event["response"] = result

    except ClientError as exc:
        error = exc.response.get("Error", {})
        event["status"] = "ERROR"
        event["error_code"] = error.get("Code")
        event["error_message"] = error.get("Message")

    except BotoCoreError as exc:
        event["status"] = "CLIENT_ERROR"
        event["error_message"] = str(exc)

    return event


def save_events(filename, events):
    path = CONTROLLED / filename
    with path.open("w", encoding="utf-8") as f:
        json.dump(events, f, indent=4, default=str)
    print(f"Saved: {path}")


# -------------------------
# S3 EVENTS
# -------------------------

s3 = make_client("s3")

bucket_name = "attack-graph-fixture-" + uuid.uuid4().hex[:10]

s3_events = []

s3_events.append(record_event(
    "s3",
    "ListBuckets",
    lambda: s3.list_buckets()
))

def create_bucket():
    args = {"Bucket": bucket_name}

    if REGION != "us-east-1":
        args["CreateBucketConfiguration"] = {
            "LocationConstraint": REGION
        }

    return s3.create_bucket(**args)

s3_events.append(record_event(
    "s3",
    "CreateBucket",
    create_bucket
))

save_events("s3_events.json", s3_events)


# -------------------------
# IAM EVENTS
# -------------------------

iam = make_client("iam")

iam_events = []

iam_events.append(record_event(
    "iam",
    "ListRoles",
    lambda: iam.list_roles()
))

iam_events.append(record_event(
    "iam",
    "GetPolicy",
    lambda: iam.get_policy(
        PolicyArn="arn:aws:iam::aws:policy/ReadOnlyAccess"
    )
))

save_events("iam_events.json", iam_events)


# -------------------------
# LAMBDA EVENTS
# -------------------------

lambda_client = make_client("lambda")

lambda_events = []

lambda_events.append(record_event(
    "lambda",
    "ListFunctions",
    lambda: lambda_client.list_functions()
))

save_events("lambda_events.json", lambda_events)


# -------------------------
# READ-ONLY DENIAL TEST
# -------------------------

# Uses deliberately invalid credentials.
# Actual denial depends on LocalStack IAM enforcement settings.

denied_client = boto3.client(
    "s3",
    endpoint_url=ENDPOINT,
    region_name=REGION,
    aws_access_key_id="INVALID_TEST_KEY",
    aws_secret_access_key="INVALID_TEST_SECRET"
)

denied_events = []

denied_events.append(record_event(
    "s3",
    "ListBucketsWithInvalidCredentials",
    lambda: denied_client.list_buckets(),
    expected="ACCESS_DENIED"
))

save_events("denied_events.json", denied_events)

print("\nControlled event generation completed.")
print("Review each event's actual status and error_code.")

# -------------------------
# SIMULATED ATTACK TELEMETRY
# -------------------------

def simulated_event(event_name, scenario, details, ground_truth):
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "synthetic_generator",
        "simulation": True,
        "event_name": event_name,
        "scenario": scenario,
        "details": details,
        "ground_truth": ground_truth
    }


# Scenario 1: Unusual role assumption

role_events = [
    simulated_event(
        "AssumeRole",
        "unusual_role_assumption",
        {
            "principal": "arn:aws:iam::111111111111:user/test-user",
            "target_role": "arn:aws:iam::111111111111:role/AdminRole",
            "source_ip": "198.51.100.25",
            "result": "AccessDenied"
        },
        {
            "label": "SUSPICIOUS",
            "attack_type": "unusual_role_assumption",
            "is_attack": True
        }
    )
]

# Scenario 2: Permission denied sequence

permission_events = [
    simulated_event(
        "ListBuckets",
        "permission_denied_sequence",
        {
            "principal": "arn:aws:iam::111111111111:user/test-user",
            "result": "AccessDenied"
        },
        {
            "label": "SUSPICIOUS",
            "attack_type": "permission_denied_sequence",
            "is_attack": True
        }
    ),
    simulated_event(
        "GetObject",
        "permission_denied_sequence",
        {
            "principal": "arn:aws:iam::111111111111:user/test-user",
            "resource": "arn:aws:s3:::sensitive-test-bucket/private.json",
            "result": "AccessDenied"
        },
        {
            "label": "SUSPICIOUS",
            "attack_type": "permission_denied_sequence",
            "is_attack": True
        }
    )
]

# Scenario 3: Cross-account access attempt

cross_account_events = [
    simulated_event(
        "AssumeRole",
        "cross_account_access",
        {
            "source_account": "111111111111",
            "target_account": "222222222222",
            "target_role": "arn:aws:iam::222222222222:role/CrossAccountRole",
            "result": "AccessDenied"
        },
        {
            "label": "SUSPICIOUS",
            "attack_type": "cross_account_access",
            "is_attack": True
        }
    )
]

def save_simulated(filename, events):
    path = SIMULATED / filename
    with path.open("w", encoding="utf-8") as f:
        json.dump(events, f, indent=4)
    print(f"Saved: {path}")

save_simulated(
    "unusual_role_assumption.json",
    role_events
)

save_simulated(
    "permission_denied_sequence.json",
    permission_events
)

save_simulated(
    "cross_account_access.json",
    cross_account_events
)

print("\nAll simulated telemetry fixtures generated.")
