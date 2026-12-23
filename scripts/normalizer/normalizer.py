
import json
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = (
    ROOT / "data" / "raw" / "inventory" / "aws_inventory.json"
)

OUTPUT_DIR = ROOT / "data" / "normalized" / "inventory"
OUTPUT_FILE = OUTPUT_DIR / "aws_inventory.json"


RESOURCE_TYPE_MAP = {
    "S3_BUCKET": "aws_s3_bucket",
    "IAM_ROLE": "aws_iam_role",
    "IAM_POLICY": "aws_iam_policy",
    "LAMBDA_FUNCTION": "aws_lambda_function"
}


def normalize_resource(resource, account_id=None, collection_region=None):

    original_type = resource.get("resource_type")

    if original_type not in RESOURCE_TYPE_MAP:
        raise ValueError(f"Unsupported resource type: {original_type}")

    resource_type = RESOURCE_TYPE_MAP[original_type]
    name = resource.get("resource_name")

    if not name:
        raise ValueError(f"Missing resource name: {resource}")

    arn = resource.get("arn")

    # Prefer ARN as the stable identifier.
    resource_id = (
        arn if arn
        else f"{resource_type}:{name}"
    )

    # IAM is a global AWS service.
    # S3 bucket location requires a separate location lookup.
    if original_type in ("IAM_ROLE", "IAM_POLICY"):
        region = None
    elif original_type == "S3_BUCKET":
        region = None
    else:
        region = collection_region

    metadata = {
        key: value
        for key, value in resource.items()
        if key not in (
            "resource_type",
            "resource_name",
            "arn"
        )
    }

    return {
        "resource_id": resource_id,
        "resource_type": resource_type,
        "account_id": account_id,
        "region": region,
        "name": name,
        "arn": arn,
        "metadata": metadata,
        "source": "localstack"
    }


def normalize_inventory(raw_inventory):

    normalized_resources = []

    for resource in raw_inventory.get("resources", []):

        normalized = normalize_resource(
            resource,
            account_id=raw_inventory.get("account_id"),
            collection_region=raw_inventory.get("region")
        )

        normalized_resources.append(normalized)

    # Deterministic ordering for repeatable experiments.
    normalized_resources.sort(
        key=lambda item: item["resource_id"]
    )

    return {
        "collection_time": raw_inventory.get("collection_time"),
        "source": raw_inventory.get("source", "unknown"),
        "simulation": raw_inventory.get("simulation", False),
        "resource_count": len(normalized_resources),
        "resource_types": dict(
            Counter(
                item["resource_type"]
                for item in normalized_resources
            )
        ),
        "resources": normalized_resources
    }


def main():

    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Raw inventory not found: {INPUT_FILE}"
        )

    with INPUT_FILE.open("r", encoding="utf-8") as f:
        raw_inventory = json.load(f)

    normalized = normalize_inventory(raw_inventory)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as f:
        json.dump(normalized, f, indent=4, default=str)

    print("\nInventory normalization completed.")
    print(f"Total resources: {normalized['resource_count']}")

    for resource_type, count in normalized["resource_types"].items():
        print(f"{resource_type}: {count}")

    print(f"\nOutput: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
