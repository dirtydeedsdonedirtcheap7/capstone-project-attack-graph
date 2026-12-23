import json
from datetime import datetime, timezone
import boto3

session = boto3.Session(profile_name="mock-enterprise-target")
iam = session.client("iam", endpoint_url="http://localhost:4566")
ec2 = session.client("ec2", endpoint_url="http://localhost:4566")
lam = session.client("lambda", endpoint_url="http://localhost:4566")
s3 = session.client("s3", endpoint_url="http://localhost:4566")

# Static CVSS v3.1 Base Severity mappings for simulated misconfigurations/CVEs
# Used strictly for Baseline A (CVSS-only) static comparison
STATIC_CVSS_MAPPING = {
    "DevComputeDeployPolicy": 7.8,      # High: iam:PassRole + ec2:RunInstances
    "PolicyEditorMisconfig": 8.8,       # High: iam:CreatePolicyVersion
    "RoleInlineAdminEscalation": 8.2,   # High: iam:PutRolePolicy + sts:AssumeRole
    "ServerlessDeployMisconfig": 7.5,   # High: iam:PassRole + lambda:CreateFunction
    "DevS3ReadPolicy": 3.1,             # Low: Broad S3 read scope
    "OpsEC2Management": 4.3,            # Medium: EC2 state manipulation
    "SecurityAuditReadOnly": 2.0        # Low: Read-only metadata exposure
}

def collect_and_score_baseline():
    print("--- 1. Collecting Sandbox IAM & Resource Metadata ---")
    auth_details = iam.get_account_authorization_details()
    instances = ec2.describe_instances().get("Reservations", [])
    functions = lam.list_functions().get("Functions", [])
    buckets = s3.list_buckets().get("Buckets", [])

    inventory = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "account_id": "222222222222",
        "users": auth_details.get("UserDetailList", []),
        "groups": auth_details.get("GroupDetailList", []),
        "roles": auth_details.get("RoleDetailList", []),
        "policies": auth_details.get("Policies", []),
        "ec2_instances": [i for r in instances for i in r.get("Instances", [])],
        "lambda_functions": functions,
        "s3_buckets": buckets
    }

    raw_path = "data/raw/sandbox_inventory.json"
    with open(raw_path, "w", encoding="utf-8") as f:
        json.dump(inventory, f, indent=2, default=str)
    print(f"[+] Saved raw topology snapshot to {raw_path}")

    print("\n--- 2. Computing Baseline A (CVSS-Only) Path Scores ---")
    # Candidate multi-hop attack paths embedded in the sandbox
    candidate_paths = [
        {
            "path_id": "PATH-01",
            "chain": ["User:bob", "Policy:DevComputeDeployPolicy", "EC2:sandbox-app-server", "Role:AdminRole"],
            "flaws": ["DevComputeDeployPolicy"],
            "public_exposure": False,
            "kev_active": False
        },
        {
            "path_id": "PATH-02",
            "chain": ["User:david", "Policy:PolicyEditorMisconfig", "Policy:FullAdminPolicy"],
            "flaws": ["PolicyEditorMisconfig"],
            "public_exposure": False,
            "kev_active": True
        },
        {
            "path_id": "PATH-03",
            "chain": ["User:emily", "Policy:RoleInlineAdminEscalation", "Role:BackupRole", "S3:enterprise-buckets"],
            "flaws": ["RoleInlineAdminEscalation", "DevS3ReadPolicy"],
            "public_exposure": True,
            "kev_active": False
        },
        {
            "path_id": "PATH-04",
            "chain": ["Role:DeveloperRole", "Policy:ServerlessDeployMisconfig", "Lambda:sandbox-data-processor", "Role:LambdaExecutionRole"],
            "flaws": ["ServerlessDeployMisconfig"],
            "public_exposure": True,
            "kev_active": True
        }
    ]

    baseline_results = []
    for p in candidate_paths:
        # Formula: S_CVSS(P) = sum(10 - CVSS_base) -> Lower score = higher static priority
        resistance_score = round(sum(10.0 - STATIC_CVSS_MAPPING[flaw] for flaw in p["flaws"]), 2)
        baseline_results.append({
            "path_id": p["path_id"],
            "chain": " -> ".join(p["chain"]),
            "cvss_resistance_score": resistance_score,
            "hop_count": len(p["chain"]) - 1
        })

    # Sort ascending by resistance (highest CVSS severity first)
    baseline_results.sort(key=lambda x: x["cvss_resistance_score"])

    for rank, item in enumerate(baseline_results, start=1):
        item["baseline_a_rank"] = rank
        print(f"Rank #{rank} | {item['path_id']} | Score: {item['cvss_resistance_score']} | {item['chain']}")

    baseline_path = "data/processed/baseline_a_cvss.json"
    with open(baseline_path, "w", encoding="utf-8") as f:
        json.dump(baseline_results, f, indent=2)
    print(f"\n[+] Saved Baseline A ranking dataset to {baseline_path}")

if __name__ == "__main__":
    collect_and_score_baseline()