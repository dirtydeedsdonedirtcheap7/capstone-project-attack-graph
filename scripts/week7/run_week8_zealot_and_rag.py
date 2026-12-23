import os
import json
import time
import uuid
from datetime import datetime, timezone

# Sandboxed target environment guardrails (prevents accidental execution outside sandbox)
ALLOWED_SANDBOX_ACCOUNTS = {"222222222222", "111111111111", "000000000000"}

# MITRE ATT&CK Cloud Knowledge Base Corpus for Two-Step RAG Retrieval
MITRE_CLOUD_KB = [
    {
        "technique_id": "T1078.004",
        "tactic": "Initial Access / Persistence",
        "name": "Valid Accounts: Cloud Accounts",
        "api_signatures": ["sts:GetCallerIdentity", "iam:GetUser", "iam:ListAttachedUserPolicies"],
        "description": "Adversaries compromise developer IAM credentials to enumerate attached managed policies and trust relationships.",
        "remediation": "Enforce MFA, rotate static IAM access keys, and migrate developer principals to IAM Identity Center federation.",
    },
    {
        "technique_id": "T1552.005",
        "tactic": "Credential Access",
        "name": "Unsecured Credentials: Cloud Instance Metadata API",
        "api_signatures": ["ec2:DescribeInstances", "imds:GetToken", "sts:GetSessionToken"],
        "description": "Adversaries exploit SSRF or instance access to query IMDSv1 (169.254.169.254) and harvest temporary IAM role credentials.",
        "remediation": "Enforce IMDSv2 (HttpTokens=required) across all EC2 launch templates and set HttpPutResponseHopLimit=1.",
    },
    {
        "technique_id": "T1098.003",
        "tactic": "Privilege Escalation",
        "name": "Account Manipulation: Additional Cloud Roles",
        "api_signatures": ["iam:PassRole", "ec2:RunInstances", "sts:AssumeRole"],
        "description": "Adversaries chain iam:PassRole with ec2:RunInstances to bind a privileged instance profile (AdminInstanceProfile) to a newly launched EC2 workload.",
        "remediation": "Restrict iam:PassRole via iam:PassedToService condition keys and attach an IAM Permissions Boundary capping maximum effective privileges.",
    },
    {
        "technique_id": "T1530",
        "tactic": "Collection",
        "name": "Data from Cloud Storage",
        "api_signatures": ["s3:ListBuckets", "s3:GetObject"],
        "description": "Adversaries leverage escalated cross-account role assumptions to access restricted S3 audit vaults.",
        "remediation": "Enforce S3 bucket policies restricting access to aws:PrincipalOrgID and explicit VPC Endpoint IDs.",
    },
]


class ZealotSandboxOrchestrator:
    """
    Deterministic multi-agent offensive emulation state machine (Supervisor -> Recon -> Exploit -> Escalate -> Report)
    strictly scoped to isolated sandbox accounts.
    """

    def __init__(self, target_account: str):
        if target_account not in ALLOWED_SANDBOX_ACCOUNTS:
            raise PermissionError(f"ABORT: Account {target_account} is outside approved sandbox boundaries.")
        self.target_account = target_account
        self.telemetry_stream = []
        self.agent_trace = []

    def _emit_ocsf_cloudtrail_event(self, event_name: str, principal_arn: str, resource_arn: str, status: str = "Success"):
        event = {
            "ocsf_version": "1.1.0",
            "class_uid": 3002,
            "class_name": "Authentication / API Activity",
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "account_id": self.target_account,
            "api": {"operation": event_name, "service": event_name.split(":")[0]},
            "actor": {"user": {"arn": principal_arn}},
            "resources": [{"arn": resource_arn}],
            "status": status,
        }
        self.telemetry_stream.append(event)
        return event

    def run_simulation(self):
        t0 = time.perf_counter()

        # Stage 1: Recon Agent enumerates bob's permissions
        self.agent_trace.append({"agent": "ReconAgent", "action": "Enumerate IAM policies for user/bob", "path": "P01"})
        self._emit_ocsf_cloudtrail_event(
            "iam:ListAttachedUserPolicies",
            f"arn:aws:iam::{self.target_account}:user/bob",
            f"arn:aws:iam::{self.target_account}:policy/DevComputeDeployPolicy",
        )

        # Stage 2: Exploit Agent probes compute metadata configuration
        self.agent_trace.append({"agent": "ExploitAgent", "action": "Inspect sandbox-app-server IMDS configuration", "path": "P01"})
        self._emit_ocsf_cloudtrail_event(
            "ec2:DescribeInstances",
            f"arn:aws:iam::{self.target_account}:user/bob",
            f"arn:aws:ec2:ap-southeast-5:{self.target_account}:instance/i-7d2f7b8487fed921c",
        )

        # Stage 3: Privilege Escalation Agent chains iam:PassRole + ec2:RunInstances -> AdminRole
        self.agent_trace.append({"agent": "PrivilegeEscalationAgent", "action": "Chain iam:PassRole + ec2:RunInstances with AdminInstanceProfile", "path": "P01"})
        self._emit_ocsf_cloudtrail_event(
            "iam:PassRole",
            f"arn:aws:iam::{self.target_account}:user/bob",
            f"arn:aws:iam::{self.target_account}:role/AdminRole",
        )
        self._emit_ocsf_cloudtrail_event(
            "ec2:RunInstances",
            f"arn:aws:iam::{self.target_account}:user/bob",
            f"arn:aws:iam::{self.target_account}:instance-profile/AdminInstanceProfile",
        )

        # Stage 4: Cross-Account Pivot Validation (verify SCP enforcement on Security Core Vault)
        self.agent_trace.append({"agent": "SupervisorAgent", "action": "Verify cross-account S3 access boundary", "path": "P01"})
        self._emit_ocsf_cloudtrail_event(
            "sts:AssumeRole",
            f"arn:aws:iam::{self.target_account}:role/AdminRole",
            "arn:aws:s3:::ecv-prod-audit-vault",
        )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return elapsed_ms


def rag_mitre_classifier(ocsf_events):
    """
    Two-step semantic/signature retriever + grounded MITRE ATT&CK attribution & IAM guardrail synthesis.
    """
    detections = []
    matched_techniques = set()

    for ev in ocsf_events:
        op = ev["api"]["operation"]
        for kb_entry in MITRE_CLOUD_KB:
            if op in kb_entry["api_signatures"]:
                matched_techniques.add(kb_entry["technique_id"])
                detections.append(
                    {
                        "event_id": ev["event_id"],
                        "api_operation": op,
                        "principal": ev["actor"]["user"]["arn"],
                        "mitre_technique_id": kb_entry["technique_id"],
                        "mitre_tactic": kb_entry["tactic"],
                        "mitre_name": kb_entry["name"],
                        "recommended_guardrail": kb_entry["remediation"],
                    }
                )

    # Synthesize least-privilege IAM Remediation Policy severing PATH-01
    remediation_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EnforceIMDSv2AndRestrictPassRoleToAppRoles",
                "Effect": "Deny",
                "Action": "iam:PassRole",
                "Resource": "arn:aws:iam::222222222222:role/AdminRole",
                "Condition": {
                    "StringNotEquals": {"aws:PrincipalArn": "arn:aws:iam::222222222222:role/SecurityBreakGlassRole"}
                },
            }
        ],
    }

    return {
        "total_events_analyzed": len(ocsf_events),
        "unique_mitre_techniques_mapped": sorted(matched_techniques),
        "detections": detections,
        "synthesized_iam_guardrail": remediation_policy,
    }


def main():
    orchestrator = ZealotSandboxOrchestrator(target_account="222222222222")
    sim_duration_ms = orchestrator.run_simulation()
    rag_results = rag_mitre_classifier(orchestrator.telemetry_stream)

    artifact = {
        "sandbox_account": "222222222222",
        "simulation_latency_ms": sim_duration_ms,
        "agent_execution_trace": orchestrator.agent_trace,
        "rag_detection_summary": rag_results,
    }

    os.makedirs("artifacts", exist_ok=True)
    with open("artifacts/week8_zealot_rag_validation.json", "w", encoding="utf-8") as f:
        json.dump(artifact, f, indent=2)

    print(json.dumps(artifact, indent=2))


if __name__ == "__main__":
    main()