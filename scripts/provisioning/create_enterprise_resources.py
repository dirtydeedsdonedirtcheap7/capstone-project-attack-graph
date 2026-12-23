import json
import boto3
from botocore.exceptions import ClientError

# Connect to LocalStack using your mock-enterprise-target profile
session = boto3.Session(profile_name="mock-enterprise-target")
iam = session.client("iam", endpoint_url="http://localhost:4566")

ACCOUNT_ID = "222222222222"

# Standard Trust Policies
EC2_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"
    }]
})

LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"
    }]
})

INTERNAL_USER_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
        "Action": "sts:AssumeRole"
    }]
})

CROSS_ACCOUNT_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::111111111111:root"},
        "Action": "sts:AssumeRole"
    }]
})

# 8 Customer-Managed Policies (Mix of Least-Privilege and Escalation Vectors)
POLICIES = {
    "DevS3ReadPolicy": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"}]
    },
    "SecurityAuditReadOnly": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["iam:Get*", "iam:List*", "ec2:Describe*", "s3:GetBucketPolicy"], "Resource": "*"}]
    },
    "OpsEC2Management": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["ec2:DescribeInstances", "ec2:StartInstances", "ec2:StopInstances"], "Resource": "*"}]
    },
    # Escalation Vector 1: PassRole + RunInstances (EC2 Metadata Credential Theft)
    "DevComputeDeployPolicy": {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateKeyPair"], "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": f"arn:aws:iam::{ACCOUNT_ID}:role/AdminRole"}
        ]
    },
    # Escalation Vector 2: CreatePolicyVersion (Self-Escalation via Policy Rollback/Overwrite)
    "PolicyEditorMisconfig": {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], "Resource": f"arn:aws:iam::{ACCOUNT_ID}:policy/*"}
        ]
    },
    # Escalation Vector 3: PutRolePolicy + AssumeRole (Transitive Role Escalation)
    "RoleInlineAdminEscalation": {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": f"arn:aws:iam::{ACCOUNT_ID}:role/BackupRole"},
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{ACCOUNT_ID}:role/BackupRole"}
        ]
    },
    # Escalation Vector 4: PassRole + Lambda Create/Invoke
    "ServerlessDeployMisconfig": {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": f"arn:aws:iam::{ACCOUNT_ID}:role/LambdaExecutionRole"}
        ]
    },
    "FullAdminPolicy": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    }
}

USERS = ["alice", "bob", "charlie", "david", "emily"]
GROUPS = ["Developers", "SecurityAuditors", "Operations"]
ROLES = {
    "DeveloperRole": INTERNAL_USER_TRUST,
    "ReadOnlyRole": INTERNAL_USER_TRUST,
    "AdminRole": EC2_TRUST,
    "LambdaExecutionRole": LAMBDA_TRUST,
    "CrossAccountRole": CROSS_ACCOUNT_TRUST,
    "BackupRole": INTERNAL_USER_TRUST,
}

def provision_iam():
    print("--- Provisioning IAM Policies ---")
    policy_arns = {}
    for name, doc in POLICIES.items():
        arn = f"arn:aws:iam::{ACCOUNT_ID}:policy/{name}"
        policy_arns[name] = arn
        try:
            iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(doc))
            print(f"[+] Created policy: {name}")
        except ClientError as e:
            if e.response["Error"]["Code"] == "EntityAlreadyExists":
                print(f"[=] Policy already exists: {name}")
            else:
                raise

    print("\n--- Provisioning IAM Groups ---")
    for group in GROUPS:
        try:
            iam.create_group(GroupName=group)
            print(f"[+] Created group: {group}")
        except ClientError as e:
            if e.response["Error"]["Code"] == "EntityAlreadyExists":
                print(f"[=] Group already exists: {group}")
            else:
                raise

    print("\n--- Provisioning IAM Users ---")
    for user in USERS:
        try:
            iam.create_user(UserName=user, Tags=[{"Key": "Environment", "Value": "Sandbox"}])
            print(f"[+] Created user: {user}")
        except ClientError as e:
            if e.response["Error"]["Code"] == "EntityAlreadyExists":
                print(f"[=] User already exists: {user}")
            else:
                raise

    print("\n--- Provisioning IAM Roles ---")
    for role, trust in ROLES.items():
        try:
            iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust, Tags=[{"Key": "Environment", "Value": "Sandbox"}])
            print(f"[+] Created role: {role}")
        except ClientError as e:
            if e.response["Error"]["Code"] == "EntityAlreadyExists":
                print(f"[=] Role already exists: {role}")
            else:
                raise

    print("\n--- Attaching Policies & Configuring Group Memberships ---")
    # Group memberships
    memberships = {
        "Developers": ["alice", "bob"],
        "SecurityAuditors": ["charlie"],
        "Operations": ["david", "emily"]
    }
    for group, members in memberships.items():
        for user in members:
            iam.add_user_to_group(GroupName=group, UserName=user)
            print(f"[*] Added {user} -> {group}")

    # Group Policy Attachments
    iam.attach_group_policy(GroupName="Developers", PolicyArn=policy_arns["DevS3ReadPolicy"])
    iam.attach_group_policy(GroupName="SecurityAuditors", PolicyArn=policy_arns["SecurityAuditReadOnly"])
    iam.attach_group_policy(GroupName="Operations", PolicyArn=policy_arns["OpsEC2Management"])

    # Direct User Policy Attachments (Controlled Escalation Entry Points)
    iam.attach_user_policy(UserName="bob", PolicyArn=policy_arns["DevComputeDeployPolicy"])       # Path: bob -> PassRole/EC2 -> AdminRole
    iam.attach_user_policy(UserName="david", PolicyArn=policy_arns["PolicyEditorMisconfig"])    # Path: david -> CreatePolicyVersion -> Admin
    iam.attach_user_policy(UserName="emily", PolicyArn=policy_arns["RoleInlineAdminEscalation"]) # Path: emily -> PutRolePolicy -> BackupRole

    # Role Policy Attachments
    iam.attach_role_policy(RoleName="DeveloperRole", PolicyArn=policy_arns["ServerlessDeployMisconfig"])
    iam.attach_role_policy(RoleName="ReadOnlyRole", PolicyArn=policy_arns["SecurityAuditReadOnly"])
    iam.attach_role_policy(RoleName="AdminRole", PolicyArn=policy_arns["FullAdminPolicy"])
    iam.attach_role_policy(RoleName="LambdaExecutionRole", PolicyArn=policy_arns["FullAdminPolicy"])
    iam.attach_role_policy(RoleName="CrossAccountRole", PolicyArn=policy_arns["SecurityAuditReadOnly"])
    iam.attach_role_policy(RoleName="BackupRole", PolicyArn=policy_arns["DevS3ReadPolicy"])

    print("\n[SUCCESS] Enterprise IAM provisioning complete.")

if __name__ == "__main__":
    provision_iam()