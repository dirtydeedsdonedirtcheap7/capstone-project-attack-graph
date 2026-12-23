
import boto3
import json
from pathlib import Path

ENDPOINT = "http://localhost:4566"
REGION = "ap-southeast-5"

session = boto3.Session(
    profile_name="mock-enterprise-target",
    region_name=REGION
)

iam = session.client(
    "iam",
    endpoint_url=ENDPOINT
)

ROLE_NAME = "AttackGraphTestRole"
POLICY_NAME = "AttackGraphS3ReadOnly"

# Trust policy: allow Lambda to assume this test role.
trust_policy = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "Service": "lambda.amazonaws.com"
            },
            "Action": "sts:AssumeRole"
        }
    ]
}

# Limited read-only access to the test S3 bucket.
permissions_policy = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "s3:ListBucket",
                "s3:GetObject"
            ],
            "Resource": [
                "arn:aws:s3:::mock-target-raw",
                "arn:aws:s3:::mock-target-raw/*"
            ]
        }
    ]
}


def main():

    # Create role
    try:
        response = iam.create_role(
            RoleName=ROLE_NAME,
            AssumeRolePolicyDocument=json.dumps(trust_policy),
            Description="Controlled IAM role for AWS Cloud Attack Graph"
        )

        print("Created IAM role:", response["Role"]["Arn"])

    except iam.exceptions.EntityAlreadyExistsException:
        print("IAM role already exists.")

    # Create policy
    try:
        response = iam.create_policy(
            PolicyName=POLICY_NAME,
            PolicyDocument=json.dumps(permissions_policy),
            Description="Controlled S3 read-only test policy"
        )

        policy_arn = response["Policy"]["Arn"]

        print("Created IAM policy:", policy_arn)

    except iam.exceptions.EntityAlreadyExistsException:
        account_id = session.client(
            "sts", endpoint_url=ENDPOINT
        ).get_caller_identity()["Account"]

        policy_arn = (
            f"arn:aws:iam::{account_id}:policy/{POLICY_NAME}"
        )

        print("IAM policy already exists.")

    # Attach policy to role
    iam.attach_role_policy(
        RoleName=ROLE_NAME,
        PolicyArn=policy_arn
    )

    print("Attached policy to role.")

    print("\nIAM setup completed.")


if __name__ == "__main__":
    main()
