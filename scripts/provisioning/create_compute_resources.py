import io
import zipfile
import boto3
from botocore.exceptions import ClientError

session = boto3.Session(profile_name="mock-enterprise-target")
iam = session.client("iam", endpoint_url="http://localhost:4566")
ec2 = session.client("ec2", endpoint_url="http://localhost:4566")
lam = session.client("lambda", endpoint_url="http://localhost:4566")

ACCOUNT_ID = "222222222222"

def build_dummy_lambda_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        code = (
            "def handler(event, context):\n"
            "    return {'statusCode': 200, 'body': 'Sandbox telemetry worker active'}\n"
        )
        zf.writestr("lambda_function.py", code)
    buf.seek(0)
    return buf.read()

def get_valid_localstack_ami():
    images = ec2.describe_images().get("Images", [])
    if images:
        return images[0]["ImageId"]
    # Register a fallback mock AMI if the LocalStack registry is empty
    resp = ec2.register_image(
        Name="sandbox-amazon-linux-2023",
        Architecture="x86_64",
        RootDeviceName="/dev/xvda"
    )
    return resp["ImageId"]

def provision_compute():
    print("--- 1. Provisioning EC2 Instance Profile ---")
    profile_name = "AdminInstanceProfile"
    try:
        iam.create_instance_profile(InstanceProfileName=profile_name)
        print(f"[+] Created instance profile: {profile_name}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "EntityAlreadyExists":
            print(f"[=] Instance profile already exists: {profile_name}")
        else:
            raise

    try:
        iam.add_role_to_instance_profile(
            InstanceProfileName=profile_name,
            RoleName="AdminRole"
        )
        print(f"[*] Bound AdminRole -> {profile_name}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "LimitExceeded":
            print(f"[=] AdminRole already bound to {profile_name}")
        else:
            raise

    print("\n--- 2. Provisioning EC2 Compute Instance ---")
    existing = ec2.describe_instances(
        Filters=[
            {"Name": "tag:Name", "Values": ["sandbox-app-server"]},
            {"Name": "instance-state-name", "Values": ["pending", "running"]}
        ]
    )
    if existing["Reservations"]:
        instance_id = existing["Reservations"][0]["Instances"][0]["InstanceId"]
        print(f"[=] EC2 instance already running: {instance_id}")
    else:
        ami_id = get_valid_localstack_ami()
        print(f"[*] Resolved valid LocalStack AMI: {ami_id}")
        resp = ec2.run_instances(
            ImageId=ami_id,
            InstanceType="t3.micro",
            MinCount=1,
            MaxCount=1,
            IamInstanceProfile={"Name": profile_name},
            TagSpecifications=[{
                "ResourceType": "instance",
                "Tags": [
                    {"Key": "Name", "Value": "sandbox-app-server"},
                    {"Key": "Environment", "Value": "Sandbox"},
                    {"Key": "Criticality", "Value": "High"}
                ]
            }]
        )
        instance_id = resp["Instances"][0]["InstanceId"]
        print(f"[+] Launched EC2 instance: {instance_id} (Attached: {profile_name})")

    print("\n--- 3. Provisioning AWS Lambda Function ---")
    func_name = "sandbox-data-processor"
    exec_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/LambdaExecutionRole"
    try:
        lam.create_function(
            FunctionName=func_name,
            Runtime="python3.11",
            Role=exec_role_arn,
            Handler="lambda_function.handler",
            Code={"ZipFile": build_dummy_lambda_zip()},
            Tags={"Environment": "Sandbox", "Criticality": "Critical"}
        )
        print(f"[+] Created Lambda function: {func_name} (Role: LambdaExecutionRole)")
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceConflictException":
            print(f"[=] Lambda function already exists: {func_name}")
        else:
            raise

    print("\n[SUCCESS] Compute and Serverless attack surface provisioning complete.")

if __name__ == "__main__":
    provision_compute()