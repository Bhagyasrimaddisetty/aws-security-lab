"""
iam/setup_iam_roles.py
Creates 3 least-privilege IAM roles and attaches their policies.
"""

import boto3
import json
import os

iam = boto3.client("iam")

ROLES = [
    {
        "name": "ReadOnlyAnalyst",
        "description": "Read-only access to AWS resources for security analysts",
        "service": "ec2.amazonaws.com",
        "policy_key": "ReadOnlyAnalystPolicy",
    },
    {
        "name": "S3DataEngineer",
        "description": "Scoped S3 access for data engineering pipelines",
        "service": "lambda.amazonaws.com",
        "policy_key": "S3DataEngineerPolicy",
    },
    {
        "name": "SecretsAccessRole",
        "description": "Allows applications to retrieve secrets from Secrets Manager",
        "service": "ec2.amazonaws.com",
        "policy_key": "SecretsAccessRolePolicy",
    },
]

def load_policies():
    policy_file = os.path.join(os.path.dirname(__file__), "policies.json")
    with open(policy_file) as f:
        return json.load(f)

def create_trust_policy(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": service},
            "Action": "sts:AssumeRole"
        }]
    })

def create_role(role_def: dict, policies: dict):
    role_name = role_def["name"]
    try:
        response = iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=create_trust_policy(role_def["service"]),
            Description=role_def["description"],
            Tags=[{"Key": "Project", "Value": "aws-security-lab"}]
        )
        print(f"[+] Created role: {role_name}")

        policy_doc = json.dumps(policies[role_def["policy_key"]])
        policy_name = role_def["policy_key"]

        iam.put_role_policy(
            RoleName=role_name,
            PolicyName=policy_name,
            PolicyDocument=policy_doc
        )
        print(f"    Attached inline policy: {policy_name}")
        return response["Role"]["Arn"]

    except iam.exceptions.EntityAlreadyExistsException:
        print(f"[~] Role already exists: {role_name} — skipping")
        role = iam.get_role(RoleName=role_name)
        return role["Role"]["Arn"]

def main():
    print("=== Setting up IAM Least-Privilege Roles ===\n")
    policies = load_policies()
    for role_def in ROLES:
        arn = create_role(role_def, policies)
        print(f"    ARN: {arn}\n")
    print("=== Done ===")

if __name__ == "__main__":
    main()
