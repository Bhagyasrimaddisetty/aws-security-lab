"""
secrets-manager/setup_secret.py
Creates a DB credentials secret in AWS Secrets Manager
and configures automatic rotation.
"""

import boto3
import json
import os
from botocore.exceptions import ClientError


def load_config():
    config_path = os.path.join(os.path.dirname(__file__), "..", "config.json")
    with open(config_path) as f:
        return json.load(f)


def create_or_update_secret(sm_client, secret_name: str, secret_value: dict) -> str:
    """Create a new secret or update if it already exists."""
    secret_string = json.dumps(secret_value)
    try:
        response = sm_client.create_secret(
            Name=secret_name,
            Description="DB credentials for Spring Boot application — managed by aws-security-lab",
            SecretString=secret_string,
            Tags=[
                {"Key": "Project", "Value": "aws-security-lab"},
                {"Key": "ManagedBy", "Value": "boto3"},
            ],
        )
        arn = response["ARN"]
        print(f"[+] Secret created: {secret_name}")
        print(f"    ARN: {arn}")
        return arn
    except sm_client.exceptions.ResourceExistsException:
        response = sm_client.put_secret_value(
            SecretId=secret_name,
            SecretString=secret_string,
        )
        arn = response["ARN"]
        print(f"[~] Secret already exists — value updated: {secret_name}")
        return arn


def enable_rotation(sm_client, secret_name: str, lambda_arn: str, rotation_days: int = 30):
    """Enable automatic rotation for the secret."""
    if not lambda_arn:
        print("[!] No rotation Lambda ARN provided — skipping rotation setup.")
        return
    try:
        sm_client.rotate_secret(
            SecretId=secret_name,
            RotationLambdaARN=lambda_arn,
            RotationRules={"AutomaticallyAfterDays": rotation_days},
        )
        print(f"[+] Automatic rotation enabled every {rotation_days} days via Lambda: {lambda_arn}")
    except ClientError as e:
        print(f"[!] Could not enable rotation: {e.response['Error']['Message']}")


def retrieve_secret(sm_client, secret_name: str) -> dict:
    """Retrieve and return secret value (demonstrates SDK usage)."""
    response = sm_client.get_secret_value(SecretId=secret_name)
    return json.loads(response["SecretString"])


def main():
    config = load_config()
    region = config["aws_region"]
    secret_name = config["secrets"]["db_secret_name"]
    rotation_lambda = config["secrets"].get("rotation_lambda_arn", "")

    session = boto3.Session(region_name=region)
    sm = session.client("secretsmanager")

    print("=== AWS Secrets Manager Setup ===\n")

    # Example DB credentials (in real usage, pass these securely)
    db_credentials = {
        "username": "app_user",
        "password": "Secure!Passw0rd-ChangeMe",
        "host": "mydb.cluster-xyz.us-east-1.rds.amazonaws.com",
        "port": 5432,
        "dbname": "appdb",
        "engine": "postgres",
    }

    secret_arn = create_or_update_secret(sm, secret_name, db_credentials)
    enable_rotation(sm, secret_name, rotation_lambda)

    # Demonstrate retrieval
    print("\n[+] Verifying secret retrieval...")
    retrieved = retrieve_secret(sm, secret_name)
    print(f"    Host     : {retrieved['host']}")
    print(f"    Database : {retrieved['dbname']}")
    print(f"    Username : {retrieved['username']}")
    print(f"    Password : {'*' * len(retrieved['password'])}")

    print("\n=== Done ===")
    print(f"\nSpring Boot integration: see spring-boot-integration/SecretsManagerConfig.java")


if __name__ == "__main__":
    main()
