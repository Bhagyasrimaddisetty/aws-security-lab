"""
cloudtrail/setup_cloudtrail.py
Enables a multi-region CloudTrail with S3 log delivery and SNS alerting.
"""

import boto3
import json
import sys

def load_config():
    import os
    config_path = os.path.join(os.path.dirname(__file__), "..", "config.json")
    with open(config_path) as f:
        return json.load(f)

def create_trail(ct_client, s3_client, config):
    trail_name = config["cloudtrail_name"]
    bucket = config["cloudtrail_bucket"]
    region = config["aws_region"]
    account_id = config["account_id"]

    # Create S3 bucket for logs if it doesn't exist
    try:
        if region == "us-east-1":
            s3_client.create_bucket(Bucket=bucket)
        else:
            s3_client.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={"LocationConstraint": region}
            )
        print(f"[+] Created S3 bucket: {bucket}")
    except s3_client.exceptions.BucketAlreadyOwnedByYou:
        print(f"[~] S3 bucket already exists: {bucket}")

    # Attach bucket policy to allow CloudTrail writes
    bucket_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AWSCloudTrailAclCheck",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{bucket}"
            },
            {
                "Sid": "AWSCloudTrailWrite",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{account_id}/*",
                "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}
            }
        ]
    }
    s3_client.put_bucket_policy(Bucket=bucket, Policy=json.dumps(bucket_policy))
    print(f"[+] Bucket policy applied to {bucket}")

    # Create trail
    try:
        trail = ct_client.create_trail(
            Name=trail_name,
            S3BucketName=bucket,
            IncludeGlobalServiceEvents=True,
            IsMultiRegionTrail=True,
            EnableLogFileValidation=True,
            SnsTopicName=config.get("sns_topic_arn", "").split(":")[-1] or None,
        )
        print(f"[+] Trail created: {trail['TrailARN']}")
    except ct_client.exceptions.TrailAlreadyExistsException:
        print(f"[~] Trail already exists: {trail_name}")

    # Start logging
    ct_client.start_logging(Name=trail_name)
    print(f"[+] Logging started for trail: {trail_name}")

def main():
    config = load_config()
    session = boto3.Session(region_name=config["aws_region"])
    ct_client = session.client("cloudtrail")
    s3_client = session.client("s3")

    print("=== Enabling CloudTrail Audit Logging ===\n")
    create_trail(ct_client, s3_client, config)
    print("\n=== Done ===")

if __name__ == "__main__":
    main()
