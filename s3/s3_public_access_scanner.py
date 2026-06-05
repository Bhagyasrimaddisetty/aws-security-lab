"""
s3/s3_public_access_scanner.py
Scans all S3 buckets for public-access misconfigurations.
Optionally auto-remediates by enabling Block Public Access.
Sends SNS alert if issues are found.
"""

import boto3
import json
import os
import sys
from typing import Optional

AUTO_REMEDIATE = False  # Set to True to auto-enable Block Public Access


def load_config():
    config_path = os.path.join(os.path.dirname(__file__), "..", "config.json")
    with open(config_path) as f:
        return json.load(f)


def check_public_access_block(s3, bucket_name: str) -> dict:
    """Check if Block Public Access is fully enabled."""
    try:
        resp = s3.get_public_access_block(Bucket=bucket_name)
        cfg = resp["PublicAccessBlockConfiguration"]
        issues = []
        for key in ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]:
            if not cfg.get(key, False):
                issues.append(f"{key} is disabled")
        return {"status": "FAIL" if issues else "PASS", "issues": issues}
    except s3.exceptions.NoSuchPublicAccessBlockConfiguration:
        return {"status": "FAIL", "issues": ["No Block Public Access configuration exists"]}
    except Exception as e:
        return {"status": "ERROR", "issues": [str(e)]}


def check_bucket_acl(s3, bucket_name: str) -> dict:
    """Check for public grants in bucket ACL."""
    try:
        acl = s3.get_bucket_acl(Bucket=bucket_name)
        public_grantees = [
            "http://acs.amazonaws.com/groups/global/AllUsers",
            "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
        ]
        issues = []
        for grant in acl.get("Grants", []):
            grantee = grant.get("Grantee", {})
            if grantee.get("URI") in public_grantees:
                perm = grant.get("Permission", "UNKNOWN")
                issues.append(f"Public ACL grant: {perm} to {grantee['URI'].split('/')[-1]}")
        return {"status": "FAIL" if issues else "PASS", "issues": issues}
    except Exception as e:
        return {"status": "ERROR", "issues": [str(e)]}


def check_bucket_policy(s3, bucket_name: str) -> dict:
    """Check if bucket policy allows public access."""
    try:
        policy_str = s3.get_bucket_policy(Bucket=bucket_name)["Policy"]
        policy = json.loads(policy_str)
        issues = []
        for stmt in policy.get("Statement", []):
            principal = stmt.get("Principal")
            effect = stmt.get("Effect", "")
            if effect == "Allow" and (principal == "*" or principal == {"AWS": "*"}):
                actions = stmt.get("Action", [])
                if isinstance(actions, str):
                    actions = [actions]
                issues.append(f"Public bucket policy allows: {', '.join(actions)}")
        return {"status": "FAIL" if issues else "PASS", "issues": issues}
    except s3.exceptions.NoSuchBucketPolicy:
        return {"status": "PASS", "issues": []}
    except Exception as e:
        return {"status": "ERROR", "issues": [str(e)]}


def remediate_bucket(s3, bucket_name: str):
    """Enable Block Public Access on a bucket."""
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    print(f"  [✓] Auto-remediation applied: Block Public Access enabled on {bucket_name}")


def send_alert(sns_client, topic_arn: str, findings: list):
    message = f"🪣 S3 Public Access Alert — {len(findings)} misconfigured bucket(s) found\n\n"
    for f in findings:
        message += f"Bucket : {f['bucket']}\n"
        for issue in f["issues"]:
            message += f"  - {issue}\n"
        message += "\n"
    sns_client.publish(
        TopicArn=topic_arn,
        Subject="[AWS Security Lab] S3 Public Access Alert",
        Message=message,
    )
    print("[!] SNS alert sent.")


def main():
    config = load_config()
    region = config["aws_region"]
    sns_topic = config.get("sns_topic_arn")

    session = boto3.Session(region_name=region)
    s3 = session.client("s3")
    sns = session.client("sns") if sns_topic else None

    print("=== S3 Public Access Misconfiguration Scanner ===\n")
    buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
    print(f"[+] Found {len(buckets)} bucket(s)\n")

    all_findings = []

    for bucket in buckets:
        print(f"Scanning: {bucket}")
        bucket_issues = []

        for check_name, check_fn in [
            ("BlockPublicAccess", check_public_access_block),
            ("BucketACL", check_bucket_acl),
            ("BucketPolicy", check_bucket_policy),
        ]:
            result = check_fn(s3, bucket)
            status_icon = "✓" if result["status"] == "PASS" else "✗"
            print(f"  [{status_icon}] {check_name}: {result['status']}")
            for issue in result["issues"]:
                print(f"      → {issue}")
                bucket_issues.append(issue)

        if bucket_issues:
            all_findings.append({"bucket": bucket, "issues": bucket_issues})
            if AUTO_REMEDIATE:
                remediate_bucket(s3, bucket)
        print()

    print(f"{'='*50}")
    if all_findings:
        print(f"[!] {len(all_findings)} misconfigured bucket(s) found.")
        if sns and sns_topic:
            send_alert(sns, sns_topic, all_findings)
    else:
        print("[✓] All buckets passed public access checks.")

    output_path = os.path.join(os.path.dirname(__file__), "..", "reports", "s3_findings.json")
    with open(output_path, "w") as f:
        json.dump(all_findings, f, indent=2)
    print(f"[+] Results saved to reports/s3_findings.json")


if __name__ == "__main__":
    main()
