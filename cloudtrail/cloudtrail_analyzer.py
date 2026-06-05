"""
cloudtrail/cloudtrail_analyzer.py
Parses CloudTrail logs from S3 and flags suspicious/high-risk API calls.
Sends SNS alert if any are found.
"""

import boto3
import json
import gzip
import io
import os
from datetime import datetime, timezone, timedelta

# High-risk API calls to flag
SUSPICIOUS_EVENTS = {
    "DeleteTrail": "CloudTrail trail deletion attempted",
    "StopLogging": "CloudTrail logging stopped",
    "PutBucketPolicy": "S3 bucket policy modified",
    "PutBucketAcl": "S3 bucket ACL modified",
    "DeleteBucketPolicy": "S3 bucket policy deleted",
    "CreateUser": "New IAM user created",
    "AttachUserPolicy": "Policy attached to IAM user",
    "CreateAccessKey": "New IAM access key created",
    "AuthorizeSecurityGroupIngress": "Security group ingress rule added",
    "DeleteFlowLogs": "VPC Flow Logs deleted",
    "DisableKey": "KMS key disabled",
    "ScheduleKeyDeletion": "KMS key deletion scheduled",
    "ConsoleLoginFailure": "Console login failure detected",
}

def load_config():
    config_path = os.path.join(os.path.dirname(__file__), "..", "config.json")
    with open(config_path) as f:
        return json.load(f)

def fetch_recent_logs(s3_client, bucket: str, account_id: str, region: str, hours: int = 24):
    """Fetch CloudTrail log keys from the last N hours."""
    prefix_base = f"AWSLogs/{account_id}/CloudTrail/{region}/"
    now = datetime.now(timezone.utc)
    keys = []

    for delta in range(hours // 24 + 1):
        day = now - timedelta(days=delta)
        prefix = prefix_base + day.strftime("%Y/%m/%d/")
        paginator = s3_client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                keys.append(obj["Key"])
    return keys

def parse_log(s3_client, bucket: str, key: str):
    """Download and parse a single CloudTrail log file (gzipped JSON)."""
    obj = s3_client.get_object(Bucket=bucket, Key=key)
    compressed = obj["Body"].read()
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as gz:
        log_data = json.loads(gz.read())
    return log_data.get("Records", [])

def analyze(records: list):
    """Return a list of flagged events."""
    findings = []
    for record in records:
        event_name = record.get("eventName", "")
        if event_name in SUSPICIOUS_EVENTS:
            findings.append({
                "eventName": event_name,
                "description": SUSPICIOUS_EVENTS[event_name],
                "userIdentity": record.get("userIdentity", {}).get("arn", "unknown"),
                "sourceIPAddress": record.get("sourceIPAddress", "unknown"),
                "eventTime": record.get("eventTime", "unknown"),
                "awsRegion": record.get("awsRegion", "unknown"),
            })
    return findings

def send_alert(sns_client, topic_arn: str, findings: list):
    message = f"⚠️  CloudTrail Security Alert — {len(findings)} suspicious event(s) detected\n\n"
    for f in findings:
        message += (
            f"Event   : {f['eventName']}\n"
            f"Reason  : {f['description']}\n"
            f"User    : {f['userIdentity']}\n"
            f"Source  : {f['sourceIPAddress']}\n"
            f"Time    : {f['eventTime']}\n"
            f"Region  : {f['awsRegion']}\n"
            f"{'-'*50}\n"
        )
    sns_client.publish(
        TopicArn=topic_arn,
        Subject="[AWS Security Lab] CloudTrail Alert",
        Message=message,
    )
    print("[!] SNS alert sent.")

def main():
    config = load_config()
    region = config["aws_region"]
    account_id = config["account_id"]
    bucket = config["cloudtrail_bucket"]
    sns_topic = config.get("sns_topic_arn")

    session = boto3.Session(region_name=region)
    s3 = session.client("s3")
    sns = session.client("sns")

    print("=== CloudTrail Log Analyzer ===\n")
    keys = fetch_recent_logs(s3, bucket, account_id, region, hours=24)
    print(f"[+] Found {len(keys)} log file(s) in the last 24 hours")

    all_findings = []
    for key in keys:
        records = parse_log(s3, bucket, key)
        findings = analyze(records)
        all_findings.extend(findings)

    if all_findings:
        print(f"\n[!] {len(all_findings)} suspicious event(s) detected:\n")
        for f in all_findings:
            print(f"  [{f['eventTime']}] {f['eventName']} — {f['userIdentity']} from {f['sourceIPAddress']}")
        if sns_topic:
            send_alert(sns, sns_topic, all_findings)
    else:
        print("[✓] No suspicious events found in the analyzed logs.")

    # Save findings to file
    output_path = os.path.join(os.path.dirname(__file__), "..", "reports", "cloudtrail_findings.json")
    with open(output_path, "w") as f:
        json.dump(all_findings, f, indent=2)
    print(f"\n[+] Findings saved to reports/cloudtrail_findings.json")

if __name__ == "__main__":
    main()
