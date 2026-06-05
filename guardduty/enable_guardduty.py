"""
guardduty/enable_guardduty.py
Enables GuardDuty, fetches findings, and exports a structured report.
Also audits Security Groups for open 0.0.0.0/0 ingress rules.
"""

import boto3
import json
import os
from datetime import datetime, timezone


SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    5432: "PostgreSQL",
    3306: "MySQL",
    1433: "MSSQL",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
}


def load_config():
    config_path = os.path.join(os.path.dirname(__file__), "..", "config.json")
    with open(config_path) as f:
        return json.load(f)


# ─── GuardDuty ───────────────────────────────────────────────────────────────

def enable_guardduty(gd_client) -> str:
    """Enable GuardDuty if not already enabled. Returns detector ID."""
    detectors = gd_client.list_detectors().get("DetectorIds", [])
    if detectors:
        detector_id = detectors[0]
        print(f"[~] GuardDuty already enabled. Detector ID: {detector_id}")
        return detector_id

    response = gd_client.create_detector(Enable=True, FindingPublishingFrequency="ONE_HOUR")
    detector_id = response["DetectorId"]
    print(f"[+] GuardDuty enabled. Detector ID: {detector_id}")
    return detector_id


def fetch_guardduty_findings(gd_client, detector_id: str) -> list:
    """Fetch all GuardDuty findings."""
    finding_ids = []
    paginator = gd_client.get_paginator("list_findings")
    for page in paginator.paginate(DetectorId=detector_id):
        finding_ids.extend(page.get("FindingIds", []))

    if not finding_ids:
        print("[✓] No GuardDuty findings.")
        return []

    response = gd_client.get_findings(DetectorId=detector_id, FindingIds=finding_ids[:50])
    return response.get("Findings", [])


def parse_findings(findings: list) -> list:
    """Extract key fields from raw GuardDuty findings."""
    parsed = []
    for f in findings:
        parsed.append({
            "id": f.get("Id"),
            "title": f.get("Title"),
            "type": f.get("Type"),
            "severity": f.get("Severity"),
            "region": f.get("Region"),
            "accountId": f.get("AccountId"),
            "createdAt": f.get("CreatedAt"),
            "description": f.get("Description"),
            "remediation": f.get("Service", {}).get("Action", {}),
        })
    return parsed


# ─── Security Group Audit ─────────────────────────────────────────────────────

def audit_security_groups(ec2_client) -> list:
    """Flag security groups with 0.0.0.0/0 ingress on sensitive ports."""
    findings = []
    paginator = ec2_client.get_paginator("describe_security_groups")
    for page in paginator.paginate():
        for sg in page["SecurityGroups"]:
            for rule in sg.get("IpPermissions", []):
                from_port = rule.get("FromPort", 0)
                to_port = rule.get("ToPort", 65535)
                for ip_range in rule.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        flagged_ports = [
                            p for p in SENSITIVE_PORTS
                            if from_port <= p <= to_port
                        ]
                        if flagged_ports:
                            for port in flagged_ports:
                                findings.append({
                                    "type": "OPEN_INGRESS",
                                    "sgId": sg["GroupId"],
                                    "sgName": sg.get("GroupName"),
                                    "vpcId": sg.get("VpcId"),
                                    "port": port,
                                    "service": SENSITIVE_PORTS[port],
                                    "cidr": "0.0.0.0/0",
                                    "severity": "HIGH",
                                    "recommendation": f"Restrict port {port} ({SENSITIVE_PORTS[port]}) to known CIDRs only",
                                })
    return findings


def print_sg_findings(findings: list):
    if not findings:
        print("[✓] No open-ingress security group issues found.")
        return
    print(f"[!] {len(findings)} security group issue(s) found:\n")
    for f in findings:
        print(f"  SG: {f['sgId']} ({f['sgName']}) | VPC: {f['vpcId']}")
        print(f"  Port {f['port']} ({f['service']}) open to 0.0.0.0/0")
        print(f"  → {f['recommendation']}\n")


def main():
    config = load_config()
    region = config["aws_region"]

    session = boto3.Session(region_name=region)
    gd = session.client("guardduty")
    ec2 = session.client("ec2")

    print("=== GuardDuty & Security Group Audit ===\n")

    # GuardDuty
    print("--- GuardDuty ---")
    detector_id = enable_guardduty(gd)
    raw_findings = fetch_guardduty_findings(gd, detector_id)
    gd_findings = parse_findings(raw_findings)
    print(f"[+] GuardDuty findings: {len(gd_findings)}\n")

    # Security Groups
    print("--- Security Group Audit ---")
    sg_findings = audit_security_groups(ec2)
    print_sg_findings(sg_findings)

    # Save combined report
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "region": region,
        "guardduty_findings": gd_findings,
        "security_group_findings": sg_findings,
        "summary": {
            "guardduty_count": len(gd_findings),
            "sg_issues_count": len(sg_findings),
            "total_issues": len(gd_findings) + len(sg_findings),
        }
    }

    output_path = os.path.join(os.path.dirname(__file__), "..", "reports", "guardduty_sg_report.json")
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n[+] Report saved to reports/guardduty_sg_report.json")
    print(f"    Total issues: {report['summary']['total_issues']}")


if __name__ == "__main__":
    main()
