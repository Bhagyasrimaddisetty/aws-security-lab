# AWS Cloud Security Hardening Lab

![AWS](https://img.shields.io/badge/AWS-Security-orange?logo=amazonaws)
![Python](https://img.shields.io/badge/Python-boto3-blue?logo=python)
![CloudTrail](https://img.shields.io/badge/CloudTrail-Enabled-green)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

A hands-on AWS security hardening lab demonstrating IAM least-privilege design, CloudTrail audit logging, S3 misconfiguration detection, Secrets Manager credential rotation, VPC/Security Group hardening, and GuardDuty threat detection — all automated via Python (boto3).

---

## 📁 Project Structure

```
aws-security-lab/
├── iam/                        # IAM least-privilege policies & role setup
├── cloudtrail/                 # CloudTrail setup & log analysis scripts
├── s3/                         # S3 public-access scanner & auto-remediation
├── secrets-manager/            # Secrets Manager setup & rotation config
├── spring-boot-integration/    # Spring Boot SDK integration (no hardcoded creds)
├── guardduty/                  # GuardDuty enablement & findings parser
├── reports/                    # Remediation report template & sample output
└── README.md
```

---

## 🔐 Features

### 1. IAM Least-Privilege Policies
- Defined 3 scoped IAM roles: `ReadOnlyAnalyst`, `S3DataEngineer`, `SecretsAccessRole`
- Each role has a deny-all default with explicit allow only on required actions
- Scripts to attach/detach policies and simulate access via IAM Policy Simulator

### 2. CloudTrail Audit Logging
- Multi-region trail enabled with S3 log delivery and SNS alerting
- Python script to parse CloudTrail logs and flag suspicious API calls (e.g., `DeleteTrail`, `PutBucketPolicy`)

### 3. S3 Public Access Misconfiguration Detection
- Scans all buckets for public ACLs, bucket policies, and missing block-public-access settings
- Sends SNS alert on detection; optionally auto-remediates by enabling block-public-access

### 4. AWS Secrets Manager
- Stores and rotates DB credentials using Secrets Manager
- Spring Boot integration replaces hardcoded `application.properties` env vars with SDK calls
- Eliminates credential exposure at the application layer

### 5. VPC, Security Groups & GuardDuty
- Security Group audit: flags `0.0.0.0/0` ingress rules on sensitive ports (22, 3389, 5432)
- VPC NACL review script
- GuardDuty enabled via boto3; findings parsed and exported to structured JSON report

---

## ⚙️ Setup

### Prerequisites
- Python 3.8+
- AWS CLI configured (`aws configure`)
- boto3: `pip install boto3`
- An AWS account with IAM permissions to create roles, trails, and enable GuardDuty

### Install dependencies
```bash
pip install -r requirements.txt
```

### Configure
Copy and edit the config file:
```bash
cp config.example.json config.json
# Edit config.json with your account ID, region, SNS topic ARN, etc.
```

---

## 🚀 Usage

```bash
# Scan S3 buckets for public access issues
python s3/s3_public_access_scanner.py

# Analyze CloudTrail logs for suspicious activity
python cloudtrail/cloudtrail_analyzer.py

# Audit Security Groups for open ingress rules
python guardduty/sg_audit.py

# Set up Secrets Manager secret and rotation
python secrets-manager/setup_secret.py

# Enable GuardDuty and export findings
python guardduty/enable_guardduty.py
```

---

## 📋 Remediation Report

A structured remediation report documenting each finding and fix is in [`reports/remediation_report.md`](reports/remediation_report.md).

---

## 🛡️ Security Note

No credentials are hardcoded in this project. All AWS access uses:
- Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`)
- IAM roles (recommended for EC2/Lambda)
- AWS Secrets Manager (for application-layer credentials)

---

## 📄 License

MIT License — see [LICENSE](LICENSE)
