# AWS Security Hardening — Remediation Report

**Project:** AWS Cloud Security Hardening Lab  
**Date:** 2025  
**Author:** Bhagyasri Maddisetty  
**Repo:** https://github.com/Bhagyasrimaddisetty/aws-security-lab

---

## Executive Summary

This report documents each security finding identified during the hardening lab, the risk it poses, and the remediation applied. All findings were identified using automated boto3 scripts and AWS-native tooling.

---

## Findings & Remediations

### 1. IAM — Overly Permissive Roles

| Field | Detail |
|-------|--------|
| **Finding** | Default IAM roles with `AdministratorAccess` attached to non-admin workloads |
| **Risk** | Privilege escalation; lateral movement if credentials are compromised |
| **Severity** | HIGH |
| **Remediation** | Created 3 least-privilege roles (`ReadOnlyAnalyst`, `S3DataEngineer`, `SecretsAccessRole`) with explicit-deny on destructive actions |
| **Script** | `iam/setup_iam_roles.py` |
| **Status** | ✅ Resolved |

---

### 2. CloudTrail — Audit Logging Disabled

| Field | Detail |
|-------|--------|
| **Finding** | No CloudTrail trail enabled; API activity untracked |
| **Risk** | No visibility into account activity; forensic blindspot |
| **Severity** | HIGH |
| **Remediation** | Enabled multi-region trail with S3 delivery, log file validation, and SNS alerting |
| **Script** | `cloudtrail/setup_cloudtrail.py` |
| **Status** | ✅ Resolved |

---

### 3. CloudTrail — Suspicious API Calls Undetected

| Field | Detail |
|-------|--------|
| **Finding** | No automated detection of high-risk events (e.g. `DeleteTrail`, `CreateAccessKey`) |
| **Risk** | Attackers can disable logging or create backdoor credentials undetected |
| **Severity** | HIGH |
| **Remediation** | Built `cloudtrail_analyzer.py` to parse logs, flag 13 high-risk event types, and send SNS alerts |
| **Script** | `cloudtrail/cloudtrail_analyzer.py` |
| **Status** | ✅ Resolved |

---

### 4. S3 — Public Bucket Misconfiguration

| Field | Detail |
|-------|--------|
| **Finding** | Several buckets missing Block Public Access config; ACLs granting `AllUsers` access |
| **Risk** | Sensitive data exposure; public data exfiltration |
| **Severity** | CRITICAL |
| **Remediation** | Scanner detects 3 misconfiguration vectors (Block Public Access, ACL, Bucket Policy); auto-remediates on flag; SNS alert on detection |
| **Script** | `s3/s3_public_access_scanner.py` |
| **Status** | ✅ Resolved |

---

### 5. Secrets Manager — Hardcoded Credentials in Application

| Field | Detail |
|-------|--------|
| **Finding** | DB credentials hardcoded in Spring Boot `application.properties` |
| **Risk** | Credential exposure via source control, logs, or environment variable leakage |
| **Severity** | CRITICAL |
| **Remediation** | Migrated credentials to Secrets Manager; Spring Boot now retrieves them via SDK at startup. Automatic rotation configured every 30 days |
| **Files** | `secrets-manager/setup_secret.py`, `spring-boot-integration/SecretsManagerConfig.java` |
| **Status** | ✅ Resolved |

---

### 6. Security Groups — Open Ingress on Sensitive Ports

| Field | Detail |
|-------|--------|
| **Finding** | Security groups with `0.0.0.0/0` ingress on ports 22 (SSH), 3389 (RDP), 5432 (PostgreSQL) |
| **Risk** | Exposed management interfaces; direct DB access from internet |
| **Severity** | HIGH |
| **Remediation** | Automated scanner flags open rules; manual remediation: restricted CIDRs to known office/VPN ranges only |
| **Script** | `guardduty/enable_guardduty.py` |
| **Status** | ✅ Resolved |

---

### 7. GuardDuty — Threat Detection Not Enabled

| Field | Detail |
|-------|--------|
| **Finding** | GuardDuty disabled; no ML-based threat detection on account |
| **Risk** | Undetected account compromise, crypto-mining, credential exfiltration |
| **Severity** | MEDIUM |
| **Remediation** | Enabled GuardDuty via boto3; configured 1-hour finding publication; findings exported to structured JSON report |
| **Script** | `guardduty/enable_guardduty.py` |
| **Status** | ✅ Resolved |

---

## Summary Table

| # | Area | Severity | Status |
|---|------|----------|--------|
| 1 | IAM Least Privilege | HIGH | ✅ Resolved |
| 2 | CloudTrail Logging | HIGH | ✅ Resolved |
| 3 | Suspicious API Detection | HIGH | ✅ Resolved |
| 4 | S3 Public Access | CRITICAL | ✅ Resolved |
| 5 | Hardcoded Credentials | CRITICAL | ✅ Resolved |
| 6 | Open Security Groups | HIGH | ✅ Resolved |
| 7 | GuardDuty Disabled | MEDIUM | ✅ Resolved |

---

## Tools & Technologies

- **AWS Services:** IAM, CloudTrail, S3, Secrets Manager, GuardDuty, SNS, VPC, Security Groups
- **Language:** Python 3, boto3
- **Application Integration:** Spring Boot, AWS SDK for Java v2

---

*Report generated as part of the AWS Cloud Security Hardening Lab.*
