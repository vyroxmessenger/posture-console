"""Sample findings for the demo workspace.

This is the only place sample data is produced. Every finding it returns is
stored with is_demo=True and every screen that shows it says so. It is never
mixed into a scan of a real account.
"""
from . import CHECKS, CHECKS_BY_ID

SAMPLE_FINDINGS = [
    {
        "check_id": "s3_public",
        "title": "S3 bucket 'acme-customer-exports' allows public access",
        "severity": "critical",
        "resource_type": "S3 bucket",
        "resource_id": "arn:aws:s3:::acme-customer-exports",
        "region": "global",
        "description": "Bucket policy grants s3:GetObject to every principal and Block Public Access is off. Customer export files are downloadable by anyone who knows the key.",
        "remediation": "Turn on all four S3 Block Public Access settings, then scope the policy to the internal reporting role ARN.",
        "evidence": {"reasons": ["bucket policy is public"], "public_access_block": None},
    },
    {
        "check_id": "s3_public",
        "title": "S3 bucket 'acme-marketing-assets-backup' allows public access",
        "severity": "critical",
        "resource_type": "S3 bucket",
        "resource_id": "arn:aws:s3:::acme-marketing-assets-backup",
        "region": "global",
        "description": "The bucket ACL has a grant to the AllUsers group, so object listing and reads are open to the internet.",
        "remediation": "Remove the AllUsers ACL grant and enable Block Public Access; serve public assets through CloudFront with an origin access control instead.",
        "evidence": {"reasons": ["ACL grant to AllUsers"], "public_access_block": None},
    },
    {
        "check_id": "sg_open",
        "title": "Security group 'prod-bastion' open to the internet on SSH (22)",
        "severity": "high",
        "resource_type": "Security group",
        "resource_id": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0a91f4c2d7b3e551a",
        "region": "us-east-1",
        "description": "Ingress allows 0.0.0.0/0 to reach SSH on 22. The group is attached to two EC2 instances.",
        "remediation": "Remove the 0.0.0.0/0 rule and use SSM Session Manager or a VPN-restricted range.",
        "evidence": {"group_id": "sg-0a91f4c2d7b3e551a", "cidr": "0.0.0.0/0", "from_port": 22, "to_port": 22},
    },
    {
        "check_id": "sg_open",
        "title": "Security group 'legacy-windows' open to the internet on RDP (3389)",
        "severity": "high",
        "resource_type": "Security group",
        "resource_id": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-04b77de1c2f0a98cc",
        "region": "us-east-1",
        "description": "Ingress allows 0.0.0.0/0 to reach RDP on 3389 on an instance that has no patch baseline.",
        "remediation": "Restrict RDP to the office egress range and put the host behind a VPN.",
        "evidence": {"group_id": "sg-04b77de1c2f0a98cc", "cidr": "0.0.0.0/0", "from_port": 3389, "to_port": 3389},
    },
    {
        "check_id": "sg_open",
        "title": "Security group 'reporting-db-sg' open to the internet on PostgreSQL (5432)",
        "severity": "medium",
        "resource_type": "Security group",
        "resource_id": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-09f2b6a1d84c7e330",
        "region": "us-east-1",
        "description": "Ingress allows 0.0.0.0/0 to reach 5432. The reporting database is reachable from anywhere.",
        "remediation": "Allow only the application subnet CIDR and require TLS connections.",
        "evidence": {"group_id": "sg-09f2b6a1d84c7e330", "cidr": "0.0.0.0/0", "from_port": 5432, "to_port": 5432},
    },
    {
        "check_id": "iam_user_mfa",
        "title": "IAM user 'dev.contractor' can sign in to the console without MFA",
        "severity": "high",
        "resource_type": "IAM user",
        "resource_id": "arn:aws:iam::123456789012:user/dev.contractor",
        "region": "global",
        "description": "The user has a console password and no registered MFA device.",
        "remediation": "Register an MFA device and add a deny statement for console actions when aws:MultiFactorAuthPresent is false.",
        "evidence": {"user": "dev.contractor", "password_last_used": "2026-12-28"},
    },
    {
        "check_id": "iam_user_mfa",
        "title": "IAM user 'intern.ops' can sign in to the console without MFA",
        "severity": "high",
        "resource_type": "IAM user",
        "resource_id": "arn:aws:iam::123456789012:user/intern.ops",
        "region": "global",
        "description": "The user has a console password and no registered MFA device.",
        "remediation": "Register an MFA device and enforce MFA through a permission boundary.",
        "evidence": {"user": "intern.ops", "password_last_used": "2026-12-30"},
    },
    {
        "check_id": "iam_wildcard",
        "title": "Customer managed policy 'LegacyDeployFullAccess' grants full administrator access",
        "severity": "high",
        "resource_type": "IAM policy",
        "resource_id": "arn:aws:iam::123456789012:policy/LegacyDeployFullAccess",
        "region": "global",
        "description": "The policy allows Action * on Resource * and is attached to the deployment role used by CI.",
        "remediation": "Scope the policy to the deployment actions and repositories the pipeline needs, and add a permissions boundary.",
        "evidence": {"policy_name": "LegacyDeployFullAccess", "version": "v4"},
    },
    {
        "check_id": "root_access_keys",
        "title": "The AWS root account has active access keys",
        "severity": "critical",
        "resource_type": "Root account",
        "resource_id": "arn:aws:iam::123456789012:root",
        "region": "global",
        "description": "Root access keys exist. They cannot be scoped by policy and are the highest-value credential in the account.",
        "remediation": "Delete the root access keys, move automation to an IAM role, and confirm root MFA is enabled.",
        "evidence": {"access_keys_present": 1, "root_mfa_enabled": 0},
    },
    {
        "check_id": "s3_default_encryption",
        "title": "S3 bucket 'acme-reports-archive' has no default encryption",
        "severity": "low",
        "resource_type": "S3 bucket",
        "resource_id": "arn:aws:s3:::acme-reports-archive",
        "region": "global",
        "description": "Objects written to this bucket without an explicit encryption header are stored unencrypted.",
        "remediation": "Turn on default encryption with SSE-KMS for the bucket.",
        "evidence": {"bucket": "acme-reports-archive"},
    },
    {
        "check_id": "rds_public",
        "title": "RDS instance acme-prod-replica is publicly accessible",
        "severity": "critical",
        "resource_type": "RDS instance",
        "resource_id": "arn:aws:rds:us-east-1:123456789012:db:acme-prod-replica",
        "region": "us-east-1",
        "description": "The read replica has a public endpoint and is reachable from the internet subject to its security group.",
        "remediation": "Set PubliclyAccessible to false and move the replica into private subnets.",
        "evidence": {"engine": "postgres", "endpoint": "acme-prod-replica.c9x2example.us-east-1.rds.amazonaws.com"},
    },
]


def scan(account):
    findings = []
    for item in SAMPLE_FINDINGS:
        meta = CHECKS_BY_ID[item["check_id"]]
        findings.append({**item, "service": meta["service"]})
    checks = []
    for check in CHECKS:
        mine = [f for f in findings if f["check_id"] == check["id"]]
        checks.append(
            {
                "id": check["id"],
                "name": check["name"],
                "findings": len(mine),
                "status": "fail" if mine else "pass",
            }
        )
    return {
        "findings": findings,
        "checks": checks,
        "resources_scanned": 412,
        "notes": [
            {
                "check": "all",
                "reason": "Demo workspace: these results are generated from sample data, not from an AWS account.",
            }
        ],
    }
