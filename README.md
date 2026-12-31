# CloudKavach

A cloud security posture console.

**Live demo:** https://posture-console.onrender.com - the "Open the demo workspace" button signs you in read-only to the sample data. Free instance: the first request after a quiet spell can take ~50 seconds to wake.

A cloud security posture product: it scans an AWS account with read-only credentials, audits IAM, and gives you a dashboard, alerts, an audit log, role-based access and exportable posture reports.

> The product name is CloudKavach. It lives in exactly one place: `backend/app/branding.py` (`PRODUCT_NAME`). The API exposes it at `/api/meta`, and the console, page titles and generated reports all read it from there. Change that one string and everything follows.

Stack: Python 3.12 + FastAPI, PostgreSQL, React (Vite), Docker. AWS is scanned with boto3. Azure is not implemented yet (see Limitations).

## Run it

```bash
docker compose up --build
```

Open http://localhost:8000.

The first admin account comes from `ADMIN_EMAIL` / `ADMIN_PASSWORD` (default `admin@example.com` / `ChangeMe123!` for local runs only). Set both, plus `SECRET_KEY`, before exposing the app anywhere.

| Variable | Purpose |
| --- | --- |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | the first admin account, created on first start |
| `SECRET_KEY` | signs JWT sessions and derives the key that encrypts stored AWS secrets |
| `FERNET_KEY` | optional, encrypt stored AWS secrets with this key instead |
| `SEED_DEMO` | seed the sample workspace (default `true`) |
| `PUBLIC_DEMO` | expose a read-only "Open the demo workspace" sign-in (default `false`) |
| `DEMO_USERS`, `DEMO_PASSWORD` | create analyst@example.com and viewer@example.com test accounts (default off) |

## What is real and what is sample

- **Sample:** the account called "Demo workspace (sample data)" is seeded at startup with 11 example findings. Every screen that shows it is marked, the findings carry `is_demo`, and the report carries a SAMPLE DATA banner. It never mixes with a real account's results.
- **Real:** connect an AWS account and every check is a live boto3 API call made with your credential. Findings, severities, resources, scan history, alerts, audit entries and reports all come from that scan.
- **Real:** RBAC is enforced in the API (403 on the server, not just hidden buttons), the audit log records every sign-in, scan, credential change, status change and report, and reports are generated files you can download.

## Point it at a real AWS account

1. In the target account, create an IAM user (or role) with **read-only** permissions. Minimum policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "sts:GetCallerIdentity",
      "s3:ListAllMyBuckets", "s3:GetBucketAcl", "s3:GetBucketPolicy",
      "s3:GetBucketPolicyStatus", "s3:GetPublicAccessBlock", "s3:GetEncryptionConfiguration",
      "ec2:DescribeSecurityGroups", "ec2:DescribeVolumes", "ec2:GetEbsEncryptionByDefault",
      "iam:ListUsers", "iam:ListMFADevices", "iam:GetLoginProfile", "iam:ListPolicies",
      "iam:GetPolicyVersion", "iam:GetAccountSummary", "iam:GetAccountPasswordPolicy",
      "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus",
      "guardduty:ListDetectors", "guardduty:GetDetector",
      "rds:DescribeDBInstances"
    ],
    "Resource": "*"
  }]
}
```

2. In the console, open **Cloud accounts**, paste the access key ID and secret, list the regions to scan, and press **Verify and connect**. The credential is used for a real `sts:GetCallerIdentity` call first; if AWS rejects it nothing is saved.
3. Press **Run scan**. The secret is encrypted at rest (Fernet, key derived from `SECRET_KEY` unless you set `FERNET_KEY`).

## Checks (all live API calls)

| Check | Service | Severity |
| --- | --- | --- |
| S3 buckets that allow public access (ACL, policy, missing Block Public Access) | S3 | critical |
| Security groups open to 0.0.0.0/0 or ::/0 (severity by port: SSH/RDP/database = high) | EC2 | high |
| IAM console users without MFA | IAM | high |
| Customer managed policies with Action:* on Resource:* | IAM | high |
| Root account has active access keys | IAM | critical |
| Unencrypted EBS volumes | EC2 | medium |
| No CloudTrail trail logging (single-region trail = medium) | CloudTrail | high |
| RDS instances publicly accessible | RDS | critical |
| GuardDuty not enabled | GuardDuty | high |
| IAM account password policy weak or missing | IAM | medium |
| S3 buckets without default encryption | S3 | low |
| EBS encryption by default off | EC2 | medium |

A check that cannot run (missing permission, API error) is recorded as `error` with the reason on the scan, never silently passed. Findings are keyed on (check, resource): a rescan updates the existing row, reopens it if it comes back, and closes out anything the new scan no longer sees.

## Roles

| Permission | admin | analyst | viewer |
| --- | --- | --- | --- |
| Read findings, alerts, reports, accounts | yes | yes | yes |
| Run scans, connect/disconnect accounts, change finding status, acknowledge alerts, generate reports | yes | yes | no |
| Read audit log, manage users and roles | yes | no | no |

## API

`/api/meta`, `/api/auth/login`, `/api/auth/me`, `/api/dashboard`, `/api/findings`, `/api/findings/{id}` (PATCH status), `/api/accounts` (GET/POST/DELETE), `/api/accounts/{id}/scan`, `/api/scans`, `/api/alerts` (+ `/ack`), `/api/reports` (+ `/{id}/download`), `/api/audit`, `/api/users`. Interactive docs at `/docs`.

## Limitations (honest list)

- **Azure is not implemented.** The check engine is AWS only; the provider field exists but only AWS is wired.
- **Alerts are in-app only.** There is no email, Slack or webhook delivery yet; an alert is a row in the alert centre with an acknowledge action.
- **No scheduled scanning.** Scans run when you press the button. A cron worker is the obvious next step.
- **Reports are HTML**, styled for print (Ctrl+P to PDF). There is no native PDF writer.
- **No SSO.** Local accounts with hashed passwords (PBKDF2-SHA256, 200k rounds) and JWT sessions.
- **Scan is synchronous.** A large account with many regions will make the request slow (roughly 20-60s); move it to a background worker before production use.
