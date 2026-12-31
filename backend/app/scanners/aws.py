"""Read-only AWS checks. Every call here is a live boto3 API call made with the
read-only credentials the user stored for the account."""
import json
from datetime import datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import CHECKS_BY_ID

READ_ONLY_POLICY_NOTE = (
    "The credential needs these read-only permissions: s3:GetBucketAcl, "
    "s3:GetBucketPolicy, s3:GetBucketPolicyStatus, s3:GetPublicAccessBlock, "
    "ec2:DescribeSecurityGroups, ec2:DescribeVolumes, iam:ListUsers, "
    "iam:ListMFADevices, iam:ListLoginProfiles, iam:ListPolicies, iam:GetPolicy, "
    "iam:GetPolicyVersion, iam:ListUserPolicies, iam:GetUserPolicy, iam:GetAccountSummary, "
    "cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus, rds:DescribeDBInstances, "
    "sts:GetCallerIdentity"
)


def _client(account, service, region=None):
    from botocore.config import Config

    return boto3.client(
        service,
        region_name=region or account.region or "us-east-1",
        aws_access_key_id=account.access_key_id,
        aws_secret_access_key=_secret(account),
        config=Config(connect_timeout=8, read_timeout=15, retries={"max_attempts": 2}),
    )


def _secret(account):
    from ..security import decrypt_secret

    return decrypt_secret(account.secret_encrypted)


def _regions(account):
    regions = account.regions or []
    if not regions:
        regions = [account.region or "us-east-1"]
    return regions


def _err(exc):
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code", "")
        msg = exc.response.get("Error", {}).get("Message", "")
        return f"{code}: {msg}"
    return f"{type(exc).__name__}: {exc}"


def scan(account):
    """Run every check. Returns findings, per-check status and notes."""
    findings = []
    notes = []
    checks = []
    resources = 0

    def record(check_id, ok_findings=None, error=None):
        entry = {"id": check_id, "name": CHECKS_BY_ID[check_id]["name"], "findings": 0}
        if error:
            entry["status"] = "error"
            entry["error"] = error
            notes.append({"check": check_id, "reason": error})
        else:
            found = ok_findings or []
            entry["findings"] = len(found)
            entry["status"] = "fail" if found else "pass"
            findings.extend(found)
        checks.append(entry)

    # identity check first: a bad credential should fail loudly, not per-check
    try:
        ident = _client(account, "sts").get_caller_identity()
        account.account_number = str(ident.get("Account", ""))
    except (ClientError, BotoCoreError) as exc:
        raise RuntimeError(f"Credential check failed ({_err(exc)}). {READ_ONLY_POLICY_NOTE}") from exc

    # 1. S3 public access
    try:
        found, n = check_s3_public(account)
        resources += n
        record("s3_public", found)
    except (ClientError, BotoCoreError) as exc:
        record("s3_public", error=_err(exc))

    # 2. security groups open to the world
    sg_findings = []
    sg_error = None
    for region in _regions(account):
        try:
            found, n = check_sg_open(account, region)
            resources += n
            sg_findings.extend(found)
        except (ClientError, BotoCoreError) as exc:
            sg_error = f"{region}: {_err(exc)}"
    record("sg_open", sg_findings, sg_error)

    # 3. IAM users without MFA
    try:
        found, n = check_iam_mfa(account)
        resources += n
        record("iam_user_mfa", found)
    except (ClientError, BotoCoreError) as exc:
        record("iam_user_mfa", error=_err(exc))

    # 4. wildcard policies
    try:
        found, n = check_iam_wildcards(account)
        resources += n
        record("iam_wildcard", found)
    except (ClientError, BotoCoreError) as exc:
        record("iam_wildcard", error=_err(exc))

    # 5. root access keys
    try:
        found = check_root_keys(account)
        record("root_access_keys", found)
    except (ClientError, BotoCoreError) as exc:
        record("root_access_keys", error=_err(exc))

    # 6. unencrypted volumes
    vol_findings = []
    vol_error = None
    for region in _regions(account):
        try:
            found, n = check_ebs_unencrypted(account, region)
            resources += n
            vol_findings.extend(found)
        except (ClientError, BotoCoreError) as exc:
            vol_error = f"{region}: {_err(exc)}"
    record("ebs_unencrypted", vol_findings, vol_error)

    # 7. CloudTrail
    try:
        found, n = check_cloudtrail(account)
        resources += n
        record("cloudtrail_off", found)
    except (ClientError, BotoCoreError) as exc:
        record("cloudtrail_off", error=_err(exc))

    # 9. GuardDuty
    try:
        found, n = check_guardduty(account)
        resources += n
        record("guardduty_off", found)
    except (ClientError, BotoCoreError) as exc:
        record("guardduty_off", error=_err(exc))

    # 10. IAM account password policy
    try:
        found = check_iam_password_policy(account)
        record("iam_password_policy", found)
    except (ClientError, BotoCoreError) as exc:
        record("iam_password_policy", error=_err(exc))

    # 11. S3 default encryption
    try:
        found, n = check_s3_default_encryption(account)
        resources += n
        record("s3_default_encryption", found)
    except (ClientError, BotoCoreError) as exc:
        record("s3_default_encryption", error=_err(exc))

    # 12. EBS encryption by default
    ebse_findings = []
    ebse_error = None
    for region in _regions(account):
        try:
            found = check_ebs_default_encryption(account, region)
            ebse_findings.extend(found)
        except (ClientError, BotoCoreError) as exc:
            ebse_error = f"{region}: {_err(exc)}"
    record("ebs_default_encryption", ebse_findings, ebse_error)

    # 8. RDS public
    rds_findings = []
    rds_error = None
    for region in _regions(account):
        try:
            found, n = check_rds_public(account, region)
            resources += n
            rds_findings.extend(found)
        except (ClientError, BotoCoreError) as exc:
            rds_error = f"{region}: {_err(exc)}"
    record("rds_public", rds_findings, rds_error)

    return {"findings": findings, "checks": checks, "resources_scanned": resources, "notes": notes}


def _finding(check_id, title, severity, resource_type, resource_id, region, description, remediation, evidence):
    meta = CHECKS_BY_ID[check_id]
    return {
        "check_id": check_id,
        "title": title,
        "severity": severity,
        "service": meta["service"],
        "resource_type": resource_type,
        "resource_id": resource_id,
        "region": region,
        "description": description,
        "remediation": remediation,
        "evidence": evidence,
    }


def check_s3_public(account):
    s3 = _client(account, "s3")
    buckets = s3.list_buckets().get("Buckets", [])
    out = []
    for bucket in buckets:
        name = bucket["Name"]
        public_reasons = []
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            fully_blocked = all(
                pab.get(k) for k in (
                    "BlockPublicAcls",
                    "IgnorePublicAcls",
                    "BlockPublicPolicy",
                    "RestrictPublicBuckets",
                )
            )
        except ClientError:
            pab = None
            fully_blocked = False
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for grant in acl.get("Grants", []):
                uri = (grant.get("Grantee") or {}).get("URI", "")
                if uri.endswith("AllUsers") or uri.endswith("AuthenticatedUsers"):
                    public_reasons.append(f"ACL grant to {uri.split('/')[-1]}")
        except ClientError:
            pass
        try:
            status = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]
            if status.get("IsPublic"):
                public_reasons.append("bucket policy is public")
        except ClientError:
            pass
        if public_reasons and not fully_blocked:
            out.append(
                _finding(
                    "s3_public",
                    f"S3 bucket '{name}' allows public access",
                    "critical",
                    "S3 bucket",
                    f"arn:aws:s3:::{name}",
                    "global",
                    "This bucket is reachable without credentials: " + "; ".join(public_reasons) + ".",
                    "Turn on all four S3 Block Public Access settings on the bucket, then remove the public ACL grants or rewrite the bucket policy to named principals.",
                    {"reasons": public_reasons, "public_access_block": pab},
                )
            )
    return out, len(buckets)


def check_sg_open(account, region):
    ec2 = _client(account, "ec2", region)
    groups = ec2.describe_security_groups().get("SecurityGroups", [])
    out = []
    sensitive_ports = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 6379: "Redis", 27017: "MongoDB"}
    for sg in groups:
        for perm in sg.get("IpPermissions", []):
            from_port = perm.get("FromPort")
            to_port = perm.get("ToPort")
            for rng in perm.get("IpRanges", []) + perm.get("Ipv6Ranges", []):
                cidr = rng.get("CidrIp") or rng.get("CidrIpv6")
                if cidr not in ("0.0.0.0/0", "::/0"):
                    continue
                hit = [p for p in sensitive_ports if from_port is not None and to_port is not None and from_port <= p <= to_port]
                if hit:
                    severity = "high"
                    label = ", ".join(f"{sensitive_ports[p]} ({p})" for p in hit)
                elif from_port in (80, 443) or (from_port is not None and from_port >= 80 and to_port is not None and to_port <= 443):
                    severity = "low"
                    label = f"web port range {from_port}-{to_port}"
                else:
                    severity = "medium"
                    label = f"port range {from_port}-{to_port}" if from_port is not None else "all ports"
                out.append(
                    _finding(
                        "sg_open",
                        f"Security group '{sg.get('GroupName')}' open to the internet on {label}",
                        severity,
                        "Security group",
                        f"arn:aws:ec2:{region}:{account.account_number}:security-group/{sg['GroupId']}",
                        region,
                        f"Ingress rule allows {cidr} to reach {label}. Attached resources inherit this exposure.",
                        "Restrict the source to a known CIDR range, or put the service behind a load balancer or SSM Session Manager instead of an open port.",
                        {"group_id": sg["GroupId"], "cidr": cidr, "protocol": perm.get("IpProtocol"), "from_port": from_port, "to_port": to_port},
                    )
                )
    return out, len(groups)


def check_iam_mfa(account):
    iam = _client(account, "iam")
    users = iam.list_users().get("Users", [])
    out = []
    for user in users:
        name = user["UserName"]
        try:
            iam.get_login_profile(UserName=name)
        except ClientError:
            continue  # no console access, no MFA requirement here
        mfa = iam.list_mfa_devices(UserName=name).get("MFADevices", [])
        if not mfa:
            out.append(
                _finding(
                    "iam_user_mfa",
                    f"IAM user '{name}' can sign in to the console without MFA",
                    "high",
                    "IAM user",
                    f"arn:aws:iam::{account.account_number}:user/{name}",
                    "global",
                    "This user has a console password and no multi-factor device registered.",
                    "Register an MFA device for the user, or enforce MFA with an IAM policy condition (aws:MultiFactorAuthPresent).",
                    {"user": name, "password_last_used": str(user.get("PasswordLastUsed", ""))},
                )
            )
    return out, len(users)


def _statement_is_wildcard(doc):
    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    hits = []
    for st in statements:
        if st.get("Effect") != "Allow":
            continue
        actions = st.get("Action", [])
        actions = [actions] if isinstance(actions, str) else actions
        resources = st.get("Resource", [])
        resources = [resources] if isinstance(resources, str) else resources
        if "*" in actions and "*" in resources:
            hits.append({"action": "*", "resource": "*", "sid": st.get("Sid", "")})
    return hits


def check_iam_wildcards(account):
    iam = _client(account, "iam")
    out = []
    counted = 0
    paginator = iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope="Local"):
        for policy in page.get("Policies", []):
            counted += 1
            version_id = policy.get("DefaultVersionId")
            try:
                doc = iam.get_policy_version(PolicyArn=policy["Arn"], VersionId=version_id)["PolicyVersion"]["Document"]
                if isinstance(doc, str):
                    doc = json.loads(doc)
            except (ClientError, ValueError):
                continue
            if _statement_is_wildcard(doc):
                out.append(
                    _finding(
                        "iam_wildcard",
                        f"Customer managed policy '{policy['PolicyName']}' grants full administrator access",
                        "high",
                        "IAM policy",
                        policy["Arn"],
                        "global",
                        "A policy statement allows every action on every resource, which is equivalent to administrator access.",
                        "Replace the wildcard statement with the specific actions and resource ARNs the workload needs, and move the policy behind a permission boundary.",
                        {"policy_name": policy["PolicyName"], "version": version_id},
                    )
                )
    return out, counted


def check_root_keys(account):
    iam = _client(account, "iam")
    summary = iam.get_account_summary().get("SummaryMap", {})
    if summary.get("AccountAccessKeysPresent", 0) > 0:
        return [
            _finding(
                "root_access_keys",
                "The AWS root account has active access keys",
                "critical",
                "Root account",
                f"arn:aws:iam::{account.account_number}:root",
                "global",
                "The root user has long-lived access keys. These cannot be scoped by policy and are the highest-value credential in the account.",
                "Delete the root access keys, use an IAM role or user for programmatic access, and turn on root MFA.",
                {"access_keys_present": summary.get("AccountAccessKeysPresent"), "root_mfa_enabled": summary.get("AccountMFAEnabled")},
            )
        ]
    return []


def check_ebs_unencrypted(account, region):
    ec2 = _client(account, "ec2", region)
    volumes = ec2.describe_volumes().get("Volumes", [])
    out = []
    for vol in volumes:
        if vol.get("Encrypted"):
            continue
        out.append(
            _finding(
                "ebs_unencrypted",
                f"EBS volume {vol['VolumeId']} is not encrypted",
                "medium",
                "EBS volume",
                f"arn:aws:ec2:{region}:{account.account_number}:volume/{vol['VolumeId']}",
                region,
                f"Volume of {vol.get('Size')} GiB attached to {len(vol.get('Attachments', []))} instance(s) has no encryption at rest.",
                "Enable EBS encryption by default for the region, then migrate the volume by snapshotting and restoring it with encryption.",
                {"volume_id": vol["VolumeId"], "size_gib": vol.get("Size"), "state": vol.get("State")},
            )
        )
    return out, len(volumes)


def check_cloudtrail(account):
    ct = _client(account, "cloudtrail")
    trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
    logging_trails = []
    for trail in trails:
        try:
            status = ct.get_trail_status(Name=trail["TrailARN"])
            if status.get("IsLogging"):
                logging_trails.append({**trail, "logging": True})
        except (ClientError, BotoCoreError):
            continue
    multi_region = [t for t in logging_trails if t.get("IsMultiRegionTrail")]
    if multi_region:
        return [], len(trails)
    if logging_trails:
        return [
            _finding(
                "cloudtrail_off",
                "CloudTrail logs a single region only",
                "medium",
                "CloudTrail trail",
                logging_trails[0]["TrailARN"],
                logging_trails[0].get("HomeRegion", ""),
                "A trail is logging but it is not multi-region, so activity in other regions leaves no audit record.",
                "Edit the trail and enable it for all regions, and turn on log file validation.",
                {"trails": [t["Name"] for t in logging_trails]},
            )
        ], len(trails)
    return [
        _finding(
            "cloudtrail_off",
            "No CloudTrail trail is logging",
            "high",
            "CloudTrail trail",
            f"arn:aws:cloudtrail:{account.region}:{account.account_number}:trail/none",
            account.region,
            "No trail is recording API activity, so account changes cannot be audited or investigated.",
            "Create a multi-region trail that writes to an encrypted S3 bucket with log file validation, and enable CloudTrail Insights.",
            {"trails_found": len(trails)},
        )
    ], len(trails)


def check_rds_public(account, region):
    rds = _client(account, "rds", region)
    dbs = rds.describe_db_instances().get("DBInstances", [])
    out = []
    for db in dbs:
        if not db.get("PubliclyAccessible"):
            continue
        out.append(
            _finding(
                "rds_public",
                f"RDS instance {db['DBInstanceIdentifier']} is publicly accessible",
                "critical",
                "RDS instance",
                db.get("DBInstanceArn", db["DBInstanceIdentifier"]),
                region,
                f"Database engine {db.get('Engine')} has a public endpoint, reachable from the internet subject to its security groups.",
                "Set PubliclyAccessible to false, move the database to private subnets, and reach it through a bastion or VPN.",
                {"engine": db.get("Engine"), "endpoint": (db.get("Endpoint") or {}).get("Address")},
            )
        )
    return out, len(dbs)


def check_guardduty(account):
    gd = _client(account, "guardduty")
    detectors = gd.list_detectors().get("DetectorIds", [])
    enabled = []
    for det in detectors:
        try:
            detail = gd.get_detector(DetectorId=det)
            if detail.get("Status") == "ENABLED":
                enabled.append(det)
        except (ClientError, BotoCoreError):
            continue
    if not enabled:
        return [
            _finding(
                "guardduty_off",
                "GuardDuty threat detection is not enabled",
                "high",
                "GuardDuty detector",
                f"arn:aws:guardduty:{account.region}:{account.account_number}:detector/none",
                account.region,
                "No GuardDuty detector is enabled, so malicious API calls, crypto mining and credential abuse go unnoticed.",
                "Enable GuardDuty in every region you use and route its findings to a security channel.",
                {"detectors_found": len(detectors)},
            )
        ], len(detectors)
    return [], len(detectors)


def check_iam_password_policy(account):
    iam = _client(account, "iam")
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
            return [
                _finding(
                    "iam_password_policy",
                    "The account has no IAM password policy",
                    "medium",
                    "Account password policy",
                    f"arn:aws:iam::{account.account_number}:account-password-policy",
                    "global",
                    "AWS defaults apply, which allows very short passwords with no complexity requirement.",
                    "Set a password policy of at least 14 characters with symbols, numbers, upper and lower case, and a 90 day rotation.",
                    {"policy": None},
                )
            ]
        raise
    weak = []
    if policy.get("MinimumPasswordLength", 0) < 14:
        weak.append(f"minimum length {policy.get('MinimumPasswordLength', 0)}")
    for flag, label in (
        ("RequireSymbols", "symbols"),
        ("RequireNumbers", "numbers"),
        ("RequireUppercaseCharacters", "uppercase"),
        ("RequireLowercaseCharacters", "lowercase"),
    ):
        if not policy.get(flag):
            weak.append(f"no {label} requirement")
    max_age = policy.get("MaxPasswordAge")
    if not max_age or max_age > 90:
        weak.append("no rotation within 90 days")
    if weak:
        return [
            _finding(
                "iam_password_policy",
                "The IAM password policy is weaker than recommended",
                "medium",
                "Account password policy",
                f"arn:aws:iam::{account.account_number}:account-password-policy",
                "global",
                "Weak settings: " + ", ".join(weak) + ".",
                "Require at least 14 characters with all character classes, reuse prevention and a 90 day rotation.",
                {"policy": policy, "weak": weak},
            )
        ]
    return []


def check_s3_default_encryption(account):
    s3 = _client(account, "s3")
    buckets = s3.list_buckets().get("Buckets", [])
    out = []
    for bucket in buckets:
        name = bucket["Name"]
        try:
            s3.get_bucket_encryption(Bucket=name)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in ("ServerSideEncryptionConfigurationNotFoundError", "NoSuchBucket"):
                out.append(
                    _finding(
                        "s3_default_encryption",
                        f"S3 bucket '{name}' has no default encryption",
                        "low",
                        "S3 bucket",
                        f"arn:aws:s3:::{name}",
                        "global",
                        "Objects written without an explicit encryption header are stored unencrypted.",
                        "Turn on default encryption with SSE-KMS or SSE-S3 for the bucket.",
                        {"bucket": name},
                    )
                )
    return out, len(buckets)


def check_ebs_default_encryption(account, region):
    ec2 = _client(account, "ec2", region)
    result = ec2.get_ebs_encryption_by_default()
    if result.get("EbsEncryptionByDefault"):
        return []
    return [
        _finding(
            "ebs_default_encryption",
            f"EBS encryption by default is off in {region}",
            "medium",
            "Region setting",
            f"arn:aws:ec2:{region}:{account.account_number}:ebs-encryption-by-default",
            region,
            "New EBS volumes and snapshot copies in this region are created without encryption.",
            "Turn on EBS encryption by default for the region and set a default KMS key.",
            {"region": region},
        )
    ]
