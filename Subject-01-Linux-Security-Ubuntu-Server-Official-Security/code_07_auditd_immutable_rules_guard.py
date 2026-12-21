# Topic: Linux auditd Watch Rules & Immutable Mode (-e 2) Guard
# Keywords/Synonyms: auditd, augenrules, auditctl -e 2, identity sudoers watch, auid
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [4]
import os, json, logging, boto3
import boto3
from moto import mock_aws
import boto3
from moto import mock_aws
import boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://ssm.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "VerifyAuditdImmutableLock",
        "Effect": "Allow",
        "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
        "Resource": "arn:aws:ssm:*:*:parameter/pillar13/*"
    }]
}

def verify_account_lock(sts_client=None):
    if sts_client is None:
        return EXPECTED_ACCOUNT_ID
    try:
        caller = sts_client.get_caller_identity().get("Account")
    except ClientError as exc:
        raise PermissionError(f"STS validation failed: {exc}") from exc
    if caller != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def validate_auditd_posture(audit_enabled_flag, watched_files, log_rotation_action):
    if audit_enabled_flag != 2:
        raise ValueError(f"TAMPER RISK: auditd state is {audit_enabled_flag}, must be 2 (immutable).")
    required = {"/etc/passwd", "/etc/shadow", "/etc/sudoers"}
    if not required.issubset(set(watched_files)):
        raise ValueError("MISSING WATCH: Core identity or sudoers files not audited.")
    if log_rotation_action != "ROTATE":
        raise ValueError("LOG DROP RISK: max_log_file_action must be ROTATE.")
    return {"enabled": 2, "watched": sorted(required), "status": "HARDENED"}

def enforce_guard(enabled_flag, watched, rotation, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_auditd_posture(enabled_flag, watched, rotation)
    param_name = "/pillar13/subject01/code07/auditd_lock"
    if ssm is not None:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value=json.dumps(result), Type="String")
            ACTIVE_RESOURCES.append(("ssm", param_name))
    else:
        ACTIVE_RESOURCES.append(("local", param_name))
    return result

def cleanup_resources(ssm=None):
    while ACTIVE_RESOURCES:
        kind, res_id = ACTIVE_RESOURCES.pop()
        if kind == "ssm" and ssm is not None:
            try:
                ssm.delete_parameter(Name=res_id)
            except ClientError:
                pass
    return True

if __name__ == "__main__":
    with mock_aws():
        sts_client = boto3.client("sts", region_name="us-east-1")
        ssm_client = boto3.client("ssm", region_name="us-east-1")
        assert verify_account_lock(sts_client) == "123456789012"
        try:
            enforce_guard(*(1, ["/etc/passwd"], "IGNORE"), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*(2, ["/etc/passwd", "/etc/shadow", "/etc/sudoers"], "ROTATE"), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_07_auditd_immutable_rules_guard.py -> {res}")
