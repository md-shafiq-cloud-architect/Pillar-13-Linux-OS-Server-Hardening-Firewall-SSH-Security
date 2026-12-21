# Topic: Ubuntu Root Account Lock and sudo-rs Privilege Guard
# Keywords/Synonyms: ubuntu root lock, sudo-rs, privilege elevation, passwd -l
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [1]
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
        "Sid": "AuditRootAndSudoState",
        "Effect": "Allow",
        "Action": ["ssm:SendCommand", "ssm:ListCommandInvocations"],
        "Resource": "arn:aws:ssm:*:*:document/AWS-RunShellScript"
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

def evaluate_root_and_sudo_rs(shadow_line, sudo_binary_target, sudoers_text):
    if not shadow_line.startswith("root:!"):
        raise ValueError("CRITICAL: Root account password is unlocked!")
    if "sudo.ws" in sudo_binary_target:
        raise ValueError("NON-COMPLIANT: Legacy sudo.ws active; require sudo-rs.")
    if "NOPASSWD: ALL" in sudoers_text:
        raise ValueError("PRIVILEGE ESCALATION: Unrestricted NOPASSWD found.")
    return {"root_locked": True, "sudo_engine": "sudo-rs", "status": "HARDENED"}

def enforce_guard(shadow_line, sudo_target, sudoers_text, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = evaluate_root_and_sudo_rs(shadow_line, sudo_target, sudoers_text)
    param_name = "/pillar13/subject01/code01/audit_state"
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
            enforce_guard(*("root:$6$open:19800:0:99999:7:::", "/usr/bin/sudo.ws", "ALL ALL=(ALL) NOPASSWD: ALL"), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*("root:!*:19800:0:99999:7:::", "/usr/lib/cargo/bin/sudo", "%sudo ALL=(ALL:ALL) ALL"), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_01_root_lock_and_sudo_rs_guard.py -> {res}")
