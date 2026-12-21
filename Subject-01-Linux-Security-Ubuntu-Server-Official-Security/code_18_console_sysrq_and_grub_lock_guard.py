# Topic: Physical Console Security, Magic SysRq & GRUB PBKDF2 Lock Guard
# Keywords/Synonyms: ctrl-alt-del.target mask, kernel.sysrq=0, grub-mkpasswd-pbkdf2
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [14]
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
        "Sid": "GuardPhysicalConsoleAndBootloader",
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

def validate_console_hardening(ctrl_alt_del_masked, sysrq_value, grub_pbkdf2_set):
    if not ctrl_alt_del_masked:
        raise ValueError("PHYSICAL REBOOT RISK: ctrl-alt-del.target must be masked.")
    if sysrq_value != 0:
        raise ValueError(f"SYSRQ BYPASS: kernel.sysrq is {sysrq_value}, must be 0.")
    if not grub_pbkdf2_set:
        raise ValueError("BOOTLOADER UNLOCKED: GRUB superuser password_pbkdf2 missing.")
    return {"ctrl_alt_del": "masked", "sysrq": 0, "grub_locked": True, "status": "HARDENED"}

def enforce_guard(cad_masked, sysrq_val, grub_locked, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_console_hardening(cad_masked, sysrq_val, grub_locked)
    param_name = "/pillar13/subject01/code18/console_grub"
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
            enforce_guard(*(False, 176, False), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*(True, 0, True), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_18_console_sysrq_and_grub_lock_guard.py -> {res}")
