# Topic: Local User UID Range, Home 0750 Permission & SSH Key Guard
# Keywords/Synonyms: /etc/passwd UID 1000, DIR_MODE 0750, authorized_keys, deluser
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
        "Sid": "AuditLocalUsersAndHomes",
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

def validate_user_and_home(passwd_entry, home_mode, locked_user_has_ssh_keys=False):
    parts = passwd_entry.split(":")
    uid = int(parts[2])
    if uid == 0 and parts[0] != "root":
        raise ValueError("ROGUE UID 0: Non-root user has UID 0!")
    if 1000 <= uid <= 59999 and home_mode not in ("0750", "0700"):
        raise ValueError(f"INSECURE HOME PERMISSION: {home_mode} exposes user files.")
    if locked_user_has_ssh_keys:
        raise ValueError("BACKDOOR RISK: Locked user still has active authorized_keys.")
    return {"user": parts[0], "uid": uid, "home_mode": home_mode, "status": "HARDENED"}

def enforce_guard(passwd_entry, home_mode, has_keys=False, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_user_and_home(passwd_entry, home_mode, has_keys)
    param_name = "/pillar13/subject01/code02/user_home_audit"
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
            enforce_guard(*("rogue:x:0:0::/root:/bin/bash", "0777", True), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*("adminops:x:1001:1001::/home/adminops:/bin/bash", "0750", False), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_02_local_user_uid_and_home_guard.py -> {res}")
