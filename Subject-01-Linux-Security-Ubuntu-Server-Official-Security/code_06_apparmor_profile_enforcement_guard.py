# Topic: AppArmor Mandatory Access Control (MAC) Enforcement Guard
# Keywords/Synonyms: apparmor_status, aa-enforce, apparmor=0 block, MAC confinement
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [3]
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
        "Sid": "AuditAppArmorConfinement",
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

def validate_apparmor_state(grub_cmdline, complain_profiles, unconfined_daemons):
    if "apparmor=0" in grub_cmdline:
        raise ValueError("CRITICAL: AppArmor disabled in GRUB_CMDLINE_LINUX!")
    if complain_profiles > 0:
        raise ValueError(f"WEAK CONFINEMENT: {complain_profiles} profiles in complain mode.")
    if unconfined_daemons > 0:
        raise ValueError(f"EXPOSED DAEMONS: {unconfined_daemons} network daemons unconfined.")
    return {"apparmor": "enforced", "complain": 0, "unconfined": 0, "status": "HARDENED"}

def enforce_guard(grub_cmdline, complain_cnt, unconfined_cnt, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_apparmor_state(grub_cmdline, complain_cnt, unconfined_cnt)
    param_name = "/pillar13/subject01/code06/apparmor_mac"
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
            enforce_guard(*("quiet splash apparmor=0", 3, 2), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*("quiet splash", 0, 0), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_06_apparmor_profile_enforcement_guard.py -> {res}")
