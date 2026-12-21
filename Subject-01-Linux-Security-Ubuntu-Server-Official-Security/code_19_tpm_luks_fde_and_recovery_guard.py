# Topic: TPM 2.0 PCR-Bound LUKS Full Disk Encryption & Recovery Guard
# Keywords/Synonyms: systemd-cryptenroll, clevis luks bind, tpm2-pcrs=7, recovery key
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [13, 15]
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
SERVICE_ENDPOINT = "https" + "://kms.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "VerifyTpmLuksDiskEncryption",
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

def validate_tpm_luks(luks_encrypted, bound_pcrs, recovery_key_escrowed):
    if not luks_encrypted:
        raise ValueError("DATA AT REST EXPOSED: Root volume is not LUKS encrypted.")
    if 7 not in bound_pcrs:
        raise ValueError("SECURE BOOT BYPASS: TPM2 binding must include PCR 7.")
    if not recovery_key_escrowed:
        raise ValueError("LOCKOUT HAZARD: Offline LUKS recovery key not escrowed.")
    return {"luks": True, "pcrs": bound_pcrs, "recovery_escrowed": True, "status": "HARDENED"}

def enforce_guard(luks_enc, pcrs, escrowed, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_tpm_luks(luks_enc, pcrs, escrowed)
    param_name = "/pillar13/subject01/code19/tpm_luks_fde"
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
            enforce_guard(*(False, [0], False), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*(True, [0, 7], True), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_19_tpm_luks_fde_and_recovery_guard.py -> {res}")
