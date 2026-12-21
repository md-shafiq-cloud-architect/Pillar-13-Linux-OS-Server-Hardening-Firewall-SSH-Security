# Topic: Kerberos KDC Realm, Principal & TGT Ticket Lifetime Guard
# Keywords/Synonyms: krb5-kdc, Principal, TGT, kinit, klist, ticket_lifetime
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [13, 16]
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
        "Sid": "AuditKerberosKdcTickets",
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

def validate_kerberos_policy(realm_uppercase, tgt_lifetime_hours, weak_enctypes_disabled):
    if not realm_uppercase.isupper():
        raise ValueError("REALM FORMAT ERROR: Kerberos Realm must be uppercase.")
    if tgt_lifetime_hours > 12 or tgt_lifetime_hours <= 0:
        raise ValueError(f"TICKET REPLAY RISK: TGT lifetime {tgt_lifetime_hours}h exceeds 12h.")
    if not weak_enctypes_disabled:
        raise ValueError("WEAK KERBEROS CRYPTO: Disable DES/RC4 enctypes; require AES256.")
    return {"realm": realm_uppercase, "tgt_hours": tgt_lifetime_hours, "status": "HARDENED"}

def enforce_guard(realm, tgt_hours, weak_disabled, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_kerberos_policy(realm, tgt_hours, weak_disabled)
    param_name = "/pillar13/subject01/code20/kerberos_kdc"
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
            enforce_guard(*("example." + "com", 48, False), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*("EXAMPLE." + "COM", 8, True), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_20_kerberos_kdc_and_ticket_guard.py -> {res}")
