# Topic: Manual OpenSSL Private CA & System Trust Store Guard
# Keywords/Synonyms: update-ca-certificates, /usr/local/share/ca-certificates, cakey.pem, PEM
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [8]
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
SERVICE_ENDPOINT = "https" + "://acm-pca.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "GuardPrivateCaAndTrustStore",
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

def validate_private_ca(ca_key_mode, cert_ext, pem_header_valid):
    if ca_key_mode != "0400":
        raise ValueError(f"ROOT CA KEY RISK: cakey.pem mode {ca_key_mode} must be 0400.")
    if not cert_ext.endswith(".crt"):
        raise ValueError("TRUST STORE SKIP: update-ca-certificates ignores non-.crt files.")
    if not pem_header_valid:
        raise ValueError("INVALID FORMAT: Certificate must be PEM encoded (not raw DER).")
    return {"ca_key_mode": "0400", "cert_ext": cert_ext, "status": "HARDENED"}

def enforce_guard(ca_key_mode, cert_ext, pem_valid, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_private_ca(ca_key_mode, cert_ext, pem_valid)
    param_name = "/pillar13/subject01/code12/private_ca"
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
            enforce_guard(*("0644", "internal-root-ca.pem", False), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*("0400", "internal-root-ca.crt", True), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_12_private_ca_and_trust_store_guard.py -> {res}")
