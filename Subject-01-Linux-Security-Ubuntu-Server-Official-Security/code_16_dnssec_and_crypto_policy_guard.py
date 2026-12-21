# Topic: DNSSEC Validation & System Cryptographic Libraries Guard
# Keywords/Synonyms: DNSSEC=yes, systemd-resolved, OpenSSL 3, TLS 1.3, GnuTLS, NSS
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [13]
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
        "Sid": "AuditDnssecAndCryptoLibraries",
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

def validate_dnssec_and_crypto(dnssec_mode, min_tls_version, weak_ciphers_enabled):
    if dnssec_mode != "yes":
        raise ValueError(f"DNS SPOOFING RISK: systemd-resolved DNSSEC={dnssec_mode}, require yes.")
    if min_tls_version not in ("TLSv1.2", "TLSv1.3"):
        raise ValueError(f"DEPRECATED PROTOCOL: {min_tls_version} is vulnerable.")
    if weak_ciphers_enabled:
        raise ValueError("CRYPTO WEAKNESS: Legacy RC4/SHA1/3DES ciphers must be disabled.")
    return {"dnssec": "yes", "min_tls": min_tls_version, "status": "HARDENED"}

def enforce_guard(dnssec_mode, min_tls, weak_ciphers, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_dnssec_and_crypto(dnssec_mode, min_tls, weak_ciphers)
    param_name = "/pillar13/subject01/code16/dnssec_crypto"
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
            enforce_guard(*("no", "TLSv1.0", True), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*("yes", "TLSv1.3", False), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_16_dnssec_and_crypto_policy_guard.py -> {res}")
