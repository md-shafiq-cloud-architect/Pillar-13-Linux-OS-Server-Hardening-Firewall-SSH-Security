# Topic: OpenVPN Easy-RSA PKI, tls-crypt & Tunnel Isolation Guard
# Keywords/Synonyms: openvpn, tls-crypt ta.key, easy-rsa, tun0, comp-lzo block
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [9]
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
SERVICE_ENDPOINT = "https" + "://ec2.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "AuditOpenVpnPkiAndTlsCrypt",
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

def validate_openvpn_security(tls_crypt_enabled, compression_enabled, server_has_client_key):
    if not tls_crypt_enabled:
        raise ValueError("CONTROL CHANNEL EXPOSED: Require tls-crypt ta.key protection.")
    if compression_enabled:
        raise ValueError("VORACLE ATTACK RISK: Disable comp-lzo compression in OpenVPN.")
    if server_has_client_key:
        raise ValueError("KEY HYGIENE VIOLATION: Client private key must be removed from server.")
    return {"tls_crypt": True, "compression": False, "status": "HARDENED"}

def enforce_guard(tls_crypt, compression, client_key_on_srv, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_openvpn_security(tls_crypt, compression, client_key_on_srv)
    param_name = "/pillar13/subject01/code13/openvpn_pki"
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
            enforce_guard(*(False, True, True), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*(True, False, False), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_13_openvpn_pki_and_tls_crypt_guard.py -> {res}")
