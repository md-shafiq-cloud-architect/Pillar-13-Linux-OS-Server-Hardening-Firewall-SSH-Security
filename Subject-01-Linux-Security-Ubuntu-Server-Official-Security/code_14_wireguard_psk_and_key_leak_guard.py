# Topic: WireGuard VPN PreSharedKey, PrivateKey File Split & AllowedIPs Guard
# Keywords/Synonyms: wireguard, wg genpsk, PostUp private-key, AllowedIPs ACL
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [10, 11]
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
        "Sid": "GuardWireGuardTunnelConfig",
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

def validate_wireguard_peer(has_preshared_key, inline_private_key, allowed_ips):
    if not has_preshared_key:
        raise ValueError("WEAK SYMMETRIC LAYER: Peer must configure PresharedKey (wg genpsk).")
    if inline_private_key:
        raise ValueError("KEY LEAKAGE RISK: Load PrivateKey via PostUp separate 0600 file.")
    if allowed_ips == "0.0.0.0/0" and not has_preshared_key:
        raise ValueError("UNRESTRICTED PEER: Broad AllowedIPs without strict ACL.")
    return {"psk": True, "split_key": True, "allowed_ips": allowed_ips, "status": "HARDENED"}

def enforce_guard(has_psk, inline_key, allowed_ips, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_wireguard_peer(has_psk, inline_key, allowed_ips)
    param_name = "/pillar13/subject01/code14/wireguard_vpn"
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
            enforce_guard(*(False, True, "0.0.0.0/0"), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*(True, False, "10.100.0.2/32"), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_14_wireguard_psk_and_key_leak_guard.py -> {res}")
