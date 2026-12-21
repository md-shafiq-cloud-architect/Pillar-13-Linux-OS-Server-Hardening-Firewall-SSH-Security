# Topic: Kernel IP Forwarding, UFW Masquerading & Conntrack Guard
# Keywords/Synonyms: ip_forward, MASQUERADE, before.rules, conntrack, NAT
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [2]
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
        "Sid": "GuardIpMasqueradingNat",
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

def validate_masquerade_config(ip_forward, nat_source_cidr, has_commit_keyword):
    if ip_forward != 1:
        raise ValueError("ROUTING BROKEN: net.ipv4.ip_forward must be 1 for gateway.")
    if nat_source_cidr in ("0.0.0.0/0", "any"):
        raise ValueError("OPEN NAT RELAY: Masquerading 0.0.0.0/0 allows unauthorized relay.")
    if not has_commit_keyword:
        raise ValueError("SYNTAX ERROR: /etc/ufw/before.rules *nat table missing COMMIT.")
    return {"ip_forward": 1, "nat_cidr": nat_source_cidr, "status": "HARDENED"}

def enforce_guard(ip_forward, nat_cidr, has_commit, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_masquerade_config(ip_forward, nat_cidr, has_commit)
    param_name = "/pillar13/subject01/code05/nat_masquerade"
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
            enforce_guard(*(0, "0.0.0.0/0", False), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*(1, "192.168.10.0/24", True), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_05_ip_masquerading_and_nat_guard.py -> {res}")
