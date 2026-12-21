# Topic: Kernel Memory Hardening, SYN Cookies, ASLR & Yama ptrace Guard
# Keywords/Synonyms: tcp_syncookies, randomize_va_space, yama ptrace_scope, trust zones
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
        "Sid": "GuardKernelTrustBoundaries",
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

def validate_kernel_controls(syn_cookies, aslr_level, ptrace_scope):
    if syn_cookies != 1:
        raise ValueError("SYN FLOOD VULNERABILITY: net.ipv4.tcp_syncookies must be 1.")
    if aslr_level != 2:
        raise ValueError("MEMORY EXPLOIT RISK: kernel.randomize_va_space must be 2 (full ASLR).")
    if ptrace_scope < 1:
        raise ValueError("PROCESS INJECTION RISK: kernel.yama.ptrace_scope must be >= 1.")
    return {"syncookies": 1, "aslr": 2, "ptrace_scope": ptrace_scope, "status": "HARDENED"}

def enforce_guard(syn_cookies, aslr_level, ptrace_scope, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_kernel_controls(syn_cookies, aslr_level, ptrace_scope)
    param_name = "/pillar13/subject01/code17/kernel_trust_zone"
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
            enforce_guard(*(0, 0, 0), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*(1, 2, 1), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_17_kernel_sysctl_and_trust_zone_guard.py -> {res}")
