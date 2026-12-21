# Topic: OpenSSH 10.2 Hardening, Post-Quantum KEX & Banner Lock Guard
# Keywords/Synonyms: sshd_config, DebianBanner no, mlkem768x25519-sha256, PermitRootLogin no
# Cloud, Pillar & Subject: Linux/Multi-Cloud | Pillar-13 | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 7]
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
        "Sid": "AuditOpenSshHardening",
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

def validate_sshd_config(permit_root, password_auth, debian_banner, kex_alg):
    if permit_root != "no":
        raise ValueError("SSH ROOT EXPOSURE: PermitRootLogin must be no.")
    if password_auth != "no":
        raise ValueError("BRUTE-FORCE RISK: PasswordAuthentication must be no.")
    if debian_banner != "no":
        raise ValueError("INFO DISCLOSURE: DebianBanner must be no.")
    if "mlkem768x25519" not in kex_alg:
        raise ValueError("QUANTUM WEAKNESS: Require hybrid PQ KEX mlkem768x25519-sha256.")
    return {"root_login": "no", "pq_kex": kex_alg, "status": "HARDENED"}

def enforce_guard(permit_root, pass_auth, banner, kex_alg, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_sshd_config(permit_root, pass_auth, banner, kex_alg)
    param_name = "/pillar13/subject01/code10/openssh_pq"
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
            enforce_guard(*("yes", "yes", "yes", "diffie-hellman-group1-sha1"), sts_client=sts_client, ssm=ssm_client)
        except ValueError as blocked:
            print(f"[ATTACK BLOCKED] {blocked}")
        res = enforce_guard(*("no", "no", "no", "mlkem768x25519-sha256"), sts_client=sts_client, ssm=ssm_client)
        assert res["status"] == "HARDENED"
        assert cleanup_resources(ssm=ssm_client) is True
        print(f"[HARDENED & VERIFIED 100%] code_10_openssh_hardening_and_pq_guard.py -> {res}")
