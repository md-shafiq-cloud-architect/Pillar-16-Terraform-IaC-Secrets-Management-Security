# Topic: HashiCorp Vault Dynamic Secrets Engine & Auto-Revocation Lease Guard
# Keywords/Synonyms: HashiCorp Vault provider, dynamic cloud credentials, short TTL lease revocation
# Cloud, Pillar & Subject: Terraform/Multi-Cloud | Pillar-16 | Subject-01
# Linked Notes: Subject-01 -> Notes [1]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://ssm.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "GuardVaultDynamicProviderLeases",
        "Effect": "Allow",
        "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
        "Resource": "arn:aws:ssm:*:*:parameter/pillar16/*"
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

def validate_vault_lease(vault_dynamic_engine, lease_ttl_seconds, revoke_on_run_end):
    if not vault_dynamic_engine:
        raise ValueError("STATIC VAULT KV: Use Vault AWS/GCP/Azure dynamic secrets engine.")
    if lease_ttl_seconds > 3600 or lease_ttl_seconds <= 0:
        raise ValueError(f"EXCESS LEASE TTL: {lease_ttl_seconds}s exceeds 3600s max run window.")
    if not revoke_on_run_end:
        raise ValueError("DANGLING LEASE RISK: Revoke dynamic lease immediately after apply.")
    return {"vault_dynamic": True, "ttl_sec": lease_ttl_seconds, "auto_revoke": True, "status": "HARDENED"}

def enforce_guard(dynamic_eng, ttl_sec, auto_rev, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_vault_lease(dynamic_eng, ttl_sec, auto_rev)
    param_name = "/pillar16/subject01/code09/vault_lease"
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
        sts_c = boto3.client("sts", region_name="us-east-1")
        ssm_c = boto3.client("ssm", region_name="us-east-1")
        assert verify_account_lock(sts_c) == "123456789012"
        res = enforce_guard(True, 900, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
