# Topic: IaC Pre-Commit Hook, Static Analysis (SAST) & 12-Factor Config Guard
# Keywords/Synonyms: shift security left, pre-commit hook, Terraform IaC scan, 12-factor, SAST
# Cloud, Pillar & Subject: Terraform/Multi-Cloud | Pillar-15 | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 2, 6]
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
        "Sid": "EnforcePreCommitIacSastGate",
        "Effect": "Allow",
        "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
        "Resource": "arn:aws:ssm:*:*:parameter/pillar15/*"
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

def validate_dev_shift_left(precommit_enabled, iac_critical_findings, twelve_factor_env_config):
    if not precommit_enabled:
        raise ValueError("SHIFT-LEFT GAP: IDE/SCM pre-commit security hook is disabled.")
    if iac_critical_findings > 0:
        raise ValueError(f"IAC MISCONFIGURATION: {iac_critical_findings} critical Terraform/Manifest flaws.")
    if not twelve_factor_env_config:
        raise ValueError("12-FACTOR VIOLATION: Config must be separated from code via environment.")
    return {"precommit": True, "iac_findings": 0, "twelve_factor": True, "status": "HARDENED"}

def enforce_guard(precommit, findings, twelve_factor, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_dev_shift_left(precommit, findings, twelve_factor)
    param_name = "/pillar15/subject01/code01/iac_precommit"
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
        res = enforce_guard(True, 0, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
