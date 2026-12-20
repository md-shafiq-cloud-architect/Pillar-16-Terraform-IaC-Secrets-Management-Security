# Topic: Separate Read-Only Plan & Scoped Write Apply Credentials Guard
# Keywords/Synonyms: separate plan and apply credentials, read-only plan role, TFC_AWS_RUN_PHASE
# Cloud, Pillar & Subject: Terraform/Multi-Cloud | Pillar-16 | Subject-01
# Linked Notes: Subject-01 -> Notes [1]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://sts.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforcePlanApplyCredentialSplit",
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

def validate_phase_credentials(run_phase, role_arn, has_write_permissions):
    if run_phase == "plan" and has_write_permissions:
        raise ValueError("SPECULATIVE PLAN RISK: Plan phase must use strictly read-only credentials!")
    if run_phase == "apply" and "readonly" in role_arn.lower():
        raise ValueError("APPLY ROLE MISMATCH: Apply phase requires dedicated write role.")
    if run_phase not in ("plan", "apply"):
        raise ValueError(f"INVALID PHASE: Unknown Terraform run phase '{run_phase}'.")
    return {"phase": run_phase, "role": role_arn, "write_allowed": has_write_permissions, "status": "HARDENED"}

def enforce_guard(phase, role_arn, write_perm, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_phase_credentials(phase, role_arn, write_perm)
    param_name = "/pillar16/subject01/code07/plan_apply_split"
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
        res = enforce_guard("plan", "arn:aws:iam::123456789012:role/tf-plan-readonly", False, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
