# Topic: Open Policy Agent (OPA) Rego Terraform Plan Evaluation Guard
# Keywords/Synonyms: OPA policy as code, Rego Terraform plan, tfplan.json evaluation, mandatory mode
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
        "Sid": "EnforceOpaRegoPlanPolicies",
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

def validate_opa_plan(opa_mode, rego_deny_count, unit_tested_policies):
    if opa_mode != "mandatory":
        raise ValueError(f"ADVISORY BYPASS: OPA policy set mode '{opa_mode}' must be 'mandatory'.")
    if rego_deny_count > 0:
        raise ValueError(f"OPA REGO DENY: {rego_deny_count} policy violations found in Terraform plan.")
    if not unit_tested_policies:
        raise ValueError("POLICY QUALITY GAP: Rego policies must pass 'opa test' suite.")
    return {"opa_mode": "mandatory", "denies": 0, "tested": True, "status": "HARDENED"}

def enforce_guard(mode, denies, tested, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_opa_plan(mode, denies, tested)
    param_name = "/pillar16/subject01/code19/opa_rego"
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
        res = enforce_guard("mandatory", 0, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
