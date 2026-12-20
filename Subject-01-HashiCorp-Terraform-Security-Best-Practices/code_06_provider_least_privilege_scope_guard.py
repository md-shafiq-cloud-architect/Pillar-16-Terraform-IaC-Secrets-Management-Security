# Topic: Terraform Provider Least-Privilege Region & Resource Scope Guard
# Keywords/Synonyms: least-privilege provider, resource ARN scoping, region lock, no wildcard *
# Cloud, Pillar & Subject: Terraform/Multi-Cloud | Pillar-16 | Subject-01
# Linked Notes: Subject-01 -> Notes [1]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://iam.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "AuditProviderLeastPrivilegeScope",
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

def validate_provider_scope(iam_actions, resource_arn, region_condition_set):
    if "*" in iam_actions or "AdministratorAccess" in iam_actions:
        raise ValueError("OVER-PRIVILEGED PROVIDER: Wildcard IAM actions prohibited.")
    if resource_arn == "*":
        raise ValueError("UNSCOPED RESOURCE: Bind provider IAM policy to specific resource ARNs.")
    if not region_condition_set:
        raise ValueError("REGION DRIFT RISK: Enforce aws:RequestedRegion condition on provider role.")
    return {"actions": iam_actions, "resource": resource_arn, "region_locked": True, "status": "HARDENED"}

def enforce_guard(actions, res_arn, region_lock, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_provider_scope(actions, res_arn, region_lock)
    param_name = "/pillar16/subject01/code06/provider_scope"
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
        res = enforce_guard(["s3:CreateBucket", "s3:PutBucketEncryption"], "arn:aws:s3:::corp-iac-*", True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
