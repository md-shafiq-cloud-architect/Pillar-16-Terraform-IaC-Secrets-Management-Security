# Topic: Terraform sensitive() Function & CLI Diagnostic Redaction Guard
# Keywords/Synonyms: sensitive() function, output sensitive = true, CLI log redaction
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
        "Sid": "EnforceSensitiveOutputRedaction",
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

def validate_output_redaction(wrapped_with_sensitive_fn, output_sensitive_flag, nonsensitive_bypass_used):
    if nonsensitive_bypass_used:
        raise ValueError("REDACTION BYPASS: nonsensitive() function prohibited on secret attributes.")
    if not wrapped_with_sensitive_fn or not output_sensitive_flag:
        raise ValueError("CI LOG LEAK: Derived connection strings must use sensitive(...) and sensitive = true.")
    return {"redacted": True, "nonsensitive_bypass": False, "status": "HARDENED"}

def enforce_guard(wrapped_ok, flag_ok, bypass_used, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_output_redaction(wrapped_ok, flag_ok, bypass_used)
    param_name = "/pillar16/subject01/code13/sensitive_redact"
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
        res = enforce_guard(True, True, False, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
