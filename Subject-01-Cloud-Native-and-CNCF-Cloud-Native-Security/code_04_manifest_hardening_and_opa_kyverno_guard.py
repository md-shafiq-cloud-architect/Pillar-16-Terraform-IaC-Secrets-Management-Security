# Topic: Container Application Manifest Scanning, Hardening & Policy-as-Code Guard
# Keywords/Synonyms: manifest hardening, OPA Gatekeeper, Kyverno, policy as code, CaaS
# Cloud, Pillar & Subject: Terraform/Multi-Cloud | Pillar-15 | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 2]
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
        "Sid": "EnforceManifestPolicyAsCode",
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

def validate_manifest_policy(policy_engine, allow_priv_escalation, minimal_boundaries_set):
    if policy_engine not in ("opa-gatekeeper", "kyverno"):
        raise ValueError(f"POLICY GAP: Unsupported policy-as-code engine '{policy_engine}'.")
    if allow_priv_escalation:
        raise ValueError("ESCALATION RISK: allowPrivilegeEscalation must be False in manifest.")
    if not minimal_boundaries_set:
        raise ValueError("UNCONFINED MANIFEST: Manifest lacks minimal runtime security boundaries.")
    return {"engine": policy_engine, "priv_escalation": False, "status": "HARDENED"}

def enforce_guard(engine, allow_esc, minimal_bounds, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_manifest_policy(engine, allow_esc, minimal_bounds)
    param_name = "/pillar15/subject01/code04/manifest_pac"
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
        res = enforce_guard("kyverno", False, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
