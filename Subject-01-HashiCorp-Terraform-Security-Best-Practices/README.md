![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: HashiCorp Terraform Security — 5 Foundational Practices

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Repository:** `Pillar-16-Terraform-IaC-Secrets-Management-Security`  
**Verified Source Notes:** `Subject-01 -> Notes [1]`

---

## [`code_01_private_module_registry_source_guard.py`](./code_01_private_module_registry_source_guard.py) — Terraform Private Module Registry Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Enforces vetted private module registry or approved mirror sources so unverified public modules cannot inject malicious code.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** export CLOUD_ACCOUNT_ID='123456789012'; pass source='app.terraform.io/corp-org/vpc/aws', vetted=True.
* **2. Tightening vs. Relaxation:** Tighten allowed_prefixes to single internal private registry; disallow direct Git URLs unless vetted.
* **3. Live Execution & Verification:** `python3 code_01_private_module_registry_source_guard.py | grep -rn 'source =' .`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and remove unapproved module references.

---

## [`code_02_module_exact_version_pinning_guard.py`](./code_02_module_exact_version_pinning_guard.py) — Module & Provider Exact Version Pinning Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Requires pessimistic or exact version constraints (e.g., ~> 5.98.0) and immutable commit SHAs because Terraform does not verify module signatures.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ver_str='~> 5.98.0' and git_pinned=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten to exact '= x.y.z' pins for production root modules; allow '~> x.y.0' for patch updates.
* **3. Live Execution & Verification:** `python3 code_02_module_exact_version_pinning_guard.py | terraform version`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and lock module versions immediately.

---

## [`code_03_dependency_lock_hcl_checksum_guard.py`](./code_03_dependency_lock_hcl_checksum_guard.py) — Dependency Lock File (.terraform.lock.hcl) Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Ensures .terraform.lock.hcl is committed to VCS with verified GPG signatures and h1:/zh: cryptographic provider checksums.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass committed=True, hashes_ok=True, and gpg_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten CI to fail immediately on any provider checksum mismatch during init.
* **3. Live Execution & Verification:** `python3 code_03_dependency_lock_hcl_checksum_guard.py | git ls-files .terraform.lock.hcl`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and regenerate clean lockfile from trusted registry.

---

## [`code_04_multi_os_providers_lock_guard.py`](./code_04_multi_os_providers_lock_guard.py) — Cross-Platform Providers Lock & Readonly Init Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Verifies multi-architecture hashes (linux_amd64, darwin_arm64) via 'terraform providers lock' and enforces 'terraform init -lockfile=readonly' in CI.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass platforms=['linux_amd64', 'darwin_arm64', 'windows_amd64'] and readonly_init=True.
* **2. Tightening vs. Relaxation:** Tighten CI pipelines to always pass -lockfile=readonly so pipelines never alter checksums.
* **3. Live Execution & Verification:** `python3 code_04_multi_os_providers_lock_guard.py | terraform init -lockfile=readonly`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and abort CI builds if lockfile modification is attempted.

---

## [`code_05_no_hardcoded_provider_secrets_guard.py`](./code_05_no_hardcoded_provider_secrets_guard.py) — Hardcoded Provider Credentials & TF_VAR Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Blocks hardcoded access keys or passwords in HCL files and requires sensitive = true on credential variables injected via TF_VAR_.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass hcl_text and is_sensitive=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with pre-commit gitleaks/trufflehog hooks blocking any secret string in HCL.
* **3. Live Execution & Verification:** `python3 code_05_no_hardcoded_provider_secrets_guard.py | gitleaks detect --source .`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and rotate any leaked cloud credentials immediately.

---

## [`code_06_provider_least_privilege_scope_guard.py`](./code_06_provider_least_privilege_scope_guard.py) — Provider Least-Privilege Region & ARN Scope Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Blocks wildcard IAM actions/resources on Terraform provider roles and enforces aws:RequestedRegion conditions.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass actions=['s3:CreateBucket'], res_arn='arn:aws:s3:::corp-iac-*', and region_lock=True.
* **2. Tightening vs. Relaxation:** Tighten IAM permissions per workspace to only the exact resource types managed.
* **3. Live Execution & Verification:** `python3 code_06_provider_least_privilege_scope_guard.py | aws iam simulate-principal-policy`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and detach overly broad IAM policies immediately.

---

## [`code_07_separate_plan_apply_credentials_guard.py`](./code_07_separate_plan_apply_credentials_guard.py) — Separate Read-Only Plan & Write Apply Credentials Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Enforces strictly read-only credentials during 'terraform plan' and dedicated scoped write roles during 'terraform apply'.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass phase='plan', role_arn='...tf-plan-readonly', and write_perm=False.
* **2. Tightening vs. Relaxation:** Tighten with TFC_AWS_PLAN_ROLE_ARN and TFC_AWS_APPLY_ROLE_ARN phase separation.
* **3. Live Execution & Verification:** `python3 code_07_separate_plan_apply_credentials_guard.py | terraform plan`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke apply role trust if speculative plans request writes.

---

## [`code_08_dynamic_oidc_provider_auth_guard.py`](./code_08_dynamic_oidc_provider_auth_guard.py) — Dynamic OIDC Provider Credentials Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Replaces static IAM user keys with short-lived OIDC workload identity tokens (TFC_AWS_PROVIDER_AUTH) scoped to specific workspaces.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass oidc_on=True, static_keys=False, and sub_scoped=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten IAM OIDC trust policy 'sub' condition to exact organization, project, workspace, and run_phase.
* **3. Live Execution & Verification:** `python3 code_08_dynamic_oidc_provider_auth_guard.py | aws sts get-caller-identity`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and disable OIDC provider thumbprint/audience on compromise.

---

## [`code_09_vault_dynamic_provider_lease_guard.py`](./code_09_vault_dynamic_provider_lease_guard.py) — HashiCorp Vault Dynamic Provider Lease Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Uses Vault dynamic cloud secrets engines with short TTLs (<= 3600s) and revokes leases immediately after apply completes.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass dynamic_eng=True, ttl_sec=900, and auto_rev=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten lease TTL to <= 900 seconds for rapid apply runs.
* **3. Live Execution & Verification:** `python3 code_09_vault_dynamic_provider_lease_guard.py | vault list sys/leases/lookup/aws/creds`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and force-revoke leases via vault lease revoke -prefix aws/.

---

## [`code_10_ephemeral_resource_and_wo_arg_guard.py`](./code_10_ephemeral_resource_and_wo_arg_guard.py) — Ephemeral Resources & Write-Only (_wo) Zero-State Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Uses ephemeral 'random_password' blocks and write-only '_wo' arguments (e.g., secret_string_wo) so secrets never persist in tfstate.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ephemeral_ok=True, wo_ok=True, and in_state=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten code reviews to ban legacy non-ephemeral random_password resources for secrets.
* **3. Live Execution & Verification:** `python3 code_10_ephemeral_resource_and_wo_arg_guard.py | terraform state pull | grep -i password`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and rotate any secret previously written to state.

---
## [`code_11_ephemeral_input_variable_guard.py`](./code_11_ephemeral_input_variable_guard.py) — Ephemeral Input Variables (ephemeral = true) Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Requires 'ephemeral = true' and no hardcoded defaults on sensitive input variables so values never serialize into saved tfplan files.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass is_eph=True, in_plan=False, and no_default=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with tflint custom rules requiring ephemeral = true on all secret inputs.
* **3. Live Execution & Verification:** `python3 code_11_ephemeral_input_variable_guard.py | terraform show -json tfplan`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and delete any saved binary plan files immediately.

---

## [`code_12_external_secrets_manager_runtime_guard.py`](./code_12_external_secrets_manager_runtime_guard.py) — External Secrets Manager Runtime Fetch Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Fetches secrets dynamically at runtime from vetted external vaults (HashiCorp Vault / AWS Secrets Manager) over TLS with auto-rotation.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass backend='hashicorp-vault', tls_ok=True, and rot_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with short-lived Vault tokens and automated 30-day secret rotation.
* **3. Live Execution & Verification:** `python3 code_12_external_secrets_manager_runtime_guard.py | vault status`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and rotate vault secrets if state drift occurs.

---

## [`code_13_sensitive_output_redaction_guard.py`](./code_13_sensitive_output_redaction_guard.py) — Terraform sensitive() Function & Output Redaction Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Wraps derived connection strings in sensitive(...) with sensitive = true outputs and blocks nonsensitive() bypasses in CI logs.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass wrapped_ok=True, flag_ok=True, and bypass_used=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten static analysis to reject any usage of nonsensitive() on credential expressions.
* **3. Live Execution & Verification:** `python3 code_13_sensitive_output_redaction_guard.py | terraform output`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and purge CI build logs if unredacted output appears.

---

## [`code_14_remote_state_encryption_tls_guard.py`](./code_14_remote_state_encryption_tls_guard.py) — Remote State Encryption-at-Rest (KMS) & TLS Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Blocks committing terraform.tfstate to Git and enforces KMS encryption at rest and TLS in transit on remote state backends.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass in_git=False, kms_ok=True, and tls_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with S3 bucket policies denying unencrypted PutObject and non-HTTPS requests.
* **3. Live Execution & Verification:** `python3 code_14_remote_state_encryption_tls_guard.py | aws s3api get-bucket-encryption --bucket <state-bkt>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and scrub Git history with git-filter-repo if tfstate leaked.

---

## [`code_15_ci_only_state_write_lock_guard.py`](./code_15_ci_only_state_write_lock_guard.py) — CI/HCP-Only Remote State Write & Locking Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Restricts state write permissions strictly to HCP Terraform or CI automation, blocks direct human writes, and enforces state locking.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass writer='hcp-terraform', human_blocked=True, and lock_on=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with S3 native locking / DynamoDB lock tables and IAM deny for human principals.
* **3. Live Execution & Verification:** `python3 code_15_ci_only_state_write_lock_guard.py | terraform force-unlock -help`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and freeze workspace runs if unauthorized state lock appears.

---

## [`code_16_declarative_moved_import_removed_guard.py`](./code_16_declarative_moved_import_removed_guard.py) — Declarative State Refactoring (moved/import/removed) Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Replaces unaudited 'terraform state mv/rm' CLI edits with declarative moved, import, and removed blocks reviewed via PR.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass manual_cli=False, block_type='moved', and reviewed=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten by disabling state-write CLI permissions for all engineers outside break-glass.
* **3. Live Execution & Verification:** `python3 code_16_declarative_moved_import_removed_guard.py | grep -rn 'moved {' .`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and restore prior state version from versioned backend.

---

## [`code_17_workspace_read_outputs_only_rbac_guard.py`](./code_17_workspace_read_outputs_only_rbac_guard.py) — Workspace 'Read Outputs Only' RBAC Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Grants downstream consumer teams 'Read outputs only' workspace access instead of full state read access to prevent metadata leaks.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass perm='read-outputs-only' and raw_read=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten cross-workspace sharing to explicit non-sensitive outputs only.
* **3. Live Execution & Verification:** `python3 code_17_workspace_read_outputs_only_rbac_guard.py | terraform output -json`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and downgrade overly broad team permissions immediately.

---

## [`code_18_sentinel_policy_as_code_guard.py`](./code_18_sentinel_policy_as_code_guard.py) — HashiCorp Sentinel Hard-Mandatory Policy Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Enforces hard-mandatory Sentinel policies blocking public storage buckets and open 0.0.0.0/0 security groups before apply.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass level='hard-mandatory', bucket_ok=True, and sg_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten critical compliance policies to 'hard-mandatory' so soft-mandatory overrides are impossible.
* **3. Live Execution & Verification:** `python3 code_18_sentinel_policy_as_code_guard.py | sentinel test`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and block non-compliant runs at the policy check stage.

---

## [`code_19_opa_rego_policy_enforcement_guard.py`](./code_19_opa_rego_policy_enforcement_guard.py) — Open Policy Agent (OPA) Rego Plan Evaluation Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Evaluates Terraform JSON plans against unit-tested OPA Rego rules in mandatory enforcement mode with zero deny violations.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass mode='mandatory', denies=0, and tested=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten CI pipelines to run 'opa test' and 'opa eval' on every pull request plan.
* **3. Live Execution & Verification:** `python3 code_19_opa_rego_policy_enforcement_guard.py | opa test policies/`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and halt deployment on any Rego deny rule trigger.

---

## [`code_20_hcp_run_tasks_pre_apply_gate_guard.py`](./code_20_hcp_run_tasks_pre_apply_gate_guard.py) — HCP Terraform Run Tasks Pre-Apply Scanner Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Integrates third-party security scanners (Checkov/Snyk) at the pre-apply stage with mandatory enforcement and HMAC signature verification.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass stage='pre_apply', enforcement='mandatory', and hmac_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten Run Tasks to mandatory pre-apply stage with strict HMAC-SHA512 payload verification.
* **3. Live Execution & Verification:** `python3 code_20_hcp_run_tasks_pre_apply_gate_guard.py | checkov -f tfplan.json`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and rotate Run Task HMAC secret key on webhook anomaly.

---
