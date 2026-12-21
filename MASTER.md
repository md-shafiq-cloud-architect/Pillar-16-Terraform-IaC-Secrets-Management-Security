![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# MASTER INDEX — Pillar-16-Terraform-IaC-Secrets-Management-Security

| Subject | Code File | Linked Notes | Primary Security Control |
| :--- | :--- | :--- | :--- |
| `Subject-01` | [`code_01_private_module_registry_source_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_01_private_module_registry_source_guard.py) | `[1]` | Terraform Private Module Registry Guard |
| `Subject-01` | [`code_02_module_exact_version_pinning_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_02_module_exact_version_pinning_guard.py) | `[1]` | Module & Provider Exact Version Pinning Guard |
| `Subject-01` | [`code_03_dependency_lock_hcl_checksum_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_03_dependency_lock_hcl_checksum_guard.py) | `[1]` | Dependency Lock File (.terraform.lock.hcl) Guard |
| `Subject-01` | [`code_04_multi_os_providers_lock_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_04_multi_os_providers_lock_guard.py) | `[1]` | Cross-Platform Providers Lock & Readonly Init Guard |
| `Subject-01` | [`code_05_no_hardcoded_provider_secrets_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_05_no_hardcoded_provider_secrets_guard.py) | `[1]` | Hardcoded Provider Credentials & TF_VAR Guard |
| `Subject-01` | [`code_06_provider_least_privilege_scope_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_06_provider_least_privilege_scope_guard.py) | `[1]` | Provider Least-Privilege Region & ARN Scope Guard |
| `Subject-01` | [`code_07_separate_plan_apply_credentials_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_07_separate_plan_apply_credentials_guard.py) | `[1]` | Separate Read-Only Plan & Write Apply Credentials Guard |
| `Subject-01` | [`code_08_dynamic_oidc_provider_auth_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_08_dynamic_oidc_provider_auth_guard.py) | `[1]` | Dynamic OIDC Provider Credentials Guard |
| `Subject-01` | [`code_09_vault_dynamic_provider_lease_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_09_vault_dynamic_provider_lease_guard.py) | `[1]` | HashiCorp Vault Dynamic Provider Lease Guard |
| `Subject-01` | [`code_10_ephemeral_resource_and_wo_arg_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_10_ephemeral_resource_and_wo_arg_guard.py) | `[1]` | Ephemeral Resources & Write-Only (_wo) Zero-State Guard |
| `Subject-01` | [`code_11_ephemeral_input_variable_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_11_ephemeral_input_variable_guard.py) | `[1]` | Ephemeral Input Variables (ephemeral = true) Guard |
| `Subject-01` | [`code_12_external_secrets_manager_runtime_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_12_external_secrets_manager_runtime_guard.py) | `[1]` | External Secrets Manager Runtime Fetch Guard |
| `Subject-01` | [`code_13_sensitive_output_redaction_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_13_sensitive_output_redaction_guard.py) | `[1]` | Terraform sensitive() Function & Output Redaction Guard |
| `Subject-01` | [`code_14_remote_state_encryption_tls_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_14_remote_state_encryption_tls_guard.py) | `[1]` | Remote State Encryption-at-Rest (KMS) & TLS Guard |
| `Subject-01` | [`code_15_ci_only_state_write_lock_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_15_ci_only_state_write_lock_guard.py) | `[1]` | CI/HCP-Only Remote State Write & Locking Guard |
| `Subject-01` | [`code_16_declarative_moved_import_removed_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_16_declarative_moved_import_removed_guard.py) | `[1]` | Declarative State Refactoring (moved/import/removed) Guard |
| `Subject-01` | [`code_17_workspace_read_outputs_only_rbac_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_17_workspace_read_outputs_only_rbac_guard.py) | `[1]` | Workspace 'Read Outputs Only' RBAC Guard |
| `Subject-01` | [`code_18_sentinel_policy_as_code_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_18_sentinel_policy_as_code_guard.py) | `[1]` | HashiCorp Sentinel Hard-Mandatory Policy Guard |
| `Subject-01` | [`code_19_opa_rego_policy_enforcement_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_19_opa_rego_policy_enforcement_guard.py) | `[1]` | Open Policy Agent (OPA) Rego Plan Evaluation Guard |
| `Subject-01` | [`code_20_hcp_run_tasks_pre_apply_gate_guard.py`](./Subject-01-HashiCorp-Terraform-Security-Best-Practices/code_20_hcp_run_tasks_pre_apply_gate_guard.py) | `[1]` | HCP Terraform Run Tasks Pre-Apply Scanner Guard |
