# Subject-01: Cloud Native & CNCF Cloud Native Security (Whitepaper v2)

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Repository:** `Pillar-16-Terraform-IaC-Secrets-Management-Security`  
**Verified Source Notes:** `Subject-01 -> Notes [1..6]`

---

## [`code_01_iac_precommit_and_sast_guard.py`](./code_01_iac_precommit_and_sast_guard.py) — IaC Pre-Commit Hook & SAST Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 2, 6]`

### Architect X-Ray
Enforces IDE/SCM pre-commit security hooks, blocks critical Terraform/IaC flaws early, and validates 12-factor config separation.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** export CLOUD_ACCOUNT_ID='123456789012'; pass precommit=True, findings=0, twelve_factor=True.
* **2. Tightening vs. Relaxation:** Tighten with OPA/Checkov pre-commit hooks blocking medium findings; never bypass with --no-verify.
* **3. Live Execution & Verification:** `python3 code_01_iac_precommit_and_sast_guard.py | checkov -d .`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revert non-compliant IaC commits.

---

## [`code_02_four_eyes_pr_review_guard.py`](./code_02_four_eyes_pr_review_guard.py) — Four-Eyes PR Review & Test Pyramid Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 6]`

### Architect X-Ray
Mandates at least 2 independent human reviewers, blocks self-merges, and requires unit, fuzzing, and smoke security tests.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass reviewers=2, block_self=True, and tests_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with CODEOWNERS security-team sign-off on IAM and network modules.
* **3. Live Execution & Verification:** `python3 code_02_four_eyes_pr_review_guard.py | git log -n 5 --show-signature`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and lock branch protection rules immediately.

---

## [`code_03_ci_pipeline_hsm_and_attestation_guard.py`](./code_03_ci_pipeline_hsm_and_attestation_guard.py) — Isolated CI Pipeline & HSM Signing Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 6]`

### Architect X-Ray
Isolates CI runners by workload sensitivity, protects signing keys in HSM/KMS, and requires signed build + test attestations.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass isolated_ci=True, hsm_keys=True, and dual_att=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with ephemeral single-use CI runners and hardware-backed KMS signing keys.
* **3. Live Execution & Verification:** `python3 code_03_ci_pipeline_hsm_and_attestation_guard.py | aws kms list-keys`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke compromised CI runner tokens immediately.

---

## [`code_04_manifest_hardening_and_opa_kyverno_guard.py`](./code_04_manifest_hardening_and_opa_kyverno_guard.py) — Manifest Hardening & Policy-as-Code Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 2]`

### Architect X-Ray
Enforces OPA Gatekeeper or Kyverno policy-as-code, blocks allowPrivilegeEscalation, and locks minimal runtime security boundaries.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass engine='kyverno', allow_esc=False, and minimal_bounds=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten admission webhooks to Enforce mode across all production namespaces.
* **3. Live Execution & Verification:** `python3 code_04_manifest_hardening_and_opa_kyverno_guard.py | kubectl get clusterpolicies`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and quarantine non-compliant workloads.

---

## [`code_05_registry_staging_mtls_and_checksum_guard.py`](./code_05_registry_staging_mtls_and_checksum_guard.py) — Registry Staging mTLS & Cache Checksum Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 3]`

### Architect X-Ray
Enforces mTLS transport for registry staging promotion (dev -> staging -> prod) and verifies cache checksums against poisoning.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass mtls=True, staged=True, and cache_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with strict promotion gates blocking direct pushes to production registries.
* **3. Live Execution & Verification:** `python3 code_05_registry_staging_mtls_and_checksum_guard.py | curl -I https://<registry>/v2/`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and purge poisoned registry cache layers.

---

## [`code_06_artifact_signing_and_encryption_guard.py`](./code_06_artifact_signing_and_encryption_guard.py) — Artifact Signing, Encryption & Key Revocation Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 3, 6]`

### Architect X-Ray
Requires valid cryptographic signatures, encrypts sensitive images for geo-fencing/IP protection, and blocks revoked signing keys.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass sig_ok=True, enc_ok=True, and key_revoked=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with automated CRL/OCSP revocation checks at admission time.
* **3. Live Execution & Verification:** `python3 code_06_artifact_signing_and_encryption_guard.py | cosign verify <image>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke compromised signing keys immediately.

---

## [`code_07_preflight_binary_authorization_guard.py`](./code_07_preflight_binary_authorization_guard.py) — Pre-Flight Deployment Binary Authorization Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 2, 6]`

### Architect X-Ray
Validates binary authorization signatures, host OS patch posture, and attached network policies before production deployment.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass bin_auth=True, host_ok=True, and netpol_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten pre-flight gates to block deployments if any host has unpatched critical CVEs.
* **3. Live Execution & Verification:** `python3 code_07_preflight_binary_authorization_guard.py | kubectl get validatingwebhookconfigurations`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and roll back unauthorized deployments.

---

## [`code_08_observability_and_ebpf_telemetry_guard.py`](./code_08_observability_and_ebpf_telemetry_guard.py) — Cloud-Native Observability & Immutable Audit Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 2, 3, 6]`

### Architect X-Ray
Enforces TLS on OpenTelemetry pipelines, ships API audit logs to an external immutable sink, and runs behavioral anomaly baselines.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tel_tls=True, imm_logs=True, and anomaly_on=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with WORM S3 Object Lock audit buckets and real-time SIEM alerting.
* **3. Live Execution & Verification:** `python3 code_08_observability_and_ebpf_telemetry_guard.py | kubectl logs -n kube-system -l component=kube-apiserver`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and preserve audit snapshots before pod termination.

---

## [`code_09_confidential_compute_tee_guard.py`](./code_09_confidential_compute_tee_guard.py) — Confidential Containers & CPU TEE Enclave Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 2, 3]`

### Architect X-Ray
Protects data-in-use for regulated financial workloads using hardware CPU Trusted Execution Environments (TEE) and memory encryption.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tier='regulated-financial', tee_on=True, and mem_enc=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with remote TEE attestation before releasing decryption keys to enclaves.
* **3. Live Execution & Verification:** `python3 code_09_confidential_compute_tee_guard.py | dmesg | grep -i -E 'sev|tdx|sgx'`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and terminate unattested enclave pods.

---

## [`code_10_control_plane_cert_rotation_guard.py`](./code_10_control_plane_cert_rotation_guard.py) — Control Plane Isolation & Auto Cert Rotation Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 3]`

### Architect X-Ray
Isolates control plane from data plane workloads, caps certificate TTL at <= 90 days, and enforces automated PKI rotation.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass isolated=True, ttl_days=30, and auto_rot=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten certificate lifetimes to <= 30 days via cert-manager automated renewal.
* **3. Live Execution & Verification:** `python3 code_10_control_plane_cert_rotation_guard.py | kubeadm certs check-expiration`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and rotate compromised control-plane CAs immediately.

---
## [`code_11_external_kms_secrets_injection_guard.py`](./code_11_external_kms_secrets_injection_guard.py) — External KMS Secrets Encryption & CSI Injection Guard
**Linked Source Notes:** `Subject-01 -> Notes [3]`

### Architect X-Ray
Blocks plain base64 secrets in etcd, requires external KMS/HSM encryption, and mounts secrets dynamically via CSI drivers.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass plain_b64=False, kms_ok=True, and csi_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with KMS envelope encryption on etcd and short-lived Vault dynamic leases.
* **3. Live Execution & Verification:** `python3 code_11_external_kms_secrets_injection_guard.py | kubectl get secretproviderclasses -A`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke leased secrets immediately.

---

## [`code_12_service_mesh_spiffe_mtls_guard.py`](./code_12_service_mesh_spiffe_mtls_guard.py) — Service Mesh SPIFFE/SPIRE & STRICT mTLS Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 3, 5]`

### Architect X-Ray
Eliminates implicit IP trust per NIST SP 800-204 by enforcing cryptographic SPIFFE/SPIRE identities and STRICT service mesh mTLS.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass spiffe_ok=True, mtls_mode='STRICT', and ip_trust_off=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with L7 AuthorizationPolicies restricting service-to-service HTTP/gRPC methods.
* **3. Live Execution & Verification:** `python3 code_12_service_mesh_spiffe_mtls_guard.py | kubectl get peerauthentication -A`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke compromised SPIFFE SVIDs.

---

## [`code_13_ebpf_falco_runtime_syscall_guard.py`](./code_13_ebpf_falco_runtime_syscall_guard.py) — eBPF Falco Runtime Syscall & Trojan Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 3, 5]`

### Architect X-Ray
Runs eBPF kernel sensors (Falco/Tetragon) alongside seccomp filters to detect logic-bomb trojans and anomalous syscalls.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ebpf_ok=True, seccomp_ok=True, and anomalies=0 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with Tetragon inline kernel enforcement killing processes on forbidden syscalls.
* **3. Live Execution & Verification:** `python3 code_13_ebpf_falco_runtime_syscall_guard.py | kubectl logs -n falco -l app=falco`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and isolate pods triggering critical syscall alerts.

---

## [`code_14_serverless_faas_egress_input_guard.py`](./code_14_serverless_faas_egress_input_guard.py) — Serverless FaaS Allowlist, Egress & Input Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 3]`

### Architect X-Ray
Enforces signed FaaS deployment packages, restricts outbound egress via VPC firewalls, and validates input schemas against SQLi.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass signed_ok=True, egress_ok=True, and schema_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with per-function least-privilege IAM roles and reserved concurrency caps.
* **3. Live Execution & Verification:** `python3 code_14_serverless_faas_egress_input_guard.py | aws lambda get-function-configuration --function-name <fn>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and throttle compromised functions to zero concurrency.

---

## [`code_15_storage_stack_opal_erasure_guard.py`](./code_15_storage_stack_opal_erasure_guard.py) — Storage Stack AES-XTS & OPAL Secure Erasure Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 6]`

### Architect X-Ray
Enforces TLS in transit, AES-XTS encryption with CMK/BYOK at rest, encrypted cache tiers, and OPAL SSD secure erasure.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass transit_ok=True, cmk_ok=True, and opal_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with customer-managed KMS keys and automated cryptographic media sanitization.
* **3. Live Execution & Verification:** `python3 code_15_storage_stack_opal_erasure_guard.py | sedutil-cli --scan`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and execute OPAL PSID revert/erasure on decommission.

---

## [`code_16_persistent_volume_namespace_acl_guard.py`](./code_16_persistent_volume_namespace_acl_guard.py) — Persistent Volume Namespace ACL & No-NFSv3 Guard
**Linked Source Notes:** `Subject-01 -> Notes [3]`

### Architect X-Ray
Enforces namespace isolation on PersistentVolumes and blocks raw NFSv3 (UID/GID only) in favor of encrypted/authenticated protocols.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ns_ok=True, protocol='csi-ebs-encrypted', and acl_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with ReadWriteOncePod access mode and KMS-encrypted CSI storage classes.
* **3. Live Execution & Verification:** `python3 code_16_persistent_volume_namespace_acl_guard.py | kubectl get pv,pvc -A`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and set PersistentVolume reclaimPolicy to Retain for forensics.

---

## [`code_17_ephemeral_iam_abac_and_in_memory_cred_guard.py`](./code_17_ephemeral_iam_abac_and_in_memory_cred_guard.py) — Ephemeral IAM, ABAC & In-Memory Secrets Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Caps token lifetimes at <= 60 minutes, blocks secrets in plain environment variables in favor of tmpfs memory mounts, and enforces ABAC.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ttl_min=15, env_secrets=False, and abac_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten token TTLs to <= 15 minutes using OIDC federation and tmpfs volume mounts.
* **3. Live Execution & Verification:** `python3 code_17_ephemeral_iam_abac_and_in_memory_cred_guard.py | kubectl get sa -A`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke active OIDC/STS sessions immediately.

---

## [`code_18_anti_ransomware_immutable_backup_guard.py`](./code_18_anti_ransomware_immutable_backup_guard.py) — Cloud-Native Anti-Ransomware & Object Lock Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Protects against RansomCloud attacks using WORM Object Lock versioning, air-gapped offsite backups, and FIPS 140-3 KMS key protection.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass obj_lock=True, offsite_ok=True, and fips_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with Compliance-mode Object Lock preventing even root users from deleting backups.
* **3. Live Execution & Verification:** `python3 code_18_anti_ransomware_immutable_backup_guard.py | aws s3api get-object-lock-configuration --bucket <bucket>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and restore clean snapshots into an isolated recovery VPC.

---

## [`code_19_sbom_vex_slsa_supply_chain_guard.py`](./code_19_sbom_vex_slsa_supply_chain_guard.py) — Supply Chain SBOM, VEX & SLSA Level 3 Guard
**Linked Source Notes:** `Subject-01 -> Notes [5, 6]`

### Architect X-Ray
Requires SPDX/CycloneDX SBOMs, signed VEX exploitability documents, and SLSA Level >= 3 build provenance attestations.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass sbom_fmt='CycloneDX', vex_ok=True, and slsa_lvl=3 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten admission gates to quarantine dependencies with exploitable VEX status.
* **3. Live Execution & Verification:** `python3 code_19_sbom_vex_slsa_supply_chain_guard.py | syft <image> -o cyclonedx-json`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and block vulnerable artifacts across all clusters.

---

## [`code_20_gitops_gpg_signed_commit_and_dora_guard.py`](./code_20_gitops_gpg_signed_commit_and_dora_guard.py) — GitOps GPG-Signed Commits & EU DORA Audit Guard
**Linked Source Notes:** `Subject-01 -> Notes [5]`

### Architect X-Ray
Mandates GPG-signed GitOps commits, disables force-pushes, and verifies multi-cloud exit plans & audit rights per EU DORA/EBA.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass gpg_ok=True, no_force=True, and dora_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten GitOps controllers (ArgoCD/Flux) to reject unsigned commits automatically.
* **3. Live Execution & Verification:** `python3 code_20_gitops_gpg_signed_commit_and_dora_guard.py | git verify-commit HEAD`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and freeze automated GitOps sync on unsigned drift.

---
