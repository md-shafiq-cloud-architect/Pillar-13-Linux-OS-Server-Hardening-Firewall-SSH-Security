# Manual: `code_09_smartcard_pkcs11_pam_guard.py` — Smart Card PKCS#11 & pam_sss Guard

* **Linked Source Notes:** `Subject-01 -> Notes [6]`

## 1. Architect X-Ray
Validates pam_cert_auth=True, presence of sssd_auth_ca_db.pem, and X.509 <SUBJECT> certmap binding rules.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass pam_cert_auth=True, ca_db_present=True, certmap_rule='<SUBJECT>.*'.
* **2. Tightening vs. Relaxation:** Switch sss-smart-card-required vs optional via pam-auth-update.
* **3. Live Execution & Verification:** `python3 code_09_smartcard_pkcs11_pam_guard.py | p11-kit list-modules`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and remove revoked CA certs.
