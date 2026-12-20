# Manual: `code_12_private_ca_and_trust_store_guard.py` — Manual OpenSSL CA & Trust Store Guard

* **Linked Source Notes:** `Subject-01 -> Notes [8]`

## 1. Architect X-Ray
Enforces 0400 permissions on cakey.pem, requires .crt extension in /usr/local/share/ca-certificates/, and validates PEM format.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ca_key_mode='0400', cert_ext='internal-root-ca.crt', pem_valid=True.
* **2. Tightening vs. Relaxation:** Store root CA key in offline HSM/TPM; convert DER to PEM before installing.
* **3. Live Execution & Verification:** `python3 code_12_private_ca_and_trust_store_guard.py | sudo update-ca-certificates`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client); remove untrusted CA and run update-ca-certificates --fresh.
