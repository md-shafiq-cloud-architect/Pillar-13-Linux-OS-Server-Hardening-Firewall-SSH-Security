# Manual: `code_16_dnssec_and_crypto_policy_guard.py` — DNSSEC & Cryptographic Libraries Guard

* **Linked Source Notes:** `Subject-01 -> Notes [13]`

## 1. Architect X-Ray
Requires DNSSEC=yes in systemd-resolved, enforces TLSv1.2/TLSv1.3 minimum, and blocks legacy RC4/SHA1/3DES ciphers.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass dnssec_mode='yes', min_tls='TLSv1.3', weak_ciphers=False.
* **2. Tightening vs. Relaxation:** Enforce strict DNSSEC=yes and TLSv1.3-only; use allow-downgrade only on legacy DNS.
* **3. Live Execution & Verification:** `python3 code_16_dnssec_and_crypto_policy_guard.py | resolvectl status`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and restart systemd-resolved.
