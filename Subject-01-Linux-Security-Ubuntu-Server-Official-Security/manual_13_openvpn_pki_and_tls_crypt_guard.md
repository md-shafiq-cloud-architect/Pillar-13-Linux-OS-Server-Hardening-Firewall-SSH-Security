# Manual: `code_13_openvpn_pki_and_tls_crypt_guard.py` — OpenVPN Easy-RSA PKI & tls-crypt Guard

* **Linked Source Notes:** `Subject-01 -> Notes [9]`

## 1. Architect X-Ray
Requires tls-crypt ta.key protection, disables vulnerable comp-lzo compression, and ensures client keys are purged from server.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tls_crypt=True, compression=False, client_key_on_srv=False.
* **2. Tightening vs. Relaxation:** Enable OpenSSL tpm2 provider and CRL; route LAN subnets via push route.
* **3. Live Execution & Verification:** `python3 code_13_openvpn_pki_and_tls_crypt_guard.py | sudo systemctl status openvpn@myserver`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and stop tunnel via sudo systemctl stop openvpn@myserver.
