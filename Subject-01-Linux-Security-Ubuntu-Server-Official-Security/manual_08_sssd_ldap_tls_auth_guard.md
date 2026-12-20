# Manual: `code_08_sssd_ldap_tls_auth_guard.py` — SSSD LDAP START_TLS & 0600 Guard

* **Linked Source Notes:** `Subject-01 -> Notes [5]`

## 1. Architect X-Ray
Enforces 0600 permissions on /etc/sssd/sssd.conf, requires ldap_id_use_start_tls=true, and verifies non-root sssd user.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass conf_mode='0600', id_start_tls=True, svc_user='sssd'.
* **2. Tightening vs. Relaxation:** Enable CRL checks; allow offline login via cache_credentials=True.
* **3. Live Execution & Verification:** `python3 code_08_sssd_ldap_tls_auth_guard.py | getent passwd <user>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and purge cache via sudo sss_cache -E.
