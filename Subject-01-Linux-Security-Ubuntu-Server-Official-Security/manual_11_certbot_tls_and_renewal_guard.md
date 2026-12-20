# Manual: `code_11_certbot_tls_and_renewal_guard.py` — Let's Encrypt Certbot TLS Renewal Guard

* **Linked Source Notes:** `Subject-01 -> Notes [8]`

## 1. Architect X-Ray
Audits privkey.pem permissions (0600/0400), checks >= 15 days validity remaining, and verifies snap.certbot.renew.timer.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass privkey_mode='0600', days_left=65, timer_active=True.
* **2. Tightening vs. Relaxation:** Raise threshold to >= 30 days; add hooks in /etc/letsencrypt/renewal-hooks/deploy/.
* **3. Live Execution & Verification:** `python3 code_11_certbot_tls_and_renewal_guard.py | sudo certbot renew --dry-run`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and revoke compromised certs via certbot revoke.
