# Manual: `code_14_wireguard_psk_and_key_leak_guard.py` — WireGuard PreSharedKey & Split-Key Guard

* **Linked Source Notes:** `Subject-01 -> Notes [10, 11]`

## 1. Architect X-Ray
Mandates PresharedKey (wg genpsk), blocks inline PrivateKey in wg0.conf (use PostUp 0600 file), and audits AllowedIPs ACLs.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass has_psk=True, inline_key=False, allowed_ips='10.100.0.2/32'.
* **2. Tightening vs. Relaxation:** Narrow AllowedIPs to single /32 peer IPs; use 0.0.0.0/0 only for full-tunnel clients.
* **3. Live Execution & Verification:** `python3 code_14_wireguard_psk_and_key_leak_guard.py | sudo wg show`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and bring down tunnel via sudo wg-quick down wg0.
