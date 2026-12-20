# Manual: `code_04_ufw_firewall_and_port_guard.py` — UFW Firewall & SSH CIDR Guard

* **Linked Source Notes:** `Subject-01 -> Notes [2]`

## 1. Architect X-Ray
Verifies ufw is active, logging is on, and SSH port 22 restricts ingress to trusted CIDRs instead of 0.0.0.0/0.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ufw_active=True, logging_enabled=True, ssh_cidr='10.20.0.0/24'.
* **2. Tightening vs. Relaxation:** Tighten ssh_cidr to a /32 bastion IP; relax to approved corporate /24.
* **3. Live Execution & Verification:** `python3 code_04_ufw_firewall_and_port_guard.py | sudo ufw status verbose`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and run sudo ufw default deny incoming.
