# Manual: `code_01_root_lock_and_sudo_rs_guard.py` — Root Account Lock & sudo-rs Guard

* **Linked Source Notes:** `Subject-01 -> Notes [1]`

## 1. Architect X-Ray
Enforces locked root password (root:!), mandates memory-safe sudo-rs over sudo.ws, and blocks wildcard NOPASSWD: ALL rules.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** export CLOUD_ACCOUNT_ID='123456789012'; pass shadow_line, sudo_target, sudoers_text.
* **2. Tightening vs. Relaxation:** Ban all NOPASSWD rules; relax only for specific paths in /etc/sudoers.d/.
* **3. Live Execution & Verification:** `python3 code_01_root_lock_and_sudo_rs_guard.py | sudo passwd -S root`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and run sudo passwd -l root.
