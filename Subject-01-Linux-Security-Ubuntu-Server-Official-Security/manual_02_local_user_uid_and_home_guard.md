# Manual: `code_02_local_user_uid_and_home_guard.py` — Local User UID & Home 0750 Guard

* **Linked Source Notes:** `Subject-01 -> Notes [1]`

## 1. Architect X-Ray
Audits /etc/passwd so only root holds UID 0, enforces 0750/0700 home permissions, and flags leftover .ssh keys on locked users.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass passwd_entry, home_mode ('0750'/'0700'), locked_user_has_ssh_keys=False.
* **2. Tightening vs. Relaxation:** Tighten homes to 0700; relax to 0750 for group-shared backup agents.
* **3. Live Execution & Verification:** `python3 code_02_local_user_uid_and_home_guard.py | stat -c '%a %n' /home/*`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client), rm -rf ~/.ssh, sudo pkill -f pts/#.
