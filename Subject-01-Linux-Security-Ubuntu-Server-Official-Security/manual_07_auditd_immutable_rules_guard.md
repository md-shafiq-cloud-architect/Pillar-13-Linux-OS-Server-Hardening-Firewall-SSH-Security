# Manual: `code_07_auditd_immutable_rules_guard.py` — auditd Immutable Rules (-e 2) Guard

* **Linked Source Notes:** `Subject-01 -> Notes [4]`

## 1. Architect X-Ray
Confirms auditd is locked in immutable mode (-e 2), watches /etc/passwd, /etc/shadow, /etc/sudoers, and requires ROTATE.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass enabled_flag=2, watched_files list, rotation='ROTATE'.
* **2. Tightening vs. Relaxation:** Add /etc/ssh/sshd_config watches; note -e 2 requires reboot to modify.
* **3. Live Execution & Verification:** `python3 code_07_auditd_immutable_rules_guard.py | sudo auditctl -s`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client); inspect logs via sudo ausearch -k identity.
