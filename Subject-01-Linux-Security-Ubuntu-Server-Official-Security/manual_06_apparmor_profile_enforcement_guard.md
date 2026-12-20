# Manual: `code_06_apparmor_profile_enforcement_guard.py` — AppArmor MAC Enforcement Guard

* **Linked Source Notes:** `Subject-01 -> Notes [3]`

## 1. Architect X-Ray
Blocks apparmor=0 in GRUB cmdline and verifies zero profiles remain in complain mode or leave network daemons unconfined.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass grub_cmdline, complain_cnt=0, unconfined_cnt=0.
* **2. Tightening vs. Relaxation:** Enforce via sudo aa-enforce /etc/apparmor.d/*; customize in /etc/apparmor.d/local/.
* **3. Live Execution & Verification:** `python3 code_06_apparmor_profile_enforcement_guard.py | sudo apparmor_status`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and reload apparmor.service.
