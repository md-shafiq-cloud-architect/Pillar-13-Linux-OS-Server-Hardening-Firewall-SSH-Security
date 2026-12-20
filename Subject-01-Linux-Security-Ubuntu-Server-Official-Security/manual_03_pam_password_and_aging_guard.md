# Manual: `code_03_pam_password_and_aging_guard.py` — PAM Password Length & Aging Guard

* **Linked Source Notes:** `Subject-01 -> Notes [1]`

## 1. Architect X-Ray
Requires minlen >= 12 in /etc/pam.d/common-password and caps chage rotation at <= 90 days with >= 7 days warning.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass minlen=14, max_days=90, warn_days=14 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten to minlen=16 and sudo chage -M 60 <user>; relax up to 90 days.
* **3. Live Execution & Verification:** `python3 code_03_pam_password_and_aging_guard.py | sudo chage -l <user>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and lock user via sudo passwd -l <user>.
