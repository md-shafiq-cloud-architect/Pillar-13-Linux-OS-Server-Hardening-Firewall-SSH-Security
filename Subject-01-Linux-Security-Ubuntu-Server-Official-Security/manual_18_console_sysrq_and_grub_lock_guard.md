# Manual: `code_18_console_sysrq_and_grub_lock_guard.py` — Physical Console, SysRq & GRUB Lock Guard

* **Linked Source Notes:** `Subject-01 -> Notes [14]`

## 1. Architect X-Ray
Verifies ctrl-alt-del.target is masked, kernel.sysrq=0 disables Magic SysRq keys, and GRUB password_pbkdf2 protects boot edits.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass cad_masked=True, sysrq_val=0, grub_locked=True.
* **2. Tightening vs. Relaxation:** Add BIOS/UEFI supervisor password and USBGuard port allowlisting.
* **3. Live Execution & Verification:** `python3 code_18_console_sysrq_and_grub_lock_guard.py | sysctl kernel.sysrq`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and regenerate config via sudo update-grub.
