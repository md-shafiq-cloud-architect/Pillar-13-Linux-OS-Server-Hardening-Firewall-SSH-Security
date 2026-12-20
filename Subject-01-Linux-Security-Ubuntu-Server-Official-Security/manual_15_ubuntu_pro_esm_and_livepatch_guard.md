# Manual: `code_15_ubuntu_pro_esm_and_livepatch_guard.py` — Ubuntu Pro ESM & Livepatch Guard

* **Linked Source Notes:** `Subject-01 -> Notes [12]`

## 1. Architect X-Ray
Verifies unattended-upgrades, Ubuntu Pro Expanded Security Maintenance (ESM), and Canonical Livepatch kernel hot-patching.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass unattended=True, esm=True, livepatch=True.
* **2. Tightening vs. Relaxation:** Enable FIPS/CIS profiles via usg; schedule reboot windows for kernel updates.
* **3. Live Execution & Verification:** `python3 code_15_ubuntu_pro_esm_and_livepatch_guard.py | sudo pro status`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and detach via sudo pro detach if decommissioning.
