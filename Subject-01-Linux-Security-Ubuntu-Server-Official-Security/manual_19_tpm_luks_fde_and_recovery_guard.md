# Manual: `code_19_tpm_luks_fde_and_recovery_guard.py` — TPM 2.0 LUKS FDE & Recovery Key Guard

* **Linked Source Notes:** `Subject-01 -> Notes [13, 15]`

## 1. Architect X-Ray
Confirms LUKS full disk encryption is bound to TPM 2.0 PCR 7 (Secure Boot) and verifies offline recovery key escrow.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass luks_enc=True, pcrs=[0, 7], escrowed=True.
* **2. Tightening vs. Relaxation:** Bind PCRs 0, 2, 4, 7; store recovery keys in offline hardware vault.
* **3. Live Execution & Verification:** `python3 code_19_tpm_luks_fde_and_recovery_guard.py | sudo cryptsetup luksDump /dev/sda2`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and wipe TPM slots via systemd-cryptenroll --wipe-slot=tpm2.
