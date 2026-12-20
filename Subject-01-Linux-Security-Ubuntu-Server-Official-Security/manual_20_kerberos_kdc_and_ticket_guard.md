# Manual: `code_20_kerberos_kdc_and_ticket_guard.py` — Kerberos KDC Realm & TGT Lifetime Guard

* **Linked Source Notes:** `Subject-01 -> Notes [13, 16]`

## 1. Architect X-Ray
Validates uppercase Kerberos Realm naming, caps TGT lifetime at <= 12 hours, and blocks weak DES/RC4 enctypes.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass realm='EXAMPLE.' + 'COM', tgt_hours=8, weak_disabled=True.
* **2. Tightening vs. Relaxation:** Tighten TGT lifetime to <= 4 hours and enforce renewable_lifetime caps.
* **3. Live Execution & Verification:** `python3 code_20_kerberos_kdc_and_ticket_guard.py | klist`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and destroy active tickets via kdestroy.
