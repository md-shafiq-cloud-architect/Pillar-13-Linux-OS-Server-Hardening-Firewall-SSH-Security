# Manual: `code_10_openssh_hardening_and_pq_guard.py` — OpenSSH 10.2 & Post-Quantum KEX Guard

* **Linked Source Notes:** `Subject-01 -> Notes [1, 7]`

## 1. Architect X-Ray
Mandates PermitRootLogin no, PasswordAuthentication no, DebianBanner no, and hybrid PQ KEX mlkem768x25519-sha256.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass permit_root='no', pass_auth='no', banner='no', kex_alg='mlkem768x25519-sha256'.
* **2. Tightening vs. Relaxation:** Add AllowGroups sshlogin and TOTP 2FA; backup sshd_config.original.
* **3. Live Execution & Verification:** `python3 code_10_openssh_hardening_and_pq_guard.py | sudo sshd -t`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and restart ssh.service.
