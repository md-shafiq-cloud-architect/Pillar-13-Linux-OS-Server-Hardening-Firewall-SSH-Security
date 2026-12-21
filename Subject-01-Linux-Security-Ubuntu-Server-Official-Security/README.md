![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: Linux Security — Ubuntu Server Official Security (26.04 LTS / 25.10)

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Repository:** `Pillar-13-Linux-OS-Server-Hardening-Firewall-SSH-Security`  
**Verified Source Notes:** `Subject-01 -> Notes [1..16]`

---

## `code_01_root_lock_and_sudo_rs_guard.py` — Root Account Lock & sudo-rs Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Enforces a locked root password (root:!), mandates memory-safe sudo-rs over legacy sudo.ws, and rejects wildcard NOPASSWD: ALL rules. It stops direct root brute-force attacks and C memory-corruption privilege escalations, though legacy scripts using sudoreplay I/O logging need --prompt adjustments.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** export CLOUD_ACCOUNT_ID='123456789012'; pass shadow_line, sudo_target, and sudoers_text.
* **2. Tightening vs. Relaxation:** Tighten by banning all NOPASSWD rules; relax only for specific command paths in /etc/sudoers.d/.
* **3. Live Execution & Verification:** `python3 code_01_root_lock_and_sudo_rs_guard.py | Host check: sudo passwd -S root && sudo -V`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and lock root via sudo passwd -l root.

---

## `code_02_local_user_uid_and_home_guard.py` — Local User UID & Home 0750 Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Audits /etc/passwd so only root holds UID 0, enforces 0750/0700 home permissions for regular users (UID 1000-59999), and flags leftover ~/.ssh/authorized_keys on locked accounts. It prevents hidden UID-0 backdoors and ghost SSH key logins after password lockouts.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass passwd_entry, home_mode ('0750'/'0700'), and locked_user_has_ssh_keys=False.
* **2. Tightening vs. Relaxation:** Tighten home directories to 0700 for strict isolation; relax to 0750 for group-shared backup agents.
* **3. Live Execution & Verification:** `python3 code_02_local_user_uid_and_home_guard.py | Host check: stat -c '%a %n' /home/*`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client), delete keys via rm -rf ~/.ssh, and drop sessions via sudo pkill -f pts/#.

---

## `code_03_pam_password_and_aging_guard.py` — PAM Password Length & Aging Guard
**Linked Source Notes:** `Subject-01 -> Notes [1]`

### Architect X-Ray
Requires minimum password length >= 12 in /etc/pam.d/common-password and caps chage rotation at <= 90 days with at least a 7-day warning window. It stops offline hash cracking and stale credential reuse at the cost of periodic user resets.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass minlen=14, max_days=90, and warn_days=14 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten to minlen=16 and sudo chage -M 60 <user>; relax max_days up to 90 for service-admin accounts.
* **3. Live Execution & Verification:** `python3 code_03_pam_password_and_aging_guard.py | Host check: sudo chage -l <username>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and lock compromised accounts via sudo passwd -l <username>.

---

## `code_04_ufw_firewall_and_port_guard.py` — UFW Firewall & SSH CIDR Guard
**Linked Source Notes:** `Subject-01 -> Notes [2]`

### Architect X-Ray
Verifies ufw is active, firewall logging is enabled, and SSH port 22 restricts ingress to trusted administrative CIDRs instead of 0.0.0.0/0. It mitigates internet-wide port scans and brute-force floods while requiring VPN access for roaming admins.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ufw_active=True, logging_enabled=True, and trusted ssh_cidr (e.g., 10.20.0.0/24).
* **2. Tightening vs. Relaxation:** Tighten ssh_cidr to a single /32 bastion IP; relax to an approved corporate /24 subnet.
* **3. Live Execution & Verification:** `python3 code_04_ufw_firewall_and_port_guard.py | Host check: sudo ufw status verbose`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and enforce emergency block via sudo ufw default deny incoming.

---

## `code_05_ip_masquerading_and_nat_guard.py` — IP Masquerading & NAT Gateway Guard
**Linked Source Notes:** `Subject-01 -> Notes [2]`

### Architect X-Ray
Validates net.ipv4.ip_forward=1, restricts NAT MASQUERADE source CIDRs to private subnets, and verifies the mandatory COMMIT keyword in /etc/ufw/before.rules. It blocks open NAT proxy abuse while preserving stateful conntrack routing.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ip_forward=1, private nat_cidr ('192.168.10.0/24'), and has_commit=True.
* **2. Tightening vs. Relaxation:** Tighten by restricting NAT source to specific VLAN subnets; relax only for approved internal bridges.
* **3. Live Execution & Verification:** `python3 code_05_ip_masquerading_and_nat_guard.py | Host check: sudo iptables -t nat -L POSTROUTING -v`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and flush NAT rules via sudo iptables -t nat -F POSTROUTING.

---

## `code_06_apparmor_profile_enforcement_guard.py` — AppArmor MAC Enforcement Guard
**Linked Source Notes:** `Subject-01 -> Notes [3]`

### Architect X-Ray
Blocks apparmor=0 in GRUB kernel parameters and verifies zero profiles remain in complain mode or leave network daemons unconfined. It contains zero-day RCE exploits within strict path and capability boundaries.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass grub_cmdline, complain_cnt=0, and unconfined_cnt=0 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten via sudo aa-enforce /etc/apparmor.d/*; customize safely in /etc/apparmor.d/local/.
* **3. Live Execution & Verification:** `python3 code_06_apparmor_profile_enforcement_guard.py | Host check: sudo apparmor_status`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and reload profiles via sudo systemctl reload apparmor.service.

---

## `code_07_auditd_immutable_rules_guard.py` — auditd Immutable Rules (-e 2) Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Confirms auditd is locked in immutable mode (-e 2), watches /etc/passwd, /etc/shadow, and /etc/sudoers for write/attribute changes, and requires ROTATE log action. It preserves tamper-proof forensic trails tied to original auid login IDs.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass enabled_flag=2, watched_files list, and rotation='ROTATE' into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten by adding /etc/ssh/sshd_config watches; note -e 2 requires a host reboot to modify rules.
* **3. Live Execution & Verification:** `python3 code_07_auditd_immutable_rules_guard.py | Host check: sudo auditctl -s && sudo auditctl -l`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client); inspect forensic events via sudo ausearch -k identity -i.

---

## `code_08_sssd_ldap_tls_auth_guard.py` — SSSD LDAP START_TLS & 0600 Guard
**Linked Source Notes:** `Subject-01 -> Notes [5]`

### Architect X-Ray
Enforces strict 0600 permissions on /etc/sssd/sssd.conf, requires ldap_id_use_start_tls=true for directory lookups, and verifies SSSD runs under the unprivileged sssd user (Ubuntu 26.04 default) rather than root.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass conf_mode='0600', id_start_tls=True, and svc_user='sssd' into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with certificate revocation checking (CRL); allow offline auth via cache_credentials=True.
* **3. Live Execution & Verification:** `python3 code_08_sssd_ldap_tls_auth_guard.py | Host check: ldapwhoami -x -ZZ -H ldap://https://example.com`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and clear cached credentials via sudo sss_cache -E.

---

## `code_09_smartcard_pkcs11_pam_guard.py` — Smart Card PKCS#11 & pam_sss Guard
**Linked Source Notes:** `Subject-01 -> Notes [6]`

### Architect X-Ray
Validates pam_cert_auth=True in SSSD PAM config, verifies sssd_auth_ca_db.pem trust anchor presence, and enforces X.509 <SUBJECT> certmap binding rules for hardware two-factor authentication.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass pam_cert_auth=True, ca_db_present=True, and certmap_rule ('<SUBJECT>.*').
* **2. Tightening vs. Relaxation:** Tighten with pam-auth-update --enable sss-smart-card-required; relax with sss-smart-card-optional.
* **3. Live Execution & Verification:** `python3 code_09_smartcard_pkcs11_pam_guard.py | Host check: p11-kit list-modules`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and remove revoked CA certs from /etc/sssd/pki/sssd_auth_ca_db.pem.

---

## `code_10_openssh_hardening_and_pq_guard.py` — OpenSSH 10.2 & Post-Quantum KEX Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 7]`

### Architect X-Ray
Mandates PermitRootLogin no, PasswordAuthentication no, DebianBanner no, and hybrid post-quantum key exchange mlkem768x25519-sha256 in OpenSSH 10.2 while banning legacy DSA keys.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass permit_root='no', pass_auth='no', banner='no', and kex_alg='mlkem768x25519-sha256'.
* **2. Tightening vs. Relaxation:** Tighten with AllowGroups sshlogin and TOTP 2FA; keep backup sshd_config.original before edits.
* **3. Live Execution & Verification:** `python3 code_10_openssh_hardening_and_pq_guard.py | Host check: sudo sshd -t && sudo systemctl status ssh`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and restart ssh.service after reverting bad snippets in sshd_config.d/.

---
## `code_11_certbot_tls_and_renewal_guard.py` — Let's Encrypt Certbot TLS Renewal Guard
**Linked Source Notes:** `Subject-01 -> Notes [8]`

### Architect X-Ray
Audits privkey.pem permissions (0600 or 0400), checks >= 15 days of certificate validity remaining, and verifies snap.certbot.renew.timer is active to prevent unexpected TLS outages.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass privkey_mode='0600', days_left=65, and timer_active=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten renewal threshold to >= 30 days; add deploy hooks in /etc/letsencrypt/renewal-hooks/deploy/.
* **3. Live Execution & Verification:** `python3 code_11_certbot_tls_and_renewal_guard.py | Host check: sudo certbot renew --dry-run`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and revoke compromised certs via sudo certbot revoke.

---

## `code_12_private_ca_and_trust_store_guard.py` — Manual OpenSSL CA & Trust Store Guard
**Linked Source Notes:** `Subject-01 -> Notes [8]`

### Architect X-Ray
Enforces 0400 permissions on root cakey.pem, requires .crt file extension inside /usr/local/share/ca-certificates/, and validates PEM encoding (rejecting raw DER files ignored by update-ca-certificates).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ca_key_mode='0400', cert_ext='internal-root-ca.crt', and pem_valid=True.
* **2. Tightening vs. Relaxation:** Tighten CA key storage onto offline HSM/TPM; convert DER via openssl x509 -inform der -outform pem.
* **3. Live Execution & Verification:** `python3 code_12_private_ca_and_trust_store_guard.py | Host check: sudo update-ca-certificates`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client); purge untrusted CA via rm and sudo update-ca-certificates --fresh.

---

## `code_13_openvpn_pki_and_tls_crypt_guard.py` — OpenVPN Easy-RSA PKI & tls-crypt Guard
**Linked Source Notes:** `Subject-01 -> Notes [9]`

### Architect X-Ray
Requires tls-crypt ta.key control-channel protection, disables vulnerable comp-lzo compression (VORACLE mitigation), and ensures client private keys are removed from the VPN server.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tls_crypt=True, compression=False, and client_key_on_srv=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with OpenSSL tpm2 provider and CRL revocation; route LAN subnets via push route directives.
* **3. Live Execution & Verification:** `python3 code_13_openvpn_pki_and_tls_crypt_guard.py | Host check: sudo systemctl status openvpn@myserver`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and stop tunnel via sudo systemctl stop openvpn@myserver.

---

## `code_14_wireguard_psk_and_key_leak_guard.py` — WireGuard PreSharedKey & Split-Key Guard
**Linked Source Notes:** `Subject-01 -> Notes [10, 11]`

### Architect X-Ray
Mandates symmetric PresharedKey (wg genpsk), blocks inline PrivateKey strings in wg0.conf (requiring PostUp loading from a separate 0600 file), and audits AllowedIPs routing ACLs.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass has_psk=True, inline_key=False, and allowed_ips='10.100.0.2/32' into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten AllowedIPs to single /32 peer IPs; use 0.0.0.0/0 only for full-tunnel default gateway clients.
* **3. Live Execution & Verification:** `python3 code_14_wireguard_psk_and_key_leak_guard.py | Host check: sudo wg show`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and tear down interface immediately via sudo wg-quick down wg0.

---

## `code_15_ubuntu_pro_esm_and_livepatch_guard.py` — Ubuntu Pro ESM & Livepatch Guard
**Linked Source Notes:** `Subject-01 -> Notes [12]`

### Architect X-Ray
Verifies unattended-upgrades, Ubuntu Pro Expanded Security Maintenance (ESM) for 10-year Universe/Main coverage, and Canonical Livepatch kernel hot-patching without reboots.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass unattended=True, esm=True, and livepatch=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with FIPS/CIS compliance profiles via usg; schedule automatic reboot windows for non-livepatch updates.
* **3. Live Execution & Verification:** `python3 code_15_ubuntu_pro_esm_and_livepatch_guard.py | Host check: sudo pro status && canonical-livepatch status`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and detach subscription if decommissioning via sudo pro detach.

---

## `code_16_dnssec_and_crypto_policy_guard.py` — DNSSEC & Cryptographic Libraries Guard
**Linked Source Notes:** `Subject-01 -> Notes [13]`

### Architect X-Ray
Requires DNSSEC=yes in systemd-resolved to block DNS spoofing, enforces TLSv1.2 or TLSv1.3 minimum protocol versions, and blocks legacy RC4/SHA1/3DES ciphers across OpenSSL/GnuTLS.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass dnssec_mode='yes', min_tls='TLSv1.3', and weak_ciphers=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten to strict DNSSEC=yes and TLSv1.3-only; use allow-downgrade only on legacy split-horizon DNS.
* **3. Live Execution & Verification:** `python3 code_16_dnssec_and_crypto_policy_guard.py | Host check: resolvectl status`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and restart resolver via sudo systemctl restart systemd-resolved.

---

## `code_17_kernel_sysctl_and_trust_zone_guard.py` — Kernel SYN Cookies, ASLR & Yama Guard
**Linked Source Notes:** `Subject-01 -> Notes [13]`

### Architect X-Ray
Enforces net.ipv4.tcp_syncookies=1, full ASLR (kernel.randomize_va_space=2), and Yama ptrace_scope >= 1 to harden userspace-to-kernel trust boundaries against flood and memory exploits.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass syn_cookies=1, aslr_level=2, and ptrace_scope=1 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten to kernel.yama.ptrace_scope=2 (admin-only ptrace) and disable unprivileged BPF.
* **3. Live Execution & Verification:** `python3 code_17_kernel_sysctl_and_trust_zone_guard.py | Host check: sysctl net.ipv4.tcp_syncookies kernel.randomize_va_space kernel.yama.ptrace_scope`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and reload hardened sysctl defaults via sudo sysctl --system.

---

## `code_18_console_sysrq_and_grub_lock_guard.py` — Physical Console, SysRq & GRUB Lock Guard
**Linked Source Notes:** `Subject-01 -> Notes [14]`

### Architect X-Ray
Verifies ctrl-alt-del.target is masked, kernel.sysrq=0 disables Magic SysRq keys, and GRUB superuser password_pbkdf2 prevents unauthorized single-user boot edits.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass cad_masked=True, sysrq_val=0, and grub_locked=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with BIOS/UEFI supervisor password and USBGuard port allowlisting.
* **3. Live Execution & Verification:** `python3 code_18_console_sysrq_and_grub_lock_guard.py | Host check: systemctl status ctrl-alt-del.target && sysctl kernel.sysrq`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and regenerate bootloader config via sudo update-grub.

---

## `code_19_tpm_luks_fde_and_recovery_guard.py` — TPM 2.0 LUKS FDE & Recovery Key Guard
**Linked Source Notes:** `Subject-01 -> Notes [13, 15]`

### Architect X-Ray
Confirms LUKS full disk encryption is bound to TPM 2.0 PCR 7 (Secure Boot state) via systemd-cryptenroll/Clevis and verifies offline recovery key escrow to prevent lockout.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass luks_enc=True, pcrs=[0, 7], and escrowed=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten by binding PCRs 0, 2, 4, and 7; store recovery keys in offline hardware vault.
* **3. Live Execution & Verification:** `python3 code_19_tpm_luks_fde_and_recovery_guard.py | Host check: sudo cryptsetup luksDump /dev/sda2`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and wipe compromised TPM token slots via systemd-cryptenroll --wipe-slot=tpm2.

---

## `code_20_kerberos_kdc_and_ticket_guard.py` — Kerberos KDC Realm & TGT Lifetime Guard
**Linked Source Notes:** `Subject-01 -> Notes [13, 16]`

### Architect X-Ray
Validates uppercase Kerberos Realm naming, caps TGT ticket lifetime at <= 12 hours to limit replay windows, and blocks weak DES/RC4 enctypes in favor of AES256.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass realm='EXAMPLE.COM', tgt_hours=8, and weak_disabled=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten TGT lifetime to <= 4 hours and enforce renewable_lifetime caps in /etc/krb5.conf.
* **3. Live Execution & Verification:** `python3 code_20_kerberos_kdc_and_ticket_guard.py | Host check: klist`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and destroy active session tickets immediately via kdestroy.

---
