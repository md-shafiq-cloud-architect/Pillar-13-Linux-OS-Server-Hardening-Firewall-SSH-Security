# Subject-01: Linux Security — Ubuntu Server Official Security (26.04 LTS / 25.10)

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Repository:** `Pillar-13-Linux-OS-Server-Hardening-Firewall-SSH-Security`  
**Verified Source Notes:** `Subject-01 -> Notes [1..16]`

---

## `code_01_root_lock_and_sudo_rs_guard.py` — Root Account Lock & sudo-rs Guard
* **Linked Source Notes:** `Subject-01 -> Notes [1]`
* **Architect X-Ray:** Enforces a locked root password (root:!), mandates memory-safe sudo-rs over sudo.ws, and rejects wildcard NOPASSWD: ALL rules.
* **Production Control & Kill-Switch Manual:** export CLOUD_ACCOUNT_ID='123456789012'; adjust sudoers rules in enforce_guard(); teardown via cleanup_resources() or sudo passwd -l root.

## `code_02_local_user_uid_and_home_guard.py` — Local User UID & Home 0750 Guard
* **Linked Source Notes:** `Subject-01 -> Notes [1]`
* **Architect X-Ray:** Audits /etc/passwd so only root holds UID 0, enforces 0750/0700 home permissions for UID 1000-59999, and flags leftover .ssh keys on locked accounts.
* **Production Control & Kill-Switch Manual:** Pass passwd_entry, home_mode ('0750'/'0700'), and has_keys; revoke keys via rm -rf ~/.ssh and call cleanup_resources().

## `code_03_pam_password_and_aging_guard.py` — PAM Password Length & Aging Guard
* **Linked Source Notes:** `Subject-01 -> Notes [1]`
* **Architect X-Ray:** Requires minlen >= 12 in /etc/pam.d/common-password and caps chage rotation at <= 90 days with at least a 7-day warning window.
* **Production Control & Kill-Switch Manual:** Configure minlen=14, max_days=90, warn_days=14; tighten via sudo chage -M 60 <user>; clean SSM parameter via cleanup_resources().

## `code_04_ufw_firewall_and_port_guard.py` — UFW Firewall & SSH CIDR Guard
* **Linked Source Notes:** `Subject-01 -> Notes [2]`
* **Architect X-Ray:** Verifies ufw is active, firewall logging is enabled, and SSH port 22 restricts ingress to trusted administrative CIDRs instead of 0.0.0.0/0.
* **Production Control & Kill-Switch Manual:** Pass ufw_active=True, logging_enabled=True, and trusted ssh_cidr (e.g., 10.20.0.0/24); clear audit state via cleanup_resources().

## `code_05_ip_masquerading_and_nat_guard.py` — IP Masquerading & NAT Gateway Guard
* **Linked Source Notes:** `Subject-01 -> Notes [2]`
* **Architect X-Ray:** Validates net.ipv4.ip_forward=1, restricts NAT MASQUERADE source CIDRs to private subnets, and verifies COMMIT in /etc/ufw/before.rules.
* **Production Control & Kill-Switch Manual:** Provide ip_forward=1, private nat_cidr, and has_commit=True; narrow subnet mask to tighten; teardown via cleanup_resources().

## `code_06_apparmor_profile_enforcement_guard.py` — AppArmor MAC Enforcement Guard
* **Linked Source Notes:** `Subject-01 -> Notes [3]`
* **Architect X-Ray:** Blocks apparmor=0 in GRUB kernel parameters and verifies zero profiles remain in complain mode or leave network daemons unconfined.
* **Production Control & Kill-Switch Manual:** Audit grub_cmdline and profile counts; enforce via sudo aa-enforce; clear audit parameter via cleanup_resources().

## `code_07_auditd_immutable_rules_guard.py` — auditd Immutable Rules (-e 2) Guard
* **Linked Source Notes:** `Subject-01 -> Notes [4]`
* **Architect X-Ray:** Confirms auditd is locked in immutable mode (-e 2), watches /etc/passwd, /etc/shadow, and /etc/sudoers, and requires ROTATE log action.
* **Production Control & Kill-Switch Manual:** Pass enabled_flag=2, watched identity paths, and rotation='ROTATE'; load rules via sudo augenrules --load; cleanup via cleanup_resources().

## `code_08_sssd_ldap_tls_auth_guard.py` — SSSD LDAP START_TLS & 0600 Guard
* **Linked Source Notes:** `Subject-01 -> Notes [5]`
* **Architect X-Ray:** Enforces strict 0600 permissions on /etc/sssd/sssd.conf, requires ldap_id_use_start_tls=true, and verifies non-root sssd service user.
* **Production Control & Kill-Switch Manual:** Set conf_mode='0600', id_start_tls=True, and svc_user='sssd'; restart sssd after edits; teardown via cleanup_resources().

## `code_09_smartcard_pkcs11_pam_guard.py` — Smart Card PKCS#11 & pam_sss Guard
* **Linked Source Notes:** `Subject-01 -> Notes [6]`
* **Architect X-Ray:** Validates pam_cert_auth=True in SSSD PAM config, checks sssd_auth_ca_db.pem presence, and enforces X.509 <SUBJECT> certmap binding rules.
* **Production Control & Kill-Switch Manual:** Verify CA bundle and <SUBJECT> matchrule; switch optional vs required via pam-auth-update; cleanup via cleanup_resources().

## `code_10_openssh_hardening_and_pq_guard.py` — OpenSSH 10.2 & Post-Quantum KEX Guard
* **Linked Source Notes:** `Subject-01 -> Notes [1, 7]`
* **Architect X-Ray:** Mandates PermitRootLogin no, PasswordAuthentication no, DebianBanner no, and hybrid post-quantum KEX mlkem768x25519-sha256.
* **Production Control & Kill-Switch Manual:** Validate sshd_config flags and PQ KEX; syntax-check with sudo sshd -t before restarting ssh.service; cleanup via cleanup_resources().
## `code_11_certbot_tls_and_renewal_guard.py` — Let's Encrypt Certbot TLS Renewal Guard
* **Linked Source Notes:** `Subject-01 -> Notes [8]`
* **Architect X-Ray:** Audits privkey.pem permissions (0600/0400), checks >= 15 days validity remaining, and verifies snap.certbot.renew.timer is active.
* **Production Control & Kill-Switch Manual:** Check privkey_mode and days_remaining; verify renewal pipeline with sudo certbot renew --dry-run; cleanup via cleanup_resources().

## `code_12_private_ca_and_trust_store_guard.py` — Manual OpenSSL CA & Trust Store Guard
* **Linked Source Notes:** `Subject-01 -> Notes [8]`
* **Architect X-Ray:** Enforces 0400 permissions on root cakey.pem, requires .crt extension inside /usr/local/share/ca-certificates/, and validates PEM format.
* **Production Control & Kill-Switch Manual:** Verify cakey.pem 0400 and .crt PEM header; refresh store via sudo update-ca-certificates; cleanup via cleanup_resources().

## `code_13_openvpn_pki_and_tls_crypt_guard.py` — OpenVPN Easy-RSA PKI & tls-crypt Guard
* **Linked Source Notes:** `Subject-01 -> Notes [9]`
* **Architect X-Ray:** Requires tls-crypt ta.key control-channel protection, disables vulnerable comp-lzo compression, and ensures client keys are removed from server.
* **Production Control & Kill-Switch Manual:** Set tls_crypt=True, compression=False, and client_key_on_srv=False; restart openvpn@myserver; cleanup via cleanup_resources().

## `code_14_wireguard_psk_and_key_leak_guard.py` — WireGuard PreSharedKey & Split-Key Guard
* **Linked Source Notes:** `Subject-01 -> Notes [10, 11]`
* **Architect X-Ray:** Mandates symmetric PresharedKey (wg genpsk), blocks inline PrivateKey in wg0.conf (requiring PostUp 0600 file), and audits AllowedIPs ACLs.
* **Production Control & Kill-Switch Manual:** Generate PSK with wg genpsk and load private key via PostUp hook; narrow AllowedIPs CIDR to tighten; cleanup via cleanup_resources().

## `code_15_ubuntu_pro_esm_and_livepatch_guard.py` — Ubuntu Pro ESM & Livepatch Guard
* **Linked Source Notes:** `Subject-01 -> Notes [12]`
* **Architect X-Ray:** Verifies unattended-upgrades, Ubuntu Pro Expanded Security Maintenance (ESM), and Canonical Livepatch kernel hot-patching without reboots.
* **Production Control & Kill-Switch Manual:** Confirm unattended_upgrades, esm_enabled, and livepatch_active; inspect host via sudo pro status; cleanup via cleanup_resources().

## `code_16_dnssec_and_crypto_policy_guard.py` — DNSSEC & Cryptographic Libraries Guard
* **Linked Source Notes:** `Subject-01 -> Notes [13]`
* **Architect X-Ray:** Requires DNSSEC=yes in systemd-resolved to block DNS spoofing, enforces TLSv1.2/TLSv1.3 minimum, and blocks weak RC4/SHA1/3DES ciphers.
* **Production Control & Kill-Switch Manual:** Configure DNSSEC=yes in /etc/systemd/resolved.conf and enforce TLSv1.3; restart systemd-resolved; cleanup via cleanup_resources().

## `code_17_kernel_sysctl_and_trust_zone_guard.py` — Kernel SYN Cookies, ASLR & Yama Guard
* **Linked Source Notes:** `Subject-01 -> Notes [13]`
* **Architect X-Ray:** Enforces net.ipv4.tcp_syncookies=1, full ASLR (kernel.randomize_va_space=2), and Yama ptrace_scope >= 1 across kernel boundaries.
* **Production Control & Kill-Switch Manual:** Verify sysctl values (1, 2, 1); set ptrace_scope=2 for stricter process isolation; teardown audit record via cleanup_resources().

## `code_18_console_sysrq_and_grub_lock_guard.py` — Physical Console, SysRq & GRUB Lock Guard
* **Linked Source Notes:** `Subject-01 -> Notes [14]`
* **Architect X-Ray:** Verifies ctrl-alt-del.target is masked, kernel.sysrq=0 disables Magic SysRq keys, and GRUB password_pbkdf2 protects bootloader edits.
* **Production Control & Kill-Switch Manual:** Mask ctrl-alt-del.target, set kernel.sysrq=0, and run sudo update-grub after setting password_pbkdf2; cleanup via cleanup_resources().

## `code_19_tpm_luks_fde_and_recovery_guard.py` — TPM 2.0 LUKS FDE & Recovery Key Guard
* **Linked Source Notes:** `Subject-01 -> Notes [13, 15]`
* **Architect X-Ray:** Confirms LUKS full disk encryption is bound to TPM 2.0 PCR 7 (Secure Boot state) and verifies offline recovery key escrow.
* **Production Control & Kill-Switch Manual:** Bind LUKS volume with systemd-cryptenroll --tpm2-pcrs=7 and escrow offline recovery key; cleanup via cleanup_resources().

## `code_20_kerberos_kdc_and_ticket_guard.py` — Kerberos KDC Realm & TGT Lifetime Guard
* **Linked Source Notes:** `Subject-01 -> Notes [13, 16]`
* **Architect X-Ray:** Validates uppercase Kerberos Realm naming, caps TGT lifetime at <= 12 hours, and blocks weak DES/RC4 enctypes in favor of AES256.
* **Production Control & Kill-Switch Manual:** Configure uppercase REALM, tgt_hours <= 12, and AES256 enctypes; purge tickets via kdestroy; cleanup via cleanup_resources().
