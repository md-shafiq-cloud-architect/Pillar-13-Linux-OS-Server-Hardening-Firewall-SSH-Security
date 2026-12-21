![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# MASTER INDEX — Pillar-13: Linux OS, Server Hardening, Firewall & SSH Security

| Subject | Code File | Linked Notes | Primary Security Control |
| :--- | :--- | :--- | :--- |
| `Subject-01` | [`code_01_root_lock_and_sudo_rs_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_01_root_lock_and_sudo_rs_guard.py) | `[1]` | Root Account Lock & sudo-rs Guard |
| `Subject-01` | [`code_02_local_user_uid_and_home_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_02_local_user_uid_and_home_guard.py) | `[1]` | Local User UID & Home 0750 Guard |
| `Subject-01` | [`code_03_pam_password_and_aging_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_03_pam_password_and_aging_guard.py) | `[1]` | PAM Password Length & Aging Guard |
| `Subject-01` | [`code_04_ufw_firewall_and_port_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_04_ufw_firewall_and_port_guard.py) | `[2]` | UFW Firewall & SSH CIDR Guard |
| `Subject-01` | [`code_05_ip_masquerading_and_nat_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_05_ip_masquerading_and_nat_guard.py) | `[2]` | IP Masquerading & NAT Gateway Guard |
| `Subject-01` | [`code_06_apparmor_profile_enforcement_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_06_apparmor_profile_enforcement_guard.py) | `[3]` | AppArmor MAC Enforcement Guard |
| `Subject-01` | [`code_07_auditd_immutable_rules_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_07_auditd_immutable_rules_guard.py) | `[4]` | auditd Immutable Rules (-e 2) Guard |
| `Subject-01` | [`code_08_sssd_ldap_tls_auth_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_08_sssd_ldap_tls_auth_guard.py) | `[5]` | SSSD LDAP START_TLS & 0600 Guard |
| `Subject-01` | [`code_09_smartcard_pkcs11_pam_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_09_smartcard_pkcs11_pam_guard.py) | `[6]` | Smart Card PKCS#11 & pam_sss Guard |
| `Subject-01` | [`code_10_openssh_hardening_and_pq_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_10_openssh_hardening_and_pq_guard.py) | `[1, 7]` | OpenSSH 10.2 & Post-Quantum KEX Guard |
| `Subject-01` | [`code_11_certbot_tls_and_renewal_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_11_certbot_tls_and_renewal_guard.py) | `[8]` | Let's Encrypt Certbot TLS Renewal Guard |
| `Subject-01` | [`code_12_private_ca_and_trust_store_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_12_private_ca_and_trust_store_guard.py) | `[8]` | Manual OpenSSL CA & Trust Store Guard |
| `Subject-01` | [`code_13_openvpn_pki_and_tls_crypt_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_13_openvpn_pki_and_tls_crypt_guard.py) | `[9]` | OpenVPN Easy-RSA PKI & tls-crypt Guard |
| `Subject-01` | [`code_14_wireguard_psk_and_key_leak_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_14_wireguard_psk_and_key_leak_guard.py) | `[10, 11]` | WireGuard PreSharedKey & Split-Key Guard |
| `Subject-01` | [`code_15_ubuntu_pro_esm_and_livepatch_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_15_ubuntu_pro_esm_and_livepatch_guard.py) | `[12]` | Ubuntu Pro ESM & Livepatch Guard |
| `Subject-01` | [`code_16_dnssec_and_crypto_policy_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_16_dnssec_and_crypto_policy_guard.py) | `[13]` | DNSSEC & Cryptographic Libraries Guard |
| `Subject-01` | [`code_17_kernel_sysctl_and_trust_zone_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_17_kernel_sysctl_and_trust_zone_guard.py) | `[13]` | Kernel SYN Cookies, ASLR & Yama Guard |
| `Subject-01` | [`code_18_console_sysrq_and_grub_lock_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_18_console_sysrq_and_grub_lock_guard.py) | `[14]` | Physical Console, SysRq & GRUB Lock Guard |
| `Subject-01` | [`code_19_tpm_luks_fde_and_recovery_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_19_tpm_luks_fde_and_recovery_guard.py) | `[13, 15]` | TPM 2.0 LUKS FDE & Recovery Key Guard |
| `Subject-01` | [`code_20_kerberos_kdc_and_ticket_guard.py`](./Subject-01-Linux-Security-Ubuntu-Server-Official-Security/code_20_kerberos_kdc_and_ticket_guard.py) | `[13, 16]` | Kerberos KDC Realm & TGT Lifetime Guard |
