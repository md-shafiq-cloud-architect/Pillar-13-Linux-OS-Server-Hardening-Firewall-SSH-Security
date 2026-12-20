# Manual: `code_17_kernel_sysctl_and_trust_zone_guard.py` — Kernel SYN Cookies, ASLR & Yama Guard

* **Linked Source Notes:** `Subject-01 -> Notes [13]`

## 1. Architect X-Ray
Enforces tcp_syncookies=1, full ASLR (randomize_va_space=2), and Yama ptrace_scope >= 1 across kernel boundaries.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass syn_cookies=1, aslr_level=2, ptrace_scope=1.
* **2. Tightening vs. Relaxation:** Tighten to kernel.yama.ptrace_scope=2 and disable unprivileged BPF.
* **3. Live Execution & Verification:** `python3 code_17_kernel_sysctl_and_trust_zone_guard.py | sysctl net.ipv4.tcp_syncookies`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and reload hardened defaults via sudo sysctl --system.
