# Manual: `code_05_ip_masquerading_and_nat_guard.py` — IP Masquerading & NAT Gateway Guard

* **Linked Source Notes:** `Subject-01 -> Notes [2]`

## 1. Architect X-Ray
Validates net.ipv4.ip_forward=1, restricts NAT MASQUERADE to private subnets, and verifies COMMIT in /etc/ufw/before.rules.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ip_forward=1, nat_cidr='192.168.10.0/24', has_commit=True.
* **2. Tightening vs. Relaxation:** Restrict NAT source to specific VLAN subnets; relax for internal bridges.
* **3. Live Execution & Verification:** `python3 code_05_ip_masquerading_and_nat_guard.py | sudo iptables -t nat -L -v`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_client) and flush via sudo iptables -t nat -F.
