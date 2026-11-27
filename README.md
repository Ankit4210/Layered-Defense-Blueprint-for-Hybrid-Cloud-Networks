# 🛡️ Hybrid Cloud Layered Defense Blueprint

> **A complete, verifiable security architecture protecting a simulated enterprise hybrid-cloud network** — combining multi-zone network segmentation, stateful & Layer-7 firewall rules, hybrid IDS/IPS sensors, zero-day malware defenses, and automated Python policy validation.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-Standard%20Library%20Only-brightgreen)
![Architecture](https://img.shields.io/badge/Architecture-Zero--Trust%20Hybrid%20Cloud-orange)
![Diagram](https://img.shields.io/badge/Diagram-draw.io%20%2B%20SVG-purple)

---

## 📌 What Is This Project?

Modern enterprises rarely run everything in one place—they operate **on-premises data centers** alongside **public cloud VPCs**. Attackers frequently exploit the blind spots between these two environments (for example, pivoting from a compromised DMZ server or cloud container into internal Active Directory or databases).

This repository provides a **practical, end-to-end Layered Defense Blueprint** ("Defense-in-Depth") where every security layer backs up the others:
- If an attacker bypasses the **WAF/Perimeter Firewall**, **Inline NIPS** and **DMZ isolation** stop lateral movement.
- If malware arrives via **phishing**, the **Secure Email Gateway + Sandbox + EDR** block and isolate it before it spreads.
- If a **cloud workload** is compromised, **VPC Traffic Mirroring (Cloud NIDS)**, **egress allowlists**, and **one-way hybrid tunnel rules** prevent pivoting back to on-premises workstations or databases.

Unlike a purely theoretical report, **all firewall rules, IDS signatures, and topology zones in this repo are machine-readable and automatically tested** via a Python validation & traffic simulation engine.

---

## 🗺️ Network Topology

![Hybrid Cloud Layered Defense Network Topology](./network_topology.svg)

- **Open/Edit in draw.io:** Download or open [`network_topology.drawio`](./network_topology.drawio) in [diagrams.net](https://app.diagrams.net/) or the VS Code Draw.io extension.
- **Regenerate Programmatically:** Built via [`scripts/generate_topology.py`](./scripts/generate_topology.py) (14 trust zones, 28 network/security nodes, 26 directional flows).

---

## 🧱 Defense Layers at a Glance

### 1. Network Segmentation & Trust Boundaries
| Segment | CIDR / IP | Role & Key Controls |
| :--- | :--- | :--- |
| **Untrusted Zone** | `0.0.0.0/0` | External users, partners, SMTP relays, and threat actors |
| **On-Premises DMZ** | `172.16.10.0/24` | Reverse Proxy (`.10`), Secure Email Gateway (`.20`), Public API GW (`.30`), MFA Bastion (`.40`) |
| **Endpoints VLAN** | `10.10.10.0/24` | Corporate workstations & VDI with NGAV/EDR + HIDS; peer-to-peer SMB/RDP/WinRM blocked |
| **Identity & AD VLAN** | `10.10.20.0/24` | Active Directory / IAM with HIDS/HIPS and Privileged Access Management (PAM) |
| **Apps & Core DB VLAN** | `10.10.30.0/24` | Internal ERP & SQL databases; no direct Internet or client SQL access |
| **Security & Mgmt VLAN** | `10.10.99.0/24` | Centralized SIEM/SOAR (`.10`), Malware Detonation Sandbox (`.20`), Security Mgmt Console (`.30`) |
| **Cloud VPC** | `10.20.0.0/16` | Ingress (`10.20.1.0/24`), App Containers (`10.20.10.0/24`), Private Data (`10.20.20.0/24`), Cloud Sec (`10.20.99.0/24`) |

### 2. Stateful & Layer-7 Firewall Boundaries
All 4 boundaries enforce **default-deny (`DENY ANY -> ANY`)**, **stateful connection tracking**, and **Layer-7 inspection** in [`policies/firewall_rules.json`](./policies/firewall_rules.json):
- **Perimeter (`perimeter_ngfw1`):** TLS 1.3 inspection, OWASP WAF, SMTP STARTTLS/DMARC, anti-spoofing RFC1918 drop.
- **Internal (`internal_ngfw2`):** mTLS DMZ-to-App APIs only, DMZ-to-AD/Workstation isolation, workstation-to-workstation SMB/RDP blocking (`445/3389/5985`).
- **Hybrid Tunnel (`hybrid_tunnel_gw`):** IPsec AES-256-GCM + service-mesh mTLS, LDAPS federation, syslog-over-TLS to SIEM, blocks direct endpoint-to-cloud-DB or cloud-to-workstation pivots.
- **Cloud VPC (`cloud_vpc_ngfw`):** Cloud WAF + ALB, strict App-to-RDS/PrivateLink paths, and egress FQDN allowlisting.

### 3. Hybrid IDS/IPS Deployment
Uses a combined **NIPS + NIDS + HIDS** model (rules in [`policies/ids_rules.rules`](./policies/ids_rules.rules)):
- **NIPS-1 (Inline Perimeter):** Drops Log4j/JNDI and SQLi exploits in real time after TLS offload.
- **NIDS-2 (Passive Internal TAP/SPAN):** Zero-latency monitoring for lateral SMB bursts, Kerberoasting, and DNS tunneling.
- **Cloud NIDS (VPC Traffic Mirroring):** Detects container-to-container anomalies and Cloud Metadata SSRF (`169.254.169.254`).
- **HIDS/HIPS Agents:** Monitors decrypted payloads, syscalls, file integrity, and credential-dumping attempts on endpoints, AD, DBs, and containers.

### 4. Malware & Zero-Day Strategy
- **Email Filtering (SEG):** SPF/DKIM/DMARC (`p=reject`), time-of-click URL rewriting, and Content Disarm & Reconstruction (CDR).
- **Endpoint & Workload Protection (NGAV/EDR + CWPP):** Behavioral ransomware detection, application allowlisting, and SOAR-automated host isolation.
- **Zero-Day Sandboxing:** Dynamic detonation in an isolated VLAN (`10.10.99.20`) and Cloud scanner (`10.20.99.0/24`), automatically feeding malicious SHA-256 hashes, YARA rules, and C2 IPs back to firewalls, IDS, and EDR.

### 5. Threat & Risk Assessment Highlights
[`BLUEPRINT.md`](./BLUEPRINT.md) includes a full 7-threat Risk Assessment Matrix covering:
1. **T-01:** Phishing with Zero-Day Macro/Dropper
2. **T-02:** Public Web/API Exploitation (Log4j, SQLi)
3. **T-03:** Ransomware Lateral Movement (SMB/RDP/WinRM)
4. **T-04:** Hybrid Boundary Pivot (DMZ/Cloud → On-Prem AD)
5. **T-05:** Cloud SSRF & Metadata Credential Theft
6. **T-06:** Stealthy Data Exfiltration & DNS C2 Tunneling
7. **T-07:** Compromised Admin Credentials / Brute Force

---

## 📂 Repository Structure

```text
├── BLUEPRINT.md                  # Complete architecture report, rule tables, IDS justification, malware plan & risk matrix
├── README.md                     # Project overview & quick-start guide
├── network_topology.drawio       # Editable draw.io topology diagram
├── network_topology.svg          # Vector preview rendered in GitHub README
├── policies/
│   ├── firewall_rules.json       # Canonical stateful + L7 rules across all 4 boundaries
│   └── ids_rules.rules           # Suricata/Snort IDS/IPS detection & drop signatures
├── scripts/
│   ├── generate_topology.py      # Generates both .drawio and .svg topology diagrams
│   └── validate_blueprint.py     # Validates policies, XML, IDS rules & simulates 9 traffic scenarios
└── tests/
    └── test_blueprint.py         # Unit test suite (unittest)
```

---

## 🚀 Quick Start & Verification

**Requirements:** Python 3.10+ (zero external packages required).

```bash
# 1. Validate firewall rules, draw.io XML, IDS syntax, and simulate 9 attack/allowed traffic flows
python scripts/validate_blueprint.py

# 2. Run the unit test suite
python -m unittest discover -s tests -v

# 3. (Optional) Regenerate the draw.io and SVG topology diagrams
python scripts/generate_topology.py
```

### Sample Output (`validate_blueprint.py`)
```text
[OK] Firewall policy schema, stateful/L7 checks, and default-deny posture verified.
[OK] Draw.io topology XML and hybrid-cloud segmentation zones verified.
[OK] Suricata/Snort IDS/IPS rules syntax and SID uniqueness verified.

Running Hybrid Cloud Boundary Traffic Simulations:
  [PASS] SIM-01 | perimeter_ngfw1  | 198.51.100.42 -> 172.16.10.10:443/TCP | Expected=ALLOW, Actual=ALLOW (PERIM-01) | Public HTTPS to DMZ Web Reverse Proxy
  [PASS] SIM-02 | perimeter_ngfw1  | 198.51.100.42 -> 10.10.30.15:1433/TCP | Expected=DENY, Actual=DENY (PERIM-04) | Direct Internet SQL attempt to On-Prem DB
  [PASS] SIM-03 | internal_ngfw2   | 172.16.10.10 -> 10.10.20.5:389/TCP | Expected=DENY, Actual=DENY (INT-02) | Compromised DMZ Web attempting AD LDAP pivot
  ...
  [PASS] SIM-09 | cloud_vpc_ngfw   | 10.20.1.15 -> 10.20.20.10:5432/TCP | Expected=DENY, Actual=DENY (CLD-04) | Cloud Ingress Subnet attempting direct RDS bypass
```

---

## 📖 Full Documentation

Read the complete technical specification in **[BLUEPRINT.md](./BLUEPRINT.md)** for full boundary rule matrices, IDS/IPS placement rationale, malware response workflows, and the complete Threat & Risk Assessment Matrix.
