# Layered Defense Blueprint for Hybrid Cloud Networks

**Target Environment:** Simulated Enterprise ("ApexFin Hybrid Environment") combining an on-premises headquarters data center (`10.10.0.0/16` + DMZ `172.16.10.0/24`) with a public Cloud VPC (`10.20.0.0/16`) connected over an encrypted IPsec / Direct Connect hybrid tunnel.

**Core Security Principle:** Defense-in-depth across trust boundaries. No single security control is trusted alone; perimeter filtering, internal micro-segmentation, network and host intrusion detection, malware detonation, and SIEM/SOAR correlation compensate for each other's blind spots.

---

## 1. Network Topology & Segmentation Architecture

### Visual Diagrams
- **Editable draw.io Diagram:** [`network_topology.drawio`](./network_topology.drawio) (open directly in [diagrams.net](https://app.diagrams.net/) or VS Code Draw.io extension)
- **Vector Preview:** [`network_topology.svg`](./network_topology.svg)
- **Generator Script:** [`scripts/generate_topology.py`](./scripts/generate_topology.py)

```mermaid
flowchart LR
    subgraph EXT["Untrusted Zone"]
        INET["Internet / Threat Actors"]
        RUSER["Remote Users (Zero-Trust MFA)"]
        MAIL["External Mail Servers"]
    end

    subgraph PERIM["Perimeter Boundary"]
        EDGE["Edge Router + DDoS Mitigation"]
        NGFW1["Perimeter NGFW-1 (Stateful + L7 WAF/TLS)"]
        NIPS1["Inline NIPS Sensor-1"]
    end

    subgraph DMZ["On-Prem DMZ (172.16.10.0/24)"]
        WEB["Reverse Proxy 172.16.10.10 [HIDS]"]
        SEG["Secure Email GW 172.16.10.20 [DMARC/CDR]"]
        API["Public API GW 172.16.10.30 [HIDS]"]
        BASTION["Jump / Bastion 172.16.10.40 [MFA+PAM]"]
    end

    subgraph INTFW["Internal & Hybrid Boundary"]
        NGFW2["Internal Seg NGFW-2 (Stateful + L7)"]
        NIDS2["Passive NIDS Sensor-2 (SPAN/TAP)"]
        VPNGW["IPsec / Direct Connect GW"]
    end

    subgraph ONPREM["On-Premises Internal (10.10.0.0/16)"]
        EP["Endpoints 10.10.10.0/24 [EDR + HIDS]"]
        AD["Active Directory 10.10.20.0/24 [HIDS/HIPS]"]
        DB["ERP & Core SQL 10.10.30.0/24 [EDR + HIDS]"]
        SEC["Security VLAN 10.10.99.0/24 [SIEM + Sandbox]"]
    end

    subgraph CLOUD["Cloud VPC (10.20.0.0/16)"]
        CWAF["Cloud Ingress 10.20.1.0/24 (WAF/ALB + Cloud NGFW)"]
        CAPP["Cloud App 10.20.10.0/24 [CWPP + HIDS + VPC Mirror NIDS]"]
        CDATA["Cloud Data 10.20.20.0/24 (RDS/S3 PrivateLink)"]
        CSEC["Cloud Sec 10.20.99.0/24 (Cloud Sandbox + Flow Logs)"]
    end

    INET & RUSER & MAIL --> EDGE --> NGFW1 --> NIPS1
    NIPS1 --> WEB & SEG & API & BASTION
    WEB & API --> NGFW2
    SEG --> SEC
    SEG --> EP
    NGFW2 --> EP & AD & DB
    NGFW2 -. SPAN .-> NIDS2 -. Alerts .-> SEC
    NGFW2 --> VPNGW <== IPsec AES-256-GCM ==> CWAF
    INET -. HTTPS 443 .-> CWAF --> CAPP --> CDATA
    CAPP -. Mirror/Logs .-> CSEC -. TLS Syslog .-> SEC
```

### Trust Zones & Subnet Plan

| Zone Name | CIDR / IP | Trust Level | Key Assets & Controls |
| :--- | :--- | :--- | :--- |
| **Untrusted / Internet** | `0.0.0.0/0` | Untrusted (Level 0) | External users, partners, SMTP relays, threat actors |
| **On-Premises DMZ** | `172.16.10.0/24` | Semi-Trusted (Level 1) | Reverse Proxy (`.10`), Secure Email Gateway (`.20`), Public API GW (`.30`), MFA Bastion (`.40`) |
| **Endpoints VLAN** | `10.10.10.0/24` | Internal User (Level 2) | Corporate workstations & VDI running NGAV/EDR + HIDS; client-to-client SMB/RDP blocked |
| **Identity & AD VLAN** | `10.10.20.0/24` | High-Value (Level 4) | Active Directory / IAM servers with HIDS/HIPS and Privileged Access Management (PAM) |
| **Internal Apps & Core DB** | `10.10.30.0/24` | High-Value (Level 4) | ERP application tier and core SQL databases; accessible only via DMZ APIs or authenticated app flows |
| **Security & Mgmt VLAN** | `10.10.99.0/24` | Restricted Admin (Level 5) | SIEM/SOAR (`.10`), Malware Detonation Sandbox (`.20`), IDS/EDR Management Console (`.30`) |
| **Cloud Ingress Subnet** | `10.20.1.0/24` | Semi-Trusted (Level 1) | Cloud WAF, Application Load Balancer (ALB), Cloud NGFW/NAT Gateway, Transit/VPN Gateway |
| **Cloud App Subnet** | `10.20.10.0/24` | Internal Cloud (Level 3) | Containerized microservices with CWPP/EDR, HIDS, and VPC Traffic Mirroring to Cloud NIDS |
| **Cloud Data Subnet** | `10.20.20.0/24` | High-Value (Level 4) | Managed RDS & KMS-encrypted S3 via PrivateLink; zero direct internet routing |
| **Cloud Security Subnet** | `10.20.99.0/24` | Restricted Admin (Level 5) | Cloud-native object sandbox scanner, VPC Flow Logs, and Cloud IDS forwarder to on-prem SIEM |

---

## 2. Firewall Strategy & Boundary Rule Matrix

All four boundaries enforce a **default-deny (`DENY ANY -> ANY`)** posture, **stateful connection tracking** (`ESTABLISHED, RELATED` state validation with TCP sequence checks), and **Layer-7 application-layer filtering** (TLS 1.3 inspection, OWASP WAF rules, App-ID, and egress FQDN allowlisting). Canonical machine-readable rules are defined in [`policies/firewall_rules.json`](./policies/firewall_rules.json).

### 2.1 Perimeter Boundary Firewall (`perimeter_ngfw1` — Internet ↔ DMZ)

| Rule ID | Source | Destination | Proto / Port | Stateful | L7 / Application-Layer Filtering | Action | Justification |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `PERIM-01` | `internet` | `dmz_web`, `dmz_api` | `TCP/443` | Yes | TLS 1.3 Inspection + OWASP CRS WAF + HTTP/2 validation | **ALLOW** | Expose only hardened web and API gateways |
| `PERIM-02` | `internet` | `dmz_seg` | `TCP/25, 587` | Yes | SMTP STARTTLS + SPF/DKIM/DMARC + Attachment CDR | **ALLOW** | Funnel all external inbound email through SEG |
| `PERIM-03` | `internet` | `dmz_bastion` | `TCP/443` | Yes | Zero-Trust VPN / mTLS + Hardware MFA + Geo-IP filter | **ALLOW** | Authenticated remote access via MFA bastion |
| `PERIM-04` | `internet` | `onprem_internal`, `cloud_vpc` | `ANY` | Yes | Anti-spoofing / RFC1918 ingress drop | **DENY** | Prevent direct Internet routing to internal/cloud nets |
| `PERIM-05` | `dmz_seg` | `internet` | `TCP/25, 587` | Yes | Outbound SMTP TLS + Data Loss Prevention (DLP) | **ALLOW** | Restrict outbound SMTP exclusively to SEG |
| `PERIM-99` | `ANY` | `ANY` | `ANY` | Yes | Explicit Default Deny + SIEM Alert | **DENY** | Zero-trust catch-all drop |

### 2.2 Internal Segmentation Firewall (`internal_ngfw2` — DMZ ↔ On-Prem VLANs & East-West)

| Rule ID | Source | Destination | Proto / Port | Stateful | L7 / Application-Layer Filtering | Action | Justification |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `INT-01` | `dmz_web`, `dmz_api` | `onprem_apps_db` | `TCP/8443` | Yes | mTLS + JSON Schema validation + App-ID: `internal-erp-api` | **ALLOW** | Controlled DMZ-to-App API calls only |
| `INT-02` | `dmz_subnet` | `onprem_identity`, `onprem_endpoints` | `ANY` | Yes | DMZ Lateral Isolation Policy | **DENY** | Stop compromised DMZ hosts from reaching AD or PCs |
| `INT-03` | `dmz_seg` | `sandbox_appliance` | `TCP/443` | Yes | Sandbox Detonation API (TLS + Client Cert) | **ALLOW** | Send suspicious attachments for zero-day analysis |
| `INT-04` | `dmz_seg` | `onprem_endpoints` | `TCP/443, 993` | Yes | Cleaned email delivery (MAPI/HTTPS, IMAPS) | **ALLOW** | Deliver verified clean email to internal mailboxes |
| `INT-05` | `onprem_endpoints` | `onprem_identity` | `TCP/88, 636` | Yes | Kerberos + LDAPS encrypted directory auth | **ALLOW** | Prevent plaintext LDAP and restrict AD exposure |
| `INT-06` | `onprem_endpoints` | `onprem_endpoints` | `TCP/445, 3389, 5985` | Yes | Host Micro-Segmentation: Block lateral SMB/RDP/WinRM | **DENY** | Neutralize ransomware & lateral movement |
| `INT-07` | `onprem_endpoints` | `onprem_apps_db` | `TCP/443` | Yes | App-ID: `corporate-erp-web` (Direct SQL 1433/5432 blocked) | **ALLOW** | Force users through authenticated ERP web tier |
| `INT-08` | `onprem_endpoints` | `internet` | `TCP/443` | Yes | Outbound TLS inspection + URL filter + Sandbox | **ALLOW** | Block C2 callbacks, phishing, and risky downloads |
| `INT-99` | `ANY` | `ANY` | `ANY` | Yes | Explicit Default Deny + Lateral Alert | **DENY** | Zero-trust internal catch-all |

### 2.3 Hybrid Interconnect Firewall (`hybrid_tunnel_gw` — On-Premises ↔ Cloud VPC)

| Rule ID | Source | Destination | Proto / Port | Stateful | L7 / Application-Layer Filtering | Action | Justification |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `HYB-01` | `onprem_apps_db` | `cloud_app` | `TCP/443, 8443` | Yes | IPsec AES-256-GCM + Service Mesh mTLS + JWT Auth | **ALLOW** | Encrypted hybrid app-to-app API communication |
| `HYB-02` | `cloud_app` | `onprem_identity` | `TCP/636` | Yes | LDAPS read-only directory federation | **ALLOW** | Cloud workloads authenticate via on-prem AD |
| `HYB-03` | `cloud_sec` | `siem_server` | `TCP/6514` | Yes | Syslog-over-TLS + Log integrity signing | **ALLOW** | Stream cloud telemetry and alerts to on-prem SIEM |
| `HYB-04` | `onprem_endpoints` | `cloud_data` | `ANY` | Yes | Block direct workstation-to-cloud-DB access | **DENY** | Prevent compromised endpoints from querying cloud DBs |
| `HYB-05` | `cloud_app` | `onprem_endpoints` | `ANY` | Yes | Block cloud-to-workstation initiation | **DENY** | Prevent reverse pivot from compromised cloud pod |
| `HYB-99` | `ANY` | `ANY` | `ANY` | Yes | Explicit Default Deny | **DENY** | Least-privilege hybrid tunnel enforcement |

### 2.4 Cloud VPC Firewall (`cloud_vpc_ngfw` — Security Groups + NACLs + Cloud NGFW)

| Rule ID | Source | Destination | Proto / Port | Stateful | L7 / Application-Layer Filtering | Action | Justification |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CLD-01` | `internet` | `cloud_ingress` | `TCP/443` | Yes | Cloud WAF (OWASP Top 10 + Bot Control) + TLS 1.3 | **ALLOW** | Scrub public cloud traffic at ALB/WAF |
| `CLD-02` | `cloud_ingress` | `cloud_app` | `TCP/8443` | Yes | ALB-to-Container mTLS + Path-based routing | **ALLOW** | Only WAF-validated requests reach app tier |
| `CLD-03` | `cloud_app` | `cloud_data` | `TCP/5432, 443` | Yes | RDS PostgreSQL TLS + PrivateLink IAM-signed S3 | **ALLOW** | Strict SG-to-SG access to data tier |
| `CLD-04` | `cloud_ingress` | `cloud_data` | `ANY` | Yes | Data tier public isolation | **DENY** | Block ingress subnet from bypassing app tier |
| `CLD-05` | `cloud_app` | `internet` | `TCP/443` | Yes | Egress FQDN allowlist (signed repos & threat intel) | **ALLOW** | Stop reverse shells & arbitrary exfiltration |
| `CLD-99` | `ANY` | `ANY` | `ANY` | Yes | Default Deny + VPC Flow Log Alert | **DENY** | Block unapproved cloud east-west/egress flows |

---

## 3. Intrusion Detection & Prevention System (IDS/IPS) Deployment

### 3.1 Architectural Decision: Hybrid NIPS + NIDS + HIDS Model

Choosing only network-based or only host-based sensors creates critical blind spots in a hybrid cloud:
- **Network-based only (NIDS/NIPS)** misses encrypted east-west payloads, local privilege escalation, memory-resident malware, and ephemeral container syscalls.
- **Host-based only (HIDS)** cannot inspect unmanaged network appliances, stops external reconnaissance/DDoS/SQLi probes *only after* packets reach the host stack, and can be tampered with if root is compromised.

Therefore, this blueprint deploys a **three-tier hybrid sensor architecture** (sample Suricata rules provided in [`policies/ids_rules.rules`](./policies/ids_rules.rules)):

| Sensor ID & Type | Placement | Operating Mode | Inspected Scope | Technical Justification |
| :--- | :--- | :--- | :--- | :--- |
| **NIPS-1 (Network IPS)** | Inline behind Perimeter NGFW-1 (post-TLS offload) | **Inline Prevention (`drop`)** | Inbound/outbound Internet ↔ DMZ HTTP/S, SMTP, API | Blocks known exploits (`Log4j`, SQLi, RCE) in real time before packets touch DMZ servers; post-TLS offload gives full L7 payload visibility. |
| **NIDS-2 (Network IDS)** | Passive on Internal NGFW-2 & Core Switch SPAN/TAP | **Out-of-Band Detection (`alert`)** | East-West VLAN traffic (`10.10.x.x`) & IPsec tunnel | Passive TAP adds zero latency or single-point-of-failure risk to internal ERP/AD traffic while catching lateral SMB scanning, Kerberoasting, and DNS tunneling. |
| **Cloud NIDS** | Cloud Security Subnet (`10.20.99.0/24`) via VPC Traffic Mirroring | **Out-of-Band Detection (`alert`)** | Cloud Ingress ↔ App ↔ Data east-west traffic | Cloud providers restrict raw inline taps inside VPCs; VPC Traffic Mirroring inspects container-to-container and SSRF metadata (`169.254.169.254`) probes transparently. |
| **HIDS / HIPS Agents** | DMZ Hosts, Workstations, Active Directory, Core DBs, Cloud Containers (CWPP) | **Host Telemetry + Active Block on AD/DB** | Syscalls, file integrity (FIM), auth logs, process trees | Compensates for mTLS/IPsec encryption by observing decrypted payloads, credential dumping (`LSASS`), and suspicious child processes directly on the host. |

---

## 4. Malware Defense & Zero-Day Countermeasure Strategy

The malware defense pipeline combines **prevention at email/web ingress**, **behavioral detection at the endpoint/workload**, and **automated zero-day sandboxing** with closed-loop IOC sharing:

### 4.1 Email Filtering (First Line Against Phishing & Initial Access)
- **Secure Email Gateway (SEG at `172.16.10.20`)**:
  - Enforces strict **SPF, DKIM, and DMARC (`p=reject`)** authentication on all inbound domains.
  - Performs **Time-of-Click URL Rewriting** and domain-age reputation scoring to neutralize delayed phishing redirects.
  - Applies **Content Disarm and Reconstruction (CDR)** to strip active macros, embedded scripts, and OLE objects from Office/PDF attachments before delivery.

### 4.2 Endpoint & Cloud Workload Protection (NGAV + EDR / CWPP)
- **Next-Gen AV & EDR** deployed on all endpoints (`10.10.10.0/24`) and servers (`10.10.20.0/24`, `10.10.30.0/24`), paired with **Cloud Workload Protection Platform (CWPP)** on cloud containers (`10.20.10.0/24`).
- **Behavioral & Memory Controls**: Detects process hollowing, PowerShell/WMI fileless execution, ransomware rapid file-encryption heuristics, and `LSASS` credential access.
- **Application Allowlisting & Least Privilege**: Blocks unsigned binaries from executing out of user-writable directories (`%TEMP%`, `%APPDATA%`, `/tmp`), eliminating commodity droppers.
- **Automated Host Isolation**: On high-confidence ransomware or C2 detection, SOAR triggers the EDR API to network-quarantine the host while preserving forensics access for SOC.

### 4.3 Sandboxing for Zero-Day Threats (Dynamic Detonation + Closed-Loop IOCs)
- **On-Prem Isolated Detonation Appliance (`10.10.99.20`)** & **Cloud Object Scanner (`10.20.99.0/24`)**:
  - Unknown attachments from the SEG, high-risk executables intercepted by NGFW-1 TLS inspection, and untrusted files uploaded to cloud object storage (S3) are held in quarantine and routed via `INT-03` / cloud event triggers for **dynamic behavioral detonation** across instrumented Windows/Linux VMs.
  - Detects evasion techniques (sleep-patching, API hooking checks, outbound C2 callbacks, registry persistence).
- **Closed-Loop Feedback to All Layers**:
  - Within seconds of a malicious verdict, the sandbox generates **SHA-256 hashes, YARA rules, and C2 domains/IPs**, pushing them automatically via the Security Mgmt Console (`10.10.99.30`) to:
    1. **NGFW-1 / Cloud NGFW** (block C2 IP/FQDN egress),
    2. **NIPS-1 / NIDS-2 / Cloud NIDS** (deploy new network signatures), and
    3. **EDR / SEG** (retrospectively quarantine any matching files across endpoints and mailboxes).

---

## 5. Threat & Risk Assessment Matrix

| Threat ID | Specific Threat Scenario & Attack Vector | Likelihood | Impact | Inherent Risk | Blueprint Mitigation Controls | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **T-01** | **Phishing Email with Zero-Day Macro/Dropper** targeting finance staff (`10.10.10.0/24`) to gain initial foothold | **High** | **High** | **Critical** | SEG (`172.16.10.20`) SPF/DKIM/DMARC + CDR macro stripping; `INT-03` forwarding to Malware Sandbox (`10.10.99.20`); EDR behavioral blocking & automated host isolation | **Low** |
| **T-02** | **Public Web/API Exploitation** (SQLi, Log4j RCE) against DMZ Reverse Proxy or Cloud Ingress | **High** | **High** | **Critical** | Perimeter NGFW-1 (`PERIM-01`) + Cloud WAF (`CLD-01`) OWASP filtering; Inline **NIPS-1** signature drops (`sid:9000001-9000002`); DMZ lateral isolation (`INT-02`) | **Low** |
| **T-03** | **Ransomware Lateral Movement** via SMB/RDP/WinRM across internal workstations & core ERP DBs | **Medium** | **Critical** | **Critical** | `INT-06` blocks workstation-to-workstation TCP `445/3389/5985`; `INT-07` blocks direct SQL access; **NIDS-2** alerts on SMB bursts (`sid:9000003`); EDR ransomware rollback & isolation | **Low** |
| **T-04** | **Hybrid Boundary Pivot (DMZ or Cloud App → On-Prem AD/Endpoints)** exploiting overly flat VPN routes | **Medium** | **Critical** | **High** | `INT-02` blocks DMZ→AD/Endpoints; `HYB-04`/`HYB-05` enforce one-way hybrid trust & block Cloud→Workstation initiation; HIDS/HIPS on AD (`10.10.20.0/24`) + `NIDS-2` Kerberoast detection (`sid:9000004`) | **Low** |
| **T-05** | **Cloud SSRF & Metadata Credential Theft** (`169.254.169.254`) from compromised microservice container | **Medium** | **High** | **High** | IMDSv2 enforcement + CWPP least-privilege IAM roles; **Cloud NIDS** VPC Traffic Mirror alert (`sid:9000005`); `CLD-05` strict egress FQDN allowlist blocking attacker C2 | **Low** |
| **T-06** | **Stealthy Data Exfiltration & C2 Tunneling** (DNS tunneling or unauthorized outbound HTTPS) | **Medium** | **High** | **High** | Outbound TLS inspection & URL filtering (`INT-08`); Cloud NGFW egress allowlist (`CLD-05`); **IDS** DNS entropy/length anomaly rule (`sid:9000006`); DLP on SEG (`PERIM-05`) | **Low** |
| **T-07** | **Compromised Administrative Credentials / Brute Force** against remote access or cloud data tier | **Medium** | **High** | **High** | Hardware MFA + mTLS Bastion (`PERIM-03`) with Geo-IP filtering; PAM session recording; `HYB-04` & `CLD-04` block direct client/ingress access to databases | **Low** |

---

## 6. SOC Integration & Automated Validation

### 6.1 Centralized SIEM/SOAR Correlation
All security tiers forward normalized logs to the on-premises SIEM (`10.10.99.10`):
- **Firewall Deny Logs** (`PERIM-99`, `INT-99`, `HYB-99`, `CLD-99`) + **Cloud VPC Flow Logs** (over TLS syslog `HYB-03`)
- **NIPS-1 / NIDS-2 / Cloud NIDS** alerts + **HIDS/EDR** process telemetry
- **SEG & Sandbox Detonation** verdicts

When correlated (e.g., *SEG Quarantine + EDR Suspicious PowerShell + NIDS-2 SMB Scan*), SOAR executes an automated playbook: isolate endpoint via EDR, revoke Kerberos/IAM session tokens, block C2 IP on NGFW-1 and Cloud NGFW, and open a Priority-1 SOC ticket.

### 6.2 Executable Policy Validation & Simulation
To verify accuracy and enforce best practices continuously, run the automated validation suite:
- **Validator & Traffic Simulator:** [`scripts/validate_blueprint.py`](./scripts/validate_blueprint.py)
- **Unit Test Suite:** [`tests/test_blueprint.py`](./tests/test_blueprint.py)
