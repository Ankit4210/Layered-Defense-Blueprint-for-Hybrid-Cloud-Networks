"""Validate and simulate the Hybrid Cloud Layered Defense Blueprint artifacts.

Checks:
1. Firewall policy schema, CIDR validity, stateful + L7 coverage, and default-deny posture.
2. Draw.io topology XML integrity and presence of required hybrid-cloud zones.
3. Suricata/Snort IDS/IPS rules syntax sanity.
4. Simulated packet/flow evaluation across Perimeter, Internal, Hybrid, and Cloud boundaries.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET


@dataclass(frozen=True)
class TrafficFlow:
    """Simulated packet/session flow evaluated against a firewall boundary."""

    flow_id: str
    boundary_id: str
    src_ip: str
    dst_ip: str
    protocol: str
    port: int
    expected_action: str
    description: str


def _parse_zone_networks(zones_cfg: dict[str, list[str]]) -> dict[str, list[ipaddress.IPv4Network]]:
    parsed: dict[str, list[ipaddress.IPv4Network]] = {}
    for zone_name, cidrs in zones_cfg.items():
        if not cidrs:
            raise ValueError(f"Zone '{zone_name}' must define at least one CIDR.")
        parsed[zone_name] = [ipaddress.ip_network(cidr, strict=False) for cidr in cidrs]
    return parsed


def _ip_in_zone_list(
    ip: ipaddress.IPv4Address,
    zone_names: list[str],
    zones: dict[str, list[ipaddress.IPv4Network]],
) -> bool:
    if "ANY" in zone_names:
        return True
    for zname in zone_names:
        for net in zones[zname]:
            if ip in net:
                return True
    return False


def validate_firewall_policy(policy_path: Path) -> tuple[dict, list[str]]:
    """Validate firewall policy structure, best practices, and security invariants."""
    errors: list[str] = []
    policy = json.loads(policy_path.read_text(encoding="utf-8"))

    zones = _parse_zone_networks(policy.get("zones", {}))
    boundaries = policy.get("boundaries", [])
    if len(boundaries) < 4:
        errors.append(f"Expected at least 4 firewall boundaries, found {len(boundaries)}.")

    seen_rule_ids: set[str] = set()
    for boundary in boundaries:
        bid = boundary["id"]
        rules = sorted(boundary.get("rules", []), key=lambda r: r["priority"])
        if not rules:
            errors.append(f"Boundary '{bid}' defines no rules.")
            continue

        priorities: list[int] = []
        for rule in rules:
            rid = rule["rule_id"]
            if rid in seen_rule_ids:
                errors.append(f"Duplicate rule_id '{rid}'.")
            seen_rule_ids.add(rid)
            priorities.append(rule["priority"])

            for zkey in ("source_zones", "destination_zones"):
                for zname in rule[zkey]:
                    if zname != "ANY" and zname not in zones:
                        errors.append(f"Rule '{rid}' references unknown zone '{zname}'.")

            if not rule.get("stateful", False):
                errors.append(f"Rule '{rid}' does not enable stateful inspection.")
            if not rule.get("l7_filter"):
                errors.append(f"Rule '{rid}' is missing application-layer (L7) filtering details.")

            if (
                rule["action"] == "ALLOW"
                and "ANY" in rule["source_zones"]
                and "ANY" in rule["destination_zones"]
            ):
                errors.append(f"Rule '{rid}' violates least privilege: ALLOW ANY -> ANY.")

        if len(priorities) != len(set(priorities)):
            errors.append(f"Boundary '{bid}' has duplicate rule priorities.")

        last_rule = rules[-1]
        if not (
            last_rule["action"] == "DENY"
            and "ANY" in last_rule["source_zones"]
            and "ANY" in last_rule["destination_zones"]
        ):
            errors.append(f"Boundary '{bid}' must terminate with an explicit DENY ANY -> ANY rule.")

    return policy, errors


def evaluate_flow(policy: dict, flow: TrafficFlow) -> tuple[str, str]:
    """Evaluate a simulated flow against the specified boundary using first-match-wins."""
    zones = _parse_zone_networks(policy["zones"])
    src = ipaddress.ip_address(flow.src_ip)
    dst = ipaddress.ip_address(flow.dst_ip)

    boundary = next((b for b in policy["boundaries"] if b["id"] == flow.boundary_id), None)
    if boundary is None:
        raise KeyError(f"Unknown boundary '{flow.boundary_id}'.")

    for rule in sorted(boundary["rules"], key=lambda r: r["priority"]):
        src_match = _ip_in_zone_list(src, rule["source_zones"], zones)
        dst_match = _ip_in_zone_list(dst, rule["destination_zones"], zones)
        proto_match = rule["protocol"] == "ANY" or rule["protocol"].upper() == flow.protocol.upper()
        port_match = "ANY" in rule["ports"] or flow.port in rule["ports"]

        if src_match and dst_match and proto_match and port_match:
            return rule["action"], rule["rule_id"]

    return "DENY", "IMPLICIT_DENY"


def validate_drawio_topology(drawio_path: Path) -> list[str]:
    """Verify draw.io XML structure and required hybrid-cloud zones."""
    errors: list[str] = []
    if not drawio_path.exists():
        return [f"Missing topology file: {drawio_path}"]

    tree = ET.parse(drawio_path)
    root = tree.getroot()
    if root.tag != "mxfile":
        errors.append("Root XML tag must be <mxfile>.")

    cell_ids = {cell.attrib.get("id") for cell in root.findall(".//mxCell")}
    required_zones = {
        "z_untrusted",
        "z_dmz",
        "z_onprem",
        "z_endpoints",
        "z_identity",
        "z_apps",
        "z_sec_mgmt",
        "z_cloud_vpc",
        "z_cloud_pub",
        "z_cloud_app",
        "z_cloud_data",
    }
    missing = sorted(required_zones - cell_ids)
    if missing:
        errors.append(f"Topology XML is missing required zones: {', '.join(missing)}")
    return errors


def validate_ids_rules(rules_path: Path) -> list[str]:
    """Validate that Suricata/Snort IDS/IPS rules are well-formed and carry unique SIDs."""
    errors: list[str] = []
    if not rules_path.exists():
        return [f"Missing IDS rules file: {rules_path}"]

    rule_pattern = re.compile(r"^(alert|drop|reject|pass)\s+\S+\s+.+\s+->\s+.+\(.+sid:(\d+);.+\)$")
    sids: set[str] = set()
    rule_count = 0

    for lineno, raw in enumerate(rules_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = rule_pattern.match(line)
        if not match:
            errors.append(f"Invalid IDS rule syntax at line {lineno}: {line[:60]}")
            continue
        sid = match.group(2)
        if sid in sids:
            errors.append(f"Duplicate IDS SID {sid} at line {lineno}.")
        sids.add(sid)
        rule_count += 1

    if rule_count < 4:
        errors.append(f"Expected at least 4 IDS/IPS rules, found {rule_count}.")
    return errors


def default_simulation_cases() -> list[TrafficFlow]:
    """Return representative allowed and blocked hybrid-cloud traffic scenarios."""
    return [
        TrafficFlow("SIM-01", "perimeter_ngfw1", "198.51.100.42", "172.16.10.10", "TCP", 443, "ALLOW", "Public HTTPS to DMZ Web Reverse Proxy"),
        TrafficFlow("SIM-02", "perimeter_ngfw1", "198.51.100.42", "10.10.30.15", "TCP", 1433, "DENY", "Direct Internet SQL attempt to On-Prem DB"),
        TrafficFlow("SIM-03", "internal_ngfw2", "172.16.10.10", "10.10.20.5", "TCP", 389, "DENY", "Compromised DMZ Web attempting AD LDAP pivot"),
        TrafficFlow("SIM-04", "internal_ngfw2", "172.16.10.10", "10.10.30.20", "TCP", 8443, "ALLOW", "DMZ Reverse Proxy calling Internal App mTLS API"),
        TrafficFlow("SIM-05", "internal_ngfw2", "10.10.10.55", "10.10.10.88", "TCP", 445, "DENY", "Workstation-to-Workstation SMB ransomware lateral move"),
        TrafficFlow("SIM-06", "hybrid_tunnel_gw", "10.10.30.20", "10.20.10.12", "TCP", 8443, "ALLOW", "On-Prem App calling Cloud Microservice over IPsec"),
        TrafficFlow("SIM-07", "hybrid_tunnel_gw", "10.10.10.55", "10.20.20.10", "TCP", 5432, "DENY", "Endpoint attempting direct access to Cloud RDS"),
        TrafficFlow("SIM-08", "cloud_vpc_ngfw", "10.20.10.12", "10.20.20.10", "TCP", 5432, "ALLOW", "Cloud App Tier connecting to Cloud Data Tier RDS"),
        TrafficFlow("SIM-09", "cloud_vpc_ngfw", "10.20.1.15", "10.20.20.10", "TCP", 5432, "DENY", "Cloud Ingress Subnet attempting direct RDS bypass"),
    ]


def main() -> int:
    """Run all blueprint validations and traffic simulations."""
    root = Path(__file__).resolve().parent.parent
    policy, fw_errors = validate_firewall_policy(root / "policies" / "firewall_rules.json")
    topo_errors = validate_drawio_topology(root / "network_topology.drawio")
    ids_errors = validate_ids_rules(root / "policies" / "ids_rules.rules")

    all_errors = fw_errors + topo_errors + ids_errors
    if all_errors:
        print("VALIDATION FAILED:")
        for err in all_errors:
            print(f"  - {err}")
        return 1

    print("[OK] Firewall policy schema, stateful/L7 checks, and default-deny posture verified.")
    print("[OK] Draw.io topology XML and hybrid-cloud segmentation zones verified.")
    print("[OK] Suricata/Snort IDS/IPS rules syntax and SID uniqueness verified.\n")

    print("Running Hybrid Cloud Boundary Traffic Simulations:")
    sim_failures = 0
    for flow in default_simulation_cases():
        actual, matched_rule = evaluate_flow(policy, flow)
        passed = actual == flow.expected_action
        status = "PASS" if passed else "FAIL"
        if not passed:
            sim_failures += 1
        print(
            f"  [{status}] {flow.flow_id} | {flow.boundary_id:<16} | "
            f"{flow.src_ip} -> {flow.dst_ip}:{flow.port}/{flow.protocol} | "
            f"Expected={flow.expected_action}, Actual={actual} ({matched_rule}) | {flow.description}"
        )

    return 1 if sim_failures else 0


if __name__ == "__main__":
    sys.exit(main())
