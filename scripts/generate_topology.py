"""Generate the Hybrid Cloud Layered Defense Network Topology in draw.io and SVG formats.

Produces:
- network_topology.drawio (mxGraphModel XML compatible with diagrams.net / draw.io)
- network_topology.svg (standalone vector rendering for immediate preview)
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import html
import xml.etree.ElementTree as ET


@dataclass(frozen=True)
class ZoneStyle:
    """Visual styling for a trust zone or security boundary."""

    fill: str
    stroke: str
    header_fill: str
    dashed: bool = False


@dataclass(frozen=True)
class Zone:
    """Container box representing a network segment or trust zone."""

    zone_id: str
    label: str
    x: int
    y: int
    w: int
    h: int
    style: ZoneStyle
    parent_id: str = "1"


@dataclass(frozen=True)
class Node:
    """Network asset, firewall, sensor, or workload inside a zone."""

    node_id: str
    label: str
    x: int
    y: int
    w: int
    h: int
    fill: str
    stroke: str
    parent_id: str = "1"
    font_color: str = "#111827"


@dataclass(frozen=True)
class Edge:
    """Directed traffic or telemetry flow between two nodes."""

    edge_id: str
    source: str
    target: str
    label: str
    stroke: str
    dashed: bool = False
    bidirectional: bool = False


ZONE_STYLES = {
    "untrusted": ZoneStyle(fill="#FEF2F2", stroke="#DC2626", header_fill="#FEE2E2", dashed=True),
    "boundary": ZoneStyle(fill="#FFF7ED", stroke="#EA580C", header_fill="#FFEDD5", dashed=True),
    "dmz": ZoneStyle(fill="#FEFCE8", stroke="#CA8A04", header_fill="#FEF08A"),
    "internal": ZoneStyle(fill="#EFF6FF", stroke="#2563EB", header_fill="#DBEAFE"),
    "security": ZoneStyle(fill="#F5F3FF", stroke="#7C3AED", header_fill="#EDE9FE"),
    "cloud": ZoneStyle(fill="#ECFDF5", stroke="#059669", header_fill="#D1FAE5"),
    "cloud_data": ZoneStyle(fill="#F0FDFA", stroke="#0D9488", header_fill="#CCFBF1"),
}


def build_topology() -> tuple[list[Zone], list[Node], list[Edge]]:
    """Return the canonical zones, nodes, and edges for the hybrid cloud topology."""
    zones = [
        Zone("z_untrusted", "UNTRUSTED ZONE (Internet / External)", 30, 60, 220, 930, ZONE_STYLES["untrusted"]),
        Zone("z_perimeter", "PERIMETER BOUNDARY", 290, 60, 190, 930, ZONE_STYLES["boundary"]),
        Zone("z_dmz", "ON-PREM DMZ (172.16.10.0/24)", 520, 60, 230, 420, ZONE_STYLES["dmz"]),
        Zone("z_internal_fw", "INTERNAL & HYBRID BOUNDARY", 520, 520, 230, 470, ZONE_STYLES["boundary"]),
        Zone("z_onprem", "ON-PREMISES INTERNAL (10.10.0.0/16)", 790, 60, 340, 930, ZONE_STYLES["internal"]),
        Zone("z_endpoints", "Endpoints VLAN (10.10.10.0/24)", 810, 110, 300, 155, ZONE_STYLES["internal"], "z_onprem"),
        Zone("z_identity", "Identity & AD VLAN (10.10.20.0/24)", 810, 285, 300, 155, ZONE_STYLES["internal"], "z_onprem"),
        Zone("z_apps", "Internal Apps & DB (10.10.30.0/24)", 810, 460, 300, 165, ZONE_STYLES["internal"], "z_onprem"),
        Zone("z_sec_mgmt", "Security & Mgmt VLAN (10.10.99.0/24)", 810, 650, 300, 315, ZONE_STYLES["security"], "z_onprem"),
        Zone("z_cloud_vpc", "CLOUD VPC (10.20.0.0/16)", 1170, 60, 400, 930, ZONE_STYLES["cloud"]),
        Zone("z_cloud_pub", "Cloud Ingress Subnet (10.20.1.0/24)", 1190, 110, 360, 190, ZONE_STYLES["dmz"], "z_cloud_vpc"),
        Zone("z_cloud_app", "Cloud App Subnet (10.20.10.0/24)", 1190, 325, 360, 200, ZONE_STYLES["cloud"], "z_cloud_vpc"),
        Zone("z_cloud_data", "Cloud Data Subnet (10.20.20.0/24)", 1190, 550, 360, 175, ZONE_STYLES["cloud_data"], "z_cloud_vpc"),
        Zone("z_cloud_sec", "Cloud Security Subnet (10.20.99.0/24)", 1190, 750, 360, 215, ZONE_STYLES["security"], "z_cloud_vpc"),
    ]

    nodes = [
        # Untrusted
        Node("n_internet", "Internet / Threat Actors", 55, 130, 170, 65, "#FECACA", "#B91C1C"),
        Node("n_remote_users", "Remote Users / Partners\n(Zero-Trust VPN / TLS)", 55, 230, 170, 70, "#FEE2E2", "#DC2626"),
        Node("n_ext_mail", "External Mail Servers\n(SMTP / TLS)", 55, 335, 170, 65, "#FEE2E2", "#DC2626"),
        Node("n_threat_feeds", "Threat Intel & Cloud\nSandbox Signatures", 55, 815, 170, 70, "#EDE9FE", "#7C3AED"),
        # Perimeter Boundary
        Node("n_edge_router", "Edge Router +\nDDoS Mitigation", 310, 125, 150, 65, "#FED7AA", "#C2410C"),
        Node("n_ngfw1", "Perimeter NGFW-1\nStateful + L7 WAF/TLS", 310, 225, 150, 85, "#FDBA74", "#9A3412"),
        Node("n_nips1", "Inline NIPS Sensor-1\n(Signature + Anomaly)", 310, 355, 150, 75, "#DDD6FE", "#6D28D9"),
        # On-Prem DMZ
        Node("n_rev_proxy", "Reverse Proxy / Web Tier\n172.16.10.10 [HIDS]", 545, 120, 180, 65, "#FEF08A", "#A16207"),
        Node("n_seg", "Secure Email Gateway\n172.16.10.20 [DMARC/CDR]", 545, 210, 180, 65, "#FEF08A", "#A16207"),
        Node("n_api_gw", "Public API Gateway\n172.16.10.30 [HIDS]", 545, 300, 180, 65, "#FEF08A", "#A16207"),
        Node("n_bastion", "Jump / Bastion Host\n172.16.10.40 [MFA+PAM]", 545, 390, 180, 65, "#FEF08A", "#A16207"),
        # Internal Boundary
        Node("n_ngfw2", "Internal Seg NGFW-2\nStateful + L7 App-ID", 545, 580, 180, 80, "#FDBA74", "#9A3412"),
        Node("n_nids2", "Passive NIDS Sensor-2\n(SPAN / TAP Mirror)", 545, 695, 180, 75, "#DDD6FE", "#6D28D9"),
        Node("n_vpn_gw", "IPsec / Direct Connect GW\n(169.254.10.1/30)", 545, 810, 180, 80, "#FED7AA", "#C2410C"),
        # On-Prem Internal
        Node("n_endpoints", "Workstations & VDI\n10.10.10.0/24 [EDR + HIDS]", 830, 155, 260, 80, "#BFDBFE", "#1D4ED8", "z_endpoints"),
        Node("n_ad", "Active Directory & IAM\n10.10.20.0/24 [HIDS/HIPS]", 830, 330, 260, 80, "#BFDBFE", "#1D4ED8", "z_identity"),
        Node("n_core_db", "ERP Apps & Core SQL DB\n10.10.30.0/24 [EDR + HIDS]", 830, 505, 260, 85, "#BFDBFE", "#1D4ED8", "z_apps"),
        Node("n_siem", "SIEM / SOAR Correlation\n10.10.99.10", 830, 695, 260, 65, "#DDD6FE", "#6D28D9", "z_sec_mgmt"),
        Node("n_sandbox", "Malware Sandbox Detonation\n10.10.99.20 (Isolated VLAN)", 830, 780, 260, 65, "#DDD6FE", "#6D28D9", "z_sec_mgmt"),
        Node("n_sec_ctrl", "IDS/IPS & EDR Manager\n10.10.99.30", 830, 865, 260, 65, "#DDD6FE", "#6D28D9", "z_sec_mgmt"),
        # Cloud VPC
        Node("n_cloud_waf", "Cloud WAF & ALB\n(HTTPS 443 Only)", 1210, 155, 155, 65, "#FEF08A", "#A16207", "z_cloud_pub"),
        Node("n_cloud_ngfw", "Cloud NGFW / NAT\n(L7 + Egress Filter)", 1380, 155, 155, 65, "#FDBA74", "#9A3412", "z_cloud_pub"),
        Node("n_tgw", "Cloud Transit / VPN GW (169.254.10.2/30)", 1210, 235, 325, 48, "#FED7AA", "#C2410C", "z_cloud_pub"),
        Node("n_cloud_app", "Microservices / Containers\n10.20.10.0/24 [CWPP + HIDS]", 1210, 375, 325, 65, "#A7F3D0", "#047857", "z_cloud_app"),
        Node("n_cloud_nids", "Cloud NIDS Sensor (VPC Traffic Mirror)", 1210, 452, 325, 52, "#DDD6FE", "#6D28D9", "z_cloud_app"),
        Node("n_cloud_db", "Managed RDS & Encrypted S3\n10.20.20.0/24 [PrivateLink / KMS]", 1210, 600, 325, 90, "#99F6E4", "#0F766E", "z_cloud_data"),
        Node("n_cloud_sandbox", "Cloud Malware Scanner & Sandbox\n(Object Upload Detonation)", 1210, 795, 325, 65, "#DDD6FE", "#6D28D9", "z_cloud_sec"),
        Node("n_cloud_logs", "VPC Flow Logs & Cloud IDS -> SIEM", 1210, 878, 325, 62, "#DDD6FE", "#6D28D9", "z_cloud_sec"),
    ]

    edges = [
        Edge("e_inet_edge", "n_internet", "n_edge_router", "HTTPS/TLS", "#DC2626"),
        Edge("e_user_edge", "n_remote_users", "n_edge_router", "VPN/HTTPS", "#EA580C"),
        Edge("e_mail_edge", "n_ext_mail", "n_edge_router", "SMTP TLS", "#CA8A04"),
        Edge("e_edge_fw", "n_edge_router", "n_ngfw1", "Inspect", "#EA580C"),
        Edge("e_fw_ips", "n_ngfw1", "n_nips1", "Inline", "#7C3AED"),
        Edge("e_ips_web", "n_nips1", "n_rev_proxy", "443 Allow", "#16A34A"),
        Edge("e_ips_seg", "n_nips1", "n_seg", "25 Allow", "#16A34A"),
        Edge("e_ips_api", "n_nips1", "n_api_gw", "443 Allow", "#16A34A"),
        Edge("e_web_fw2", "n_rev_proxy", "n_ngfw2", "API/App", "#2563EB"),
        Edge("e_seg_sandbox", "n_seg", "n_sandbox", "Detonate", "#7C3AED"),
        Edge("e_seg_ep", "n_seg", "n_endpoints", "Clean Mail", "#16A34A"),
        Edge("e_fw2_ep", "n_ngfw2", "n_endpoints", "Filtered", "#2563EB"),
        Edge("e_fw2_ad", "n_ngfw2", "n_ad", "Auth/LDAPS", "#2563EB"),
        Edge("e_fw2_db", "n_ngfw2", "n_core_db", "App->SQL", "#2563EB"),
        Edge("e_fw2_nids", "n_ngfw2", "n_nids2", "SPAN Copy", "#7C3AED", dashed=True),
        Edge("e_nids_siem", "n_nids2", "n_siem", "Alerts", "#7C3AED", dashed=True),
        Edge("e_fw2_vpn", "n_ngfw2", "n_vpn_gw", "Hybrid", "#EA580C"),
        Edge("e_hybrid_ipsec", "n_vpn_gw", "n_tgw", "IPsec / Direct Connect", "#EA580C", bidirectional=True),
        Edge("e_inet_cwaf", "n_internet", "n_cloud_waf", "Cloud HTTPS", "#059669", dashed=True),
        Edge("e_cwaf_capp", "n_cloud_waf", "n_cloud_app", "mTLS", "#059669"),
        Edge("e_tgw_capp", "n_tgw", "n_cloud_app", "Hybrid API", "#059669", bidirectional=True),
        Edge("e_capp_cnids", "n_cloud_app", "n_cloud_nids", "Mirror", "#7C3AED", dashed=True),
        Edge("e_capp_cdb", "n_cloud_app", "n_cloud_db", "TLS SQL", "#0F766E"),
        Edge("e_cdb_csand", "n_cloud_db", "n_cloud_sandbox", "Scan Uploads", "#7C3AED", dashed=True),
        Edge("e_clogs_siem", "n_cloud_logs", "n_siem", "Telemetry", "#7C3AED", dashed=True),
        Edge("e_feeds_ctrl", "n_threat_feeds", "n_sec_ctrl", "IOC Sync", "#7C3AED", dashed=True),
    ]
    return zones, nodes, edges


def _absolute_coords(zones: list[Zone], nodes: list[Node]) -> dict[str, tuple[int, int, int, int]]:
    """Compute absolute canvas bounding boxes for all zones and nodes."""
    zone_map = {z.zone_id: z for z in zones}
    coords: dict[str, tuple[int, int, int, int]] = {}
    for z in zones:
        coords[z.zone_id] = (z.x, z.y, z.w, z.h)
    for n in nodes:
        coords[n.node_id] = (n.x, n.y, n.w, n.h)
    _ = zone_map
    return coords


def generate_drawio_xml(zones: list[Zone], nodes: list[Node], edges: list[Edge]) -> str:
    """Build a valid diagrams.net / draw.io mxfile XML string."""
    mxfile = ET.Element("mxfile", host="app.diagrams.net", agent="LayeredDefenseGenerator/1.0", version="24.0.0")
    diagram = ET.SubElement(mxfile, "diagram", id="hybrid-cloud-defense", name="Hybrid Cloud Layered Defense")
    model = ET.SubElement(
        diagram,
        "mxGraphModel",
        dx="1600",
        dy="1060",
        grid="1",
        gridSize="10",
        guides="1",
        tooltips="1",
        connect="1",
        arrows="1",
        fold="1",
        page="1",
        pageScale="1",
        pageWidth="1620",
        pageHeight="1080",
        math="0",
        shadow="0",
    )
    root = ET.SubElement(model, "root")
    ET.SubElement(root, "mxCell", id="0")
    ET.SubElement(root, "mxCell", id="1", parent="0")

    # Title banner
    title_cell = ET.SubElement(
        root,
        "mxCell",
        id="title_banner",
        value="Hybrid Cloud Layered Defense Blueprint — Network Topology & Security Controls",
        style="text;html=1;strokeColor=none;fillColor=#1E293B;fontColor=#FFFFFF;align=center;verticalAlign=middle;fontSize=16;fontStyle=1;rounded=1;",
        vertex="1",
        parent="1",
    )
    ET.SubElement(title_cell, "mxGeometry", x="30", y="10", width="1540", height="36", **{"as": "geometry"})

    # Zone lookup for relative child positioning inside draw.io groups
    zone_coords = {z.zone_id: (z.x, z.y) for z in zones}

    for z in zones:
        px, py = zone_coords.get(z.parent_id, (0, 0)) if z.parent_id != "1" else (0, 0)
        rel_x, rel_y = z.x - px, z.y - py
        dashed_flag = "1" if z.style.dashed else "0"
        style = (
            f"swimlane;whiteSpace=wrap;html=1;startSize=28;"
            f"fillColor={z.style.fill};strokeColor={z.style.stroke};"
            f"swimlaneFillColor={z.style.fill};dashed={dashed_flag};"
            f"fontStyle=1;fontSize=11;rounded=1;arcSize=6;"
        )
        cell = ET.SubElement(root, "mxCell", id=z.zone_id, value=z.label, style=style, vertex="1", parent=z.parent_id)
        ET.SubElement(cell, "mxGeometry", x=str(rel_x), y=str(rel_y), width=str(z.w), height=str(z.h), **{"as": "geometry"})

    for n in nodes:
        px, py = zone_coords.get(n.parent_id, (0, 0)) if n.parent_id != "1" else (0, 0)
        rel_x, rel_y = n.x - px, n.y - py
        style = (
            f"rounded=1;whiteSpace=wrap;html=1;arcSize=12;"
            f"fillColor={n.fill};strokeColor={n.stroke};strokeWidth=1.5;"
            f"fontColor={n.font_color};fontSize=11;fontStyle=1;"
        )
        label_html = "<br>".join(html.escape(line) for line in n.label.split("\n"))
        cell = ET.SubElement(root, "mxCell", id=n.node_id, value=label_html, style=style, vertex="1", parent=n.parent_id)
        ET.SubElement(cell, "mxGeometry", x=str(rel_x), y=str(rel_y), width=str(n.w), height=str(n.h), **{"as": "geometry"})

    for e in edges:
        dashed_flag = "1" if e.dashed else "0"
        start_arrow = "classic" if e.bidirectional else "none"
        style = (
            f"edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;html=1;"
            f"strokeColor={e.stroke};strokeWidth=1.6;dashed={dashed_flag};"
            f"startArrow={start_arrow};endArrow=classic;fontSize=9;fontColor={e.stroke};labelBackgroundColor=#FFFFFF;"
        )
        cell = ET.SubElement(
            root,
            "mxCell",
            id=e.edge_id,
            value=e.label,
            style=style,
            edge="1",
            parent="1",
            source=e.source,
            target=e.target,
        )
        ET.SubElement(cell, "mxGeometry", relative="1", **{"as": "geometry"})

    ET.indent(mxfile, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(mxfile, encoding="unicode")


def generate_svg(zones: list[Zone], nodes: list[Node], edges: list[Edge]) -> str:
    """Render a clean standalone SVG matching the draw.io coordinates."""
    coords = _absolute_coords(zones, nodes)
    lines = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="1060" viewBox="0 0 1600 1060" font-family="Segoe UI, Arial, sans-serif">',
        '  <defs>',
        '    <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">',
        '      <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />',
        '    </marker>',
        '  </defs>',
        '  <rect width="1600" height="1060" fill="#F8FAFC" />',
        '  <rect x="30" y="10" width="1540" height="36" rx="6" fill="#1E293B" />',
        '  <text x="800" y="33" text-anchor="middle" fill="#FFFFFF" font-size="16" font-weight="700">Hybrid Cloud Layered Defense Blueprint — Network Topology &amp; Security Controls</text>',
    ]

    for z in zones:
        dash = ' stroke-dasharray="6,4"' if z.style.dashed else ""
        lines.append(f'  <rect x="{z.x}" y="{z.y}" width="{z.w}" height="{z.h}" rx="8" fill="{z.style.fill}" stroke="{z.style.stroke}" stroke-width="1.8"{dash} />')
        lines.append(f'  <rect x="{z.x}" y="{z.y}" width="{z.w}" height="28" rx="8" fill="{z.style.header_fill}" stroke="{z.style.stroke}" stroke-width="1.2" />')
        lines.append(f'  <text x="{z.x + z.w / 2}" y="{z.y + 18}" text-anchor="middle" fill="#1E293B" font-size="11" font-weight="700">{html.escape(z.label)}</text>')

    for n in nodes:
        lines.append(f'  <rect x="{n.x}" y="{n.y}" width="{n.w}" height="{n.h}" rx="8" fill="{n.fill}" stroke="{n.stroke}" stroke-width="1.6" />')
        text_lines = n.label.split("\n")
        start_y = n.y + (n.h / 2) - ((len(text_lines) - 1) * 7) + 4
        for idx, tline in enumerate(text_lines):
            weight = "700" if idx == 0 else "500"
            size = "11" if idx == 0 else "10"
            lines.append(
                f'  <text x="{n.x + n.w / 2}" y="{start_y + idx * 14}" text-anchor="middle" fill="{n.font_color}" font-size="{size}" font-weight="{weight}">{html.escape(tline)}</text>'
            )

    for e in edges:
        sx, sy, sw, sh = coords[e.source]
        tx, ty, tw, th = coords[e.target]
        x1, y1 = sx + sw / 2, sy + sh / 2
        x2, y2 = tx + tw / 2, ty + th / 2
        if abs(x2 - x1) >= abs(y2 - y1):
            x1 = sx + sw if x2 > x1 else sx
            x2 = tx if x2 > sx else tx + tw
        else:
            y1 = sy + sh if y2 > y1 else sy
            y2 = ty if y2 > sy else ty + th
        dash = ' stroke-dasharray="5,4"' if e.dashed else ""
        marker_start = ' marker-start="url(#arrow)"' if e.bidirectional else ""
        lines.append(
            f'  <line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{e.stroke}" stroke-width="1.6"{dash}{marker_start} marker-end="url(#arrow)" />'
        )
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        lines.append(f'  <rect x="{mx - 34}" y="{my - 8}" width="68" height="14" rx="3" fill="#FFFFFF" fill-opacity="0.9" />')
        lines.append(f'  <text x="{mx}" y="{my + 3}" text-anchor="middle" fill="{e.stroke}" font-size="9" font-weight="700">{html.escape(e.label)}</text>')

    # Legend bar
    lines.extend([
        '  <rect x="30" y="1008" width="1540" height="36" rx="6" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="1" />',
        '  <text x="50" y="1030" fill="#1E293B" font-size="11" font-weight="700">Legend:</text>',
        '  <rect x="110" y="1019" width="14" height="14" rx="3" fill="#FDBA74" stroke="#9A3412" />',
        '  <text x="130" y="1030" fill="#334155" font-size="11">Stateful + L7 Firewall / WAF</text>',
        '  <rect x="310" y="1019" width="14" height="14" rx="3" fill="#DDD6FE" stroke="#6D28D9" />',
        '  <text x="330" y="1030" fill="#334155" font-size="11">IDS/IPS, Sandbox &amp; SIEM Telemetry</text>',
        '  <rect x="570" y="1019" width="14" height="14" rx="3" fill="#FEF08A" stroke="#A16207" />',
        '  <text x="590" y="1030" fill="#334155" font-size="11">DMZ / Public-Facing Tier</text>',
        '  <rect x="760" y="1019" width="14" height="14" rx="3" fill="#BFDBFE" stroke="#1D4ED8" />',
        '  <text x="780" y="1030" fill="#334155" font-size="11">On-Premises Protected Assets (EDR+HIDS)</text>',
        '  <rect x="1050" y="1019" width="14" height="14" rx="3" fill="#A7F3D0" stroke="#047857" />',
        '  <text x="1070" y="1030" fill="#334155" font-size="11">Cloud VPC Workloads &amp; Encrypted Data</text>',
        '  <line x1="1335" y1="1026" x2="1370" y2="1026" stroke="#7C3AED" stroke-width="1.8" stroke-dasharray="5,4" />',
        '  <text x="1378" y="1030" fill="#334155" font-size="11">Out-of-Band Mirror / Telemetry</text>',
        "</svg>",
    ])
    return "\n".join(lines)


def main() -> None:
    """Generate both draw.io and SVG topology files in the repository root."""
    root_dir = Path(__file__).resolve().parent.parent
    zones, nodes, edges = build_topology()
    (root_dir / "network_topology.drawio").write_text(generate_drawio_xml(zones, nodes, edges), encoding="utf-8")
    (root_dir / "network_topology.svg").write_text(generate_svg(zones, nodes, edges), encoding="utf-8")
    print(f"Generated topology: {len(zones)} zones, {len(nodes)} nodes, {len(edges)} edges.")


if __name__ == "__main__":
    main()
