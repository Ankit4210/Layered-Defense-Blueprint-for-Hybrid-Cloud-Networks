"""Unit tests for the Hybrid Cloud Layered Defense Blueprint tooling."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from generate_topology import build_topology, generate_drawio_xml, generate_svg  # noqa: E402
from validate_blueprint import (  # noqa: E402
    TrafficFlow,
    default_simulation_cases,
    evaluate_flow,
    validate_drawio_topology,
    validate_firewall_policy,
    validate_ids_rules,
)


class BlueprintTestSuite(unittest.TestCase):
    """Verify topology generation, policy invariants, and traffic enforcement."""

    def test_topology_generation_outputs_valid_structures(self) -> None:
        zones, nodes, edges = build_topology()
        self.assertGreaterEqual(len(zones), 10)
        self.assertGreaterEqual(len(nodes), 20)
        self.assertGreaterEqual(len(edges), 20)

        drawio_xml = generate_drawio_xml(zones, nodes, edges)
        svg_xml = generate_svg(zones, nodes, edges)
        self.assertIn("<mxfile", drawio_xml)
        self.assertIn("z_dmz", drawio_xml)
        self.assertIn("<svg", svg_xml)

    def test_canonical_artifacts_pass_validation(self) -> None:
        policy, fw_errors = validate_firewall_policy(ROOT / "policies" / "firewall_rules.json")
        self.assertEqual(fw_errors, [])
        self.assertEqual(validate_drawio_topology(ROOT / "network_topology.drawio"), [])
        self.assertEqual(validate_ids_rules(ROOT / "policies" / "ids_rules.rules"), [])

        for flow in default_simulation_cases():
            action, _ = evaluate_flow(policy, flow)
            self.assertEqual(action, flow.expected_action, msg=f"{flow.flow_id} failed: {flow.description}")

    def test_unmatched_traffic_hits_explicit_deny(self) -> None:
        policy, _ = validate_firewall_policy(ROOT / "policies" / "firewall_rules.json")
        unknown_flow = TrafficFlow(
            "TEST-UNMATCHED",
            "cloud_vpc_ngfw",
            "10.20.10.50",
            "10.20.20.50",
            "TCP",
            22,
            "DENY",
            "SSH from App subnet to Data subnet must be denied",
        )
        action, rule_id = evaluate_flow(policy, unknown_flow)
        self.assertEqual(action, "DENY")
        self.assertEqual(rule_id, "CLD-99")


if __name__ == "__main__":
    unittest.main()
