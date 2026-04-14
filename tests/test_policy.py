import unittest

from sdn_mininet.policy import evaluate_flow


class PolicyTest(unittest.TestCase):
    def test_arp_is_allowed(self) -> None:
        decision = evaluate_flow(eth_type=0x0806)
        self.assertTrue(decision.allowed)

    def test_icmp_between_h1_and_h2_is_allowed(self) -> None:
        decision = evaluate_flow(
            eth_type=0x0800,
            ip_proto=1,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
        )
        self.assertEqual(decision.action, "ALLOW")

    def test_icmp_to_h3_is_blocked(self) -> None:
        decision = evaluate_flow(
            eth_type=0x0800,
            ip_proto=1,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.3",
        )
        self.assertEqual(decision.action, "DROP")

    def test_iperf_flow_between_h2_and_h3_is_allowed(self) -> None:
        decision = evaluate_flow(
            eth_type=0x0800,
            ip_proto=6,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.3",
            tcp_dst=5001,
        )
        self.assertEqual(decision.action, "ALLOW")

    def test_udp_flow_between_h1_and_h3_is_allowed(self) -> None:
        decision = evaluate_flow(
            eth_type=0x0800,
            ip_proto=17,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.3",
            udp_dst=5002,
        )
        self.assertEqual(decision.action, "ALLOW")


if __name__ == "__main__":
    unittest.main()
