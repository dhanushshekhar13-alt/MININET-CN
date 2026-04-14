import unittest

from sdn_mininet.stats import TrafficRecord, TrafficStats, classify_protocol


class TrafficStatsTest(unittest.TestCase):
    def test_protocol_classification(self) -> None:
        self.assertEqual(classify_protocol(0x0806), "ARP")
        self.assertEqual(classify_protocol(0x0800, 1), "ICMP")
        self.assertEqual(classify_protocol(0x0800, 6), "TCP")
        self.assertEqual(classify_protocol(0x0800, 17), "UDP")

    def test_distribution_and_totals(self) -> None:
        stats = TrafficStats()
        stats.observe(TrafficRecord("ICMP", "10.0.0.1", "10.0.0.2", 98))
        stats.observe(TrafficRecord("TCP", "10.0.0.2", "10.0.0.3", 120))
        stats.observe(TrafficRecord("UDP", "10.0.0.1", "10.0.0.3", 140))
        stats.observe(TrafficRecord("ICMP", "10.0.0.2", "10.0.0.1", 98))

        self.assertEqual(stats.total_packets, 4)
        self.assertEqual(stats.total_bytes, 456)
        distribution = stats.distribution()
        self.assertEqual(distribution[0]["protocol"], "ICMP")
        self.assertEqual(distribution[0]["packets"], 2)
        self.assertEqual(distribution[0]["percentage"], 50.0)
