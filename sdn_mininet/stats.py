from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field


@dataclass(slots=True)
class TrafficRecord:
    protocol: str
    source: str
    destination: str
    length: int


@dataclass(slots=True)
class TrafficStats:
    packet_counts: Counter[str] = field(default_factory=Counter)
    byte_counts: Counter[str] = field(default_factory=Counter)
    total_packets: int = 0
    total_bytes: int = 0

    def observe(self, record: TrafficRecord) -> None:
        self.packet_counts[record.protocol] += 1
        self.byte_counts[record.protocol] += record.length
        self.total_packets += 1
        self.total_bytes += record.length

    def distribution(self) -> list[dict[str, float | int | str]]:
        total = self.total_packets or 1
        rows: list[dict[str, float | int | str]] = []
        for protocol, count in sorted(
            self.packet_counts.items(), key=lambda item: (-item[1], item[0])
        ):
            rows.append(
                {
                    "protocol": protocol,
                    "packets": count,
                    "bytes": self.byte_counts[protocol],
                    "percentage": round((count / total) * 100, 2),
                }
            )
        return rows


def classify_protocol(eth_type: int, ip_proto: int | None = None) -> str:
    if eth_type == 0x0806:
        return "ARP"
    if eth_type != 0x0800:
        return "OTHER"
    if ip_proto == 1:
        return "ICMP"
    if ip_proto == 6:
        return "TCP"
    if ip_proto == 17:
        return "UDP"
    return "OTHER"
