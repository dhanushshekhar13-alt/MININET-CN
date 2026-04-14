from __future__ import annotations

from dataclasses import dataclass


HOST_IPS = {
    "10.0.0.1": "h1",
    "10.0.0.2": "h2",
    "10.0.0.3": "h3",
}


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    action: str
    reason: str

    @property
    def allowed(self) -> bool:
        return self.action == "ALLOW"


def evaluate_flow(
    eth_type: int,
    ip_proto: int | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    tcp_dst: int | None = None,
    udp_dst: int | None = None,
) -> PolicyDecision:
    if eth_type == 0x0806:
        return PolicyDecision("ALLOW", "ARP is always allowed")

    if eth_type != 0x0800 or not src_ip or not dst_ip:
        return PolicyDecision("ALLOW", "Non-IPv4 traffic is not restricted")

    src_host = HOST_IPS.get(src_ip, src_ip)
    dst_host = HOST_IPS.get(dst_ip, dst_ip)

    if ip_proto == 1:
        allowed_pairs = {("h1", "h2"), ("h2", "h1")}
        if (src_host, dst_host) in allowed_pairs:
            return PolicyDecision("ALLOW", "ICMP allowed between h1 and h2")
        return PolicyDecision("DROP", "ICMP involving h3 is blocked")

    if ip_proto == 6 and tcp_dst == 5001:
        allowed_pairs = {("h2", "h3"), ("h3", "h2")}
        if (src_host, dst_host) in allowed_pairs:
            return PolicyDecision("ALLOW", "TCP iperf traffic allowed on port 5001")
        return PolicyDecision("DROP", "TCP port 5001 is restricted to h2 and h3")

    if ip_proto == 17 and udp_dst == 5002:
        allowed_pairs = {("h1", "h3"), ("h3", "h1")}
        if (src_host, dst_host) in allowed_pairs:
            return PolicyDecision("ALLOW", "UDP traffic allowed on port 5002")
        return PolicyDecision("DROP", "UDP port 5002 is restricted to h1 and h3")

    return PolicyDecision("ALLOW", "Traffic not covered by restrictive policy")
