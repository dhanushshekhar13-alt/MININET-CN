from __future__ import annotations

import sys
from pathlib import Path

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib.packet import ethernet, ipv4, packet, tcp, udp
from os_ken.ofproto import ofproto_v1_3

CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

try:
    from sdn_mininet.policy import evaluate_flow
    from sdn_mininet.stats import TrafficRecord, TrafficStats, classify_protocol
except ModuleNotFoundError:
    from policy import evaluate_flow
    from stats import TrafficRecord, TrafficStats, classify_protocol


class OrangePolicyController(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port: dict[int, dict[str, int]] = {}
        self.stats = TrafficStats()

    def add_flow(self, datapath, priority, match, actions, idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        instructions = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        datapath.send_msg(mod)

    def add_drop_flow(self, datapath, priority, match, idle_timeout=30, hard_timeout=0):
        parser = datapath.ofproto_parser
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=[],
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        datapath.send_msg(mod)

    def log_stats_summary(self) -> None:
        distribution = ", ".join(
            f"{row['protocol']}={row['packets']} packets ({row['percentage']}%)"
            for row in self.stats.distribution()
        )
        if not distribution:
            distribution = "no packets classified yet"
        self.logger.info(
            "classification_summary total_packets=%s total_bytes=%s %s",
            self.stats.total_packets,
            self.stats.total_bytes,
            distribution,
        )

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)
        self.logger.info("Table-miss flow installed on switch %s", datapath.id)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port

        out_port = self.mac_to_port[dpid].get(eth.dst, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)

        eth_type = eth.ethertype
        ip_proto = ip_pkt.proto if ip_pkt else None
        src_ip = ip_pkt.src if ip_pkt else None
        dst_ip = ip_pkt.dst if ip_pkt else None
        tcp_dst = tcp_pkt.dst_port if tcp_pkt else None
        udp_dst = udp_pkt.dst_port if udp_pkt else None
        protocol = classify_protocol(eth_type=eth_type, ip_proto=ip_proto)

        source = src_ip or eth.src
        destination = dst_ip or eth.dst
        self.stats.observe(
            TrafficRecord(
                protocol=protocol,
                source=source,
                destination=destination,
                length=len(msg.data),
            )
        )

        decision = evaluate_flow(
            eth_type=eth_type,
            ip_proto=ip_proto,
            src_ip=src_ip,
            dst_ip=dst_ip,
            tcp_dst=tcp_dst,
            udp_dst=udp_dst,
        )

        self.logger.info(
            "packet_in switch=%s protocol=%s src=%s dst=%s src_ip=%s dst_ip=%s action=%s reason=%s",
            dpid,
            protocol,
            eth.src,
            eth.dst,
            src_ip,
            dst_ip,
            decision.action,
            decision.reason,
        )
        self.log_stats_summary()

        if ip_pkt:
            match_fields = {
                "eth_type": 0x0800,
                "ipv4_src": ip_pkt.src,
                "ipv4_dst": ip_pkt.dst,
                "ip_proto": ip_pkt.proto,
            }
            if tcp_pkt:
                match_fields["tcp_dst"] = tcp_pkt.dst_port
            if udp_pkt:
                match_fields["udp_dst"] = udp_pkt.dst_port
            match = parser.OFPMatch(**match_fields)
        else:
            match = parser.OFPMatch(eth_type=eth_type)

        if decision.allowed:
            self.add_flow(datapath, 100, match, actions, idle_timeout=30)
            data = None if msg.buffer_id != ofproto.OFP_NO_BUFFER else msg.data
            out = parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=msg.buffer_id,
                in_port=in_port,
                actions=actions,
                data=data,
            )
            datapath.send_msg(out)
            return

        self.add_drop_flow(datapath, 200, match, idle_timeout=30)
