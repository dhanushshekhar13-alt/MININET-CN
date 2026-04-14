from __future__ import annotations

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController


def build_network() -> Mininet:
    net = Mininet(controller=RemoteController, switch=OVSSwitch, link=TCLink)

    controller = net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6633)
    switch = net.addSwitch("s1", protocols="OpenFlow13")

    h1 = net.addHost("h1", ip="10.0.0.1/24")
    h2 = net.addHost("h2", ip="10.0.0.2/24")
    h3 = net.addHost("h3", ip="10.0.0.3/24")

    net.addLink(h1, switch, bw=10, delay="5ms")
    net.addLink(h2, switch, bw=10, delay="5ms")
    net.addLink(h3, switch, bw=10, delay="5ms")

    net.build()
    controller.start()
    switch.start([controller])
    return net


def main() -> None:
    net = build_network()
    print("Mininet topology started. Hosts: h1, h2, h3. Switch: s1")
    print("Run protocol tests such as `h1 ping -c 3 h2`, `h1 ping -c 3 h3`,")
    print("`h3 iperf -s -p 5001 &`, `h2 iperf -c h3 -p 5001 -t 5`,")
    print("and `h3 iperf -s -u -p 5002 &`, `h1 iperf -c h3 -u -p 5002 -t 5`.")
    CLI(net)
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    main()
