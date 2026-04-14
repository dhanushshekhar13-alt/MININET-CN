# Traffic Classification System Using SDN Mininet

This project implements your table topic, `Traffic Classification System`, while
also following the SDN Mininet project guideline.

The system uses:

- `Mininet` to build the topology
- `os-ken` as the OpenFlow controller
- OpenFlow 1.3 flow rules
- controller-side packet classification for `TCP`, `UDP`, and `ICMP`
- running packet and byte statistics
- protocol distribution analysis through controller logs

## Problem Statement

Build a traffic classification system that classifies network traffic by
protocol type and demonstrates it in an SDN environment.

The project must:

- identify `TCP`, `UDP`, and `ICMP` packets
- maintain traffic statistics
- display classification results
- analyze traffic distribution
- demonstrate controller-switch interaction using Mininet and OpenFlow

## Project Structure

- `sdn_mininet/topology.py`: Mininet topology with one switch and three hosts
- `sdn_mininet/controller.py`: os-ken OpenFlow controller and classifier
- `sdn_mininet/policy.py`: traffic policy for protocol test scenarios
- `sdn_mininet/stats.py`: protocol classification and statistics helpers
- `scripts/run_demo.sh`: helper script for demo launch
- `tests/test_policy.py`: unit tests for flow policy
- `tests/test_stats.py`: unit tests for classification/statistics logic

## Network Topology

The topology contains:

- `h1` with IP `10.0.0.1/24`
- `h2` with IP `10.0.0.2/24`
- `h3` with IP `10.0.0.3/24`
- `s1` as an OpenFlow 1.3 switch
- `c0` as the remote controller

## How the Classification System Works

When packets reach the controller through `packet_in` events, the controller:

1. inspects Ethernet and IP headers
2. identifies the protocol as `ARP`, `ICMP`, `TCP`, `UDP`, or `OTHER`
3. stores per-protocol packet counts and byte counts
4. logs classification results for each packet
5. logs cumulative traffic distribution summary

This makes the project both:

- an SDN/OpenFlow demonstration
- a traffic classification system

## Classification and Validation Scenarios

### Scenario 1: ICMP Classification

Run in Mininet:

```sh
h1 ping -c 3 h2
```

Expected result:

- ping succeeds
- controller classifies packets as `ICMP`
- controller log summary shows increasing `ICMP` count

### Scenario 2: Blocked ICMP Case

Run in Mininet:

```sh
h1 ping -c 3 h3
```

Expected result:

- ping fails
- controller still classifies the traffic as `ICMP`
- the flow policy demonstrates blocked behavior for one scenario required by the guideline

### Scenario 3: TCP Classification

Run in Mininet:

```sh
h3 iperf -s -p 5001 &
h2 iperf -c h3 -p 5001 -t 5
```

Expected result:

- traffic is classified as `TCP`
- controller statistics show `TCP` count and bytes

### Scenario 4: UDP Classification

Run in Mininet:

```sh
h3 iperf -s -u -p 5002 &
h1 iperf -c h3 -u -p 5002 -t 5
```

Expected result:

- traffic is classified as `UDP`
- controller statistics show `UDP` count and bytes

## Setup Steps

Run the project on Ubuntu.

1. Install system packages:

```sh
sudo apt update
sudo apt install -y mininet openvswitch-switch python3-pip iperf wireshark python3-os-ken
```

2. Move into the project directory:

```sh
cd ~/MININET-CN
```

3. Create a virtual environment if you want one for local tests:

```sh
python3 -m venv .venv
source .venv/bin/activate
```

4. Install Python dependencies if needed:

```sh
pip install -r requirements.txt
```

5. Verify Mininet:

```sh
sudo mn --test pingall
```

## Execution Steps

Open terminal 1:

```sh
cd ~/MININET-CN
source .venv/bin/activate
osken-manager sdn_mininet/controller.py
```

Open terminal 2:

```sh
cd ~/MININET-CN
sudo python3 sdn_mininet/topology.py
```

## Observing Results

The controller logs will show:

- packet protocol classification
- source and destination addresses
- allow/drop decision
- cumulative packet counts
- cumulative byte counts
- protocol distribution percentage

Dump switch flows with:

```sh
sh ovs-ofctl -O OpenFlow13 dump-flows s1
```

You may also capture packets with:

```sh
sudo tcpdump -i s1-eth1 -n
```

## Expected Output

You should be able to demonstrate:

- `ICMP` traffic classification using `ping`
- `TCP` traffic classification using `iperf`
- `UDP` traffic classification using `iperf -u`
- running protocol statistics in controller logs
- OpenFlow controller-switch interaction
- at least two test scenarios, including one blocked or failure scenario

## Proof of Execution Checklist



- screenshot of Mininet topology running

![Mininet topology](screenshots/topology.png)

- screenshot of successful `h1 ping -c 3 h2`

![Allowed ICMP](screenshots/icmp-allowed.png)

- screenshot of blocked `h1 ping -c 3 h3`

![Blocked ICMP](screenshots/icmp-blocked.png)

- screenshot of TCP `iperf` output

![TCP output](screenshots/tcp-output.png)

- screenshot of UDP `iperf` output

![UDP output](screenshots/udp-output.png)

- screenshot of controller logs showing `ICMP`, `TCP`, and `UDP` classification

![Controller logs](screenshots/controller-logs.png)

- screenshot of `ovs-ofctl dump-flows`

![Flow table](screenshots/flows.png)

## Test Command

Run unit tests with:

```sh
python3 -m unittest discover -s tests
```

## Important Note

This repository is now aligned to your actual project topic:

- topic from the table: `Traffic Classification System`
- implementation style from the guideline: `SDN Mininet + OpenFlow controller`

So the final project is best described as:

`Traffic Classification System using SDN Mininet and os-ken controller`
