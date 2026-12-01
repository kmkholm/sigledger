#!/bin/bash
# operator user plane: Open5GS UPF, N4 capture on eth0 (Ethernet headers keep the sender MAC for labelling)
K=$1
ip tuntap add name ogstun mode tun 2>/dev/null
ip addr add 10.4$K.0.1/16 dev ogstun; ip link set ogstun up
sysctl -w net.ipv4.ip_forward=1 >/dev/null
iptables -t nat -A POSTROUTING -s 10.4$K.0.0/16 ! -o ogstun -j MASQUERADE
mkdir -p /data
tcpdump -i eth0 -U -s 0 -w /data/n4.pcap 'udp port 8805' > /data/tcpdump.log 2>&1 &
# restart the UPF if it aborts (logged; a crash is itself an observed effect of an attack)
while true; do
  /opt/open5gs/bin/open5gs-upfd -c /cfg/upf.yaml >> /data/upf.out 2>&1
  echo "$(date +%s.%N) upf exited rc=$?" >> /data/upf_restarts.log
  sleep 1
done
