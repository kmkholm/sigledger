#!/bin/bash
# operator control plane: every Open5GS CP function, SBI on loopback, NGAP + PFCP on eth0
for i in 4 5 10 11 12 13 14 15 20 99; do ip addr add 127.0.0.$i/8 dev lo 2>/dev/null; done
mkdir -p /data
tcpdump -i any -U -s 0 -w /data/cp.pcap 'sctp or tcp port 7777 or udp port 8805' > /data/tcpdump.log 2>&1 &
B=/opt/open5gs/bin/open5gs-
${B}nrfd -c /cfg/nrf.yaml > /data/nrf.out 2>&1 &
sleep 2
for nf in ausf udm udr pcf bsf nssf smf; do ${B}${nf}d -c /cfg/$nf.yaml > /data/$nf.out 2>&1 & sleep 1; done
sleep 2
${B}amfd -c /cfg/amf.yaml > /data/amf.out 2>&1 &
wait
