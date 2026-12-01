#!/bin/bash
# operator RAN: one gNB (.20) + N UEs; the rogue gNB address (.21) is added but idle until an attack starts it
K=$1; N=$2
ip addr add 10.10.$K.21/24 dev eth0 2>/dev/null
mkdir -p /data
nr-gnb -c /cfg/gnb.yaml > /data/gnb.out 2>&1 &
sleep 3
nr-ue -c /cfg/ue.yaml -n $N > /data/ue.out 2>&1 &
wait
