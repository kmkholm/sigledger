#!/bin/bash
SIGLEDGER_VM=${SIGLEDGER_VM:-ubuntu@testbed-host}
# copy one finished campaign run from the testbed VM to ../data/testbed/<run>
R=$1; D=${DATA:-../data}/testbed/$R
for K in 1 2; do
  mkdir -p $D/op$K/cp $D/op$K/up $D/op$K/ran $D/op$K/att
  scp -q -o LogLevel=QUIET ${SIGLEDGER_VM}:sigledger/tb/data/$R/op$K/cp/cp.pcap $D/op$K/cp/
  scp -q -o LogLevel=QUIET ${SIGLEDGER_VM}:sigledger/tb/data/$R/op$K/up/n4.pcap $D/op$K/up/
  scp -q -o LogLevel=QUIET ${SIGLEDGER_VM}:sigledger/tb/data/$R/op$K/campaign.log $D/op$K/
  scp -q -o LogLevel=QUIET ${SIGLEDGER_VM}:sigledger/tb/data/$R/op$K/ran/workload.log $D/op$K/ran/ 2>/dev/null
  scp -q -o LogLevel=QUIET ${SIGLEDGER_VM}:sigledger/tb/data/$R/op$K/att/attacks.log $D/op$K/att/ 2>/dev/null
  for f in listen.jsonl submit.jsonl iptables_up.txt iptables_cp.txt; do scp -q -o LogLevel=QUIET ${SIGLEDGER_VM}:sigledger/tb/data/$R/op$K/$f $D/op$K/ 2>/dev/null; done
done
du -sh $D
