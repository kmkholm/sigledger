#!/bin/bash
# live response experiment: 3 repetitions x (no sharing, sharing), after campaign C has finished
cd ~/sigledger/live
THR=$(cat threshold.txt)
for r in 1 2 3; do
  for s in 0 1; do
    NODET=1 python3 response.py ~/sigledger/live/model_live.pt $THR $s $r $((100*r+s)) >> resp_all.log 2>&1
    pkill -x slagent; sleep 3
  done
done
echo RESP_ALLDONE >> resp_all.log
echo ALLDONE > current_run
