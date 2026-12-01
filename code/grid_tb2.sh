#!/bin/bash
# mimicry (content-blind) experiment: the adversary reproduces the genuine message content exactly, so only the
# message type and timing remain; merged-stream vs N4-only, 3 seeds
cd "$(dirname "$0")"
until grep -q GRID_TB_DONE "${RESULTS:-../results}/tb.log" 2>/dev/null; do sleep 30; done
R=${RESULTS:-../results}/tb; T=${DATA:-../data}/tables; E=20
BLIND=len_k,n_far,drop,dupl,forw_buff,seid0,cause_bad
for s in 0 1 2; do
  python train.py --data $T/tb_main.parquet --out "$R/blind_m3_s$s" --seed $s --epochs $E --bs 16 --drop_num $BLIND
  python train.py --data $T/tb_n4only.parquet --out "$R/blind_n4only_s$s" --seed $s --epochs $E --bs 16 --drop_num $BLIND
done > "$R.blind.log" 2>&1
for d in "$R"/blind_*/; do python eval_tb.py "$d" ${DATA:-../data}/testbed > /dev/null 2>&1; done
echo GRID_BLIND_DONE >> "$R.blind.log"
