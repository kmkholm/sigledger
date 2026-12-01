#!/bin/bash
# type-only experiment: every numeric attribute removed (no content, no timing), only the order of message types
cd "$(dirname "$0")"
until grep -q GRID_BLIND_DONE "${RESULTS:-../results}/tb.blind.log" 2>/dev/null; do sleep 30; done
R=${RESULTS:-../results}/tb; T=${DATA:-../data}/tables; E=20
ALL=log_iat,log_iat_pair,len_k,is_req,seid0,n_far,drop,dupl,forw_buff,cause_bad
for s in 0 1 2; do
  python train.py --data $T/tb_main.parquet --out "$R/typeonly_m3_s$s" --seed $s --epochs $E --bs 16 --drop_num $ALL
  python train.py --data $T/tb_n4only.parquet --out "$R/typeonly_n4only_s$s" --seed $s --epochs $E --bs 16 --drop_num $ALL
done > "$R.typeonly.log" 2>&1
for d in "$R"/typeonly_*/; do python eval_tb.py "$d" ${DATA:-../data}/testbed > /dev/null 2>&1; done
echo GRID_TYPEONLY_DONE >> "$R.typeonly.log"
