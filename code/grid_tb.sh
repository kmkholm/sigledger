#!/bin/bash
# testbed grid: Mamba-3 + same-family ablations, input ablation (N4 only), window length, cross-operator; 3 seeds
cd "$(dirname "$0")"
R=${RESULTS:-../results}/tb; T=${DATA:-../data}/tables; E=20
mkdir -p "$R"
for s in 0 1 2; do
  python train.py --data $T/tb_main.parquet --out "$R/m3_s$s" --seed $s --epochs $E --bs 16
  python train.py --data $T/tb_main.parquet --out "$R/notrap_s$s" --seed $s --epochs $E --bs 16 --no_trapezoid
  python train.py --data $T/tb_main.parquet --out "$R/nocplx_s$s" --seed $s --epochs $E --bs 16 --no_complex
  python train.py --data $T/tb_main.parquet --out "$R/nobcn_s$s" --seed $s --epochs $E --bs 16 --no_bcnorm
  python train.py --data $T/tb_main.parquet --out "$R/mamba2_s$s" --seed $s --epochs $E --bs 16 --no_trapezoid --no_complex --no_bcnorm
  python train.py --data $T/tb_n4only.parquet --out "$R/n4only_s$s" --seed $s --epochs $E --bs 16
  python train.py --data $T/tb_main.parquet --out "$R/T64_s$s" --seed $s --epochs $E --bs 16 --T 64
  python train.py --data $T/tb_main.parquet --out "$R/T256_s$s" --seed $s --epochs $E --bs 8 --T 256
  python train.py --data $T/tb_cross.parquet --out "$R/cross_s$s" --seed $s --epochs $E --bs 16
done > "$R.log" 2>&1
for d in "$R"/*/; do python eval_tb.py "$d" ${DATA:-../data}/testbed > /dev/null 2>&1; done
echo GRID_TB_DONE >> "$R.log"
