#!/bin/bash
# K3Y 5GC PFCP benchmark grid: Mamba-3 and same-family ablations, 3 seeds each (message-level, chronological split)
cd "$(dirname "$0")"
R=${RESULTS:-../results}/pfcp
D=${PFCP_TABLE:-../data/tables/pfcp.parquet}
for s in 0 1 2; do
  python train.py --data $D --out "$R/m3_s$s" --seed $s --epochs 6
  python train.py --data $D --out "$R/notrap_s$s" --seed $s --epochs 6 --no_trapezoid
  python train.py --data $D --out "$R/nocplx_s$s" --seed $s --epochs 6 --no_complex
  python train.py --data $D --out "$R/nobcn_s$s" --seed $s --epochs 6 --no_bcnorm
  python train.py --data $D --out "$R/mamba2_s$s" --seed $s --epochs 6 --no_trapezoid --no_complex --no_bcnorm
done > "$R.log" 2>&1
echo GRID_PFCP_DONE >> "$R.log"
