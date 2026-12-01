"""Final testbed splits.
main:  train = runA (both operators, before the UPF abort) + runB first 85 %; val = runB last 15 %; test = runC.
cross: train/val as main but operator 1 only; test = runC operator 2 (unseen operator, unseen campaign).
n4only: main split restricted to N4 messages (input ablation: no N2 / N11 context).
usage: python make_splits.py <tb_all.parquet> <outdir>"""
import sys

import numpy as np
import pandas as pd

d = pd.read_parquet(sys.argv[1])
out = sys.argv[2]
d["split"] = np.where(d["run"].str.startswith("runC"), "test", "train")
for r, g in d[d["run"].str.startswith("runB")].groupby("run"):
    d.loc[g.index[int(0.85 * len(g)):], "split"] = "val"
d.to_parquet(out + "/tb_main.parquet", index=False)
c = d[~(d["run"].str.endswith("op2") & (d["split"] != "test")) & ~(d["run"].str.endswith("op1") & (d["split"] == "test"))]
c.to_parquet(out + "/tb_cross.parquet", index=False)
d[d["tok"].str.startswith("PFCP:")].to_parquet(out + "/tb_n4only.parquet", index=False)
for name, x in (("main", d), ("cross", c)):
    print(name, x.groupby(["split", "y"]).size().unstack(fill_value=0).to_string())
