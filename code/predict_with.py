"""Apply a trained checkpoint to another stream table (transfer test) and report per-token false-positive rates.
usage: python predict_with.py <model_dir> <table.parquet> <out.json> [--n4only]
"""
import json
import sys

import numpy as np
import pandas as pd
import torch

from build_seq import NUM_COLS
from mamba3 import SigEncoder
from train import predict

md, tab, out = sys.argv[1], sys.argv[2], sys.argv[3]
ck = torch.load(md + "/model.pt", map_location="cpu")
a, vocab = ck["args"], ck["vocab"]
m = SigEncoder(len(vocab) + 2, len(NUM_COLS), ck.get("n_classes", 5), d_model=a["d_model"], n_layers=a["layers"],
               trapezoid=not a["no_trapezoid"], complex_state=not a["no_complex"], bc_norm=not a["no_bcnorm"])
m.load_state_dict(ck["model"])
m.eval()
dev = "cuda" if torch.cuda.is_available() else "cpu"
m.to(dev)
d = pd.read_parquet(tab)
if "--n4only" in sys.argv:
    d = d[d["tok"].str.startswith("PFCP:")]
res = {"model": md, "table": tab, "runs": {}}
rows = []
for run, g in d.groupby("run", sort=False):
    tok = g["tok"].map(lambda k: vocab.get(k, 1)).to_numpy(np.int64)
    p = predict(m, tok, g[NUM_COLS].to_numpy(np.float32), a["T"], dev)
    rows.append(pd.DataFrame({"run": run, "tok": g["tok"].to_numpy(), "y": g["y"].to_numpy(),
                              "p_attack": 1 - p[:, 0]}))
r = pd.concat(rows)
for thr in (0.5,):
    ben = r[r["y"] == 0]
    res["benign_fpr_all"] = float((ben["p_attack"] >= thr).mean())
    sess = ben[ben["tok"].isin(["PFCP:50:u", "PFCP:52:u", "PFCP:54:u"])]
    res["genuine_session_requests"] = int(len(sess))
    res["genuine_session_requests_flagged"] = int((sess["p_attack"] >= thr).sum())
    res["per_token_flag_rate"] = {k: float((g["p_attack"] >= thr).mean()) for k, g in sess.groupby("tok")}
    att = r[r["y"] > 0]
    res["attack_recall"] = float((att["p_attack"] >= thr).mean()) if len(att) else None
json.dump(res, open(out, "w"), indent=1)
print(json.dumps(res, indent=1))
