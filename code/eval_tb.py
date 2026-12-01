"""Episode-level evaluation of a trained detector on the testbed streams.

Threshold: smallest attack-probability threshold whose benign per-message false-positive rate on the validation
predictions is <= TARGET_FPR (default 0.1 %); 0.5 if no validation predictions exist.
Episode = one attack action from campaign.log; it is detected if any of its labelled messages is flagged.
Delay = time from the first labelled message of the episode to the first flagged one (and in messages).
False alerts per hour: benign flagged messages merged into alerts with a 30-s hold per run (as the live agent does).
usage: python eval_tb.py <pred_dir> <data_root> [target_fpr]
"""
import json
import os
import sys

import numpy as np
import pandas as pd

CLS = ["benign", "est_flood", "del", "mod_drop", "mod_dupl", "mod_buff", "sbi_recon", "sbi_fakenf", "ngap_flood"]


def pick_threshold(pv, target):
    b = np.sort(pv.loc[pv["y"] == 0, "p_attack"].to_numpy())[::-1]
    if len(b) == 0:
        return 0.5
    k = int(np.floor(target * len(b)))
    return float(min(max(b[k] + 1e-6 if k < len(b) else 0.0, 1e-4), 0.999))


def main(pred_dir, root, target=1e-3):
    pv_path = os.path.join(pred_dir, "pred_val.parquet")
    thr = pick_threshold(pd.read_parquet(pv_path), target) if os.path.exists(pv_path) else 0.5
    pt = pd.read_parquet(os.path.join(pred_dir, "pred_test.parquet"))
    pt["flag"] = pt["p_attack"] >= thr
    rows = []
    for run, g in pt.groupby("run"):
        rn, op = run.rsplit("_op", 1)
        eps = [ln.split(None, 3) for ln in open(os.path.join(root, rn, "op" + op, "campaign.log")) if ln.strip()]
        exf = os.path.join(root, rn, "op" + op, "exclude.txt")
        if os.path.exists(exf):  # interval in which a test rule was active on the UPF by mistake: episodes skipped
            xa, xb = map(float, open(exf).read().split())
            eps = [e for e in eps if float(e[1]) < xa or float(e[0]) > xb]
        t, y, fl = g["t"].to_numpy(), g["y"].to_numpy(), g["flag"].to_numpy()
        for a, b, kind, *_ in eps:
            a, b = float(a), float(b)
            m = (t >= a - 3) & (t <= b + 3) & (y == CLS.index(kind))
            if not m.any():
                continue
            idx = np.where(m)[0]
            hit = idx[fl[idx]]
            rows.append({"run": run, "kind": kind, "n_msgs": int(m.sum()), "detected": bool(len(hit)),
                         "delay_s": float(t[hit[0]] - t[idx[0]]) if len(hit) else np.nan,
                         "delay_msgs": int(np.searchsorted(idx, hit[0])) if len(hit) else np.nan})
    ep = pd.DataFrame(rows)
    fa, hours = 0, 0.0
    for run, g in pt.groupby("run"):
        hours += (g["t"].max() - g["t"].min()) / 3600
        tb = np.sort(g.loc[(g["y"] == 0) & g["flag"], "t"].to_numpy())
        last = -1e18
        for x in tb:
            if x - last >= 30:
                fa += 1
                last = x
    ben = pt[pt["y"] == 0]
    summ = {"threshold": thr, "target_fpr": target, "benign_msg_fpr": float(ben["flag"].mean()),
            "false_alerts_per_hour": fa / max(hours, 1e-9), "hours": hours,
            "episodes": int(len(ep)), "episode_recall": float(ep["detected"].mean()) if len(ep) else np.nan,
            "per_kind": {k: {"n": int(len(g)), "recall": float(g["detected"].mean()),
                             "median_delay_s": float(g["delay_s"].median()),
                             "median_delay_msgs": float(g["delay_msgs"].median())} for k, g in ep.groupby("kind")}}
    ep.to_csv(os.path.join(pred_dir, "episodes.csv"), index=False)
    json.dump(summ, open(os.path.join(pred_dir, "episodes_summary.json"), "w"), indent=1)
    print(json.dumps(summ, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 1e-3)
