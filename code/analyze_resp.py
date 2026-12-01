"""Analyse the live response experiment.
For every repetition (resp_s<share>_r<rep>) and operator:
  * attack messages ANSWERED by the targeted network function (UPF / NRF / AMF) per episode: the adversary's
    effective exposure; an answered request means the function processed it;
  * latency chain at the detecting operator: first malicious message -> alert submitted -> committed (ledger)
    -> Quarantine event at each listener -> enforcement rule installed (all VM-side timestamps).
usage: python analyze_resp.py <testbed data root with resp_* folders> <out_dir>
"""
import glob
import json
import os
import sys

import numpy as np
import pandas as pd

from build_seq import featurise
from make_tb_table import episodes, label, operator_stream

ROOT, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
NF = lambda k: {"10.10.%d.11" % k, "127.0.0.10", "10.10.%d.10" % k}  # UPF, NRF, AMF


def jl(path):
    if not os.path.exists(path):
        return []
    out = []
    for ln in open(path, encoding="utf-8", errors="replace"):
        ln = ln.strip()
        if ln.startswith("{"):
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                pass
    return out


ep_rows, lat_rows = [], []
for rd in sorted(glob.glob(os.path.join(ROOT, "resp_s*_r*"))):
    run = os.path.basename(rd)
    share, rep = int(run.split("_")[1][1:]), int(run.split("_")[2][1:])
    listen = {k: jl(os.path.join(rd, "op%d" % k, "listen.jsonl")) for k in (1, 2)}
    for k in (1, 2):
        m = operator_stream(ROOT, run, k)
        f = featurise(m, {"10.10.%d.11" % k}, keep=("_att",))
        eps = episodes(os.path.join(rd, "op%d" % k, "campaign.log"))
        f["y"] = label(m, f, eps, k)
        t, y, src, isreq = f["t"].to_numpy(), f["y"].to_numpy(), f["src"].to_numpy(), f["is_req"].to_numpy()
        answered = (y > 0) & (isreq == 0) & np.isin(src, list(NF(k)))
        sent = (y > 0) & (isreq > 0)
        # enforcement times at this operator (own block or shared hardening)
        enf = sorted(e["t_enforced"] for e in listen[k] if "t_enforced" in e and
                     ("local-block" in e.get("exec_out", "") or "shared-harden" in e.get("exec_out", "")))
        for a, b, kind in eps:
            w = (t >= a - 1) & (t <= b + 3)
            prot = [x for x in enf if x <= b + 3]
            ep_rows.append({"run": run, "share": share, "rep": rep, "op": k, "kind": kind, "t0": a,
                            "sent": int((sent & w).sum()), "answered": int((answered & w).sum()),
                            "protected_before_start": bool(any(x <= a for x in enf)),
                            "t_protect_rel": (min([x for x in enf if x > a], default=np.nan) - a)})
        for s in jl(os.path.join(rd, "op%d" % k, "submit.jsonl")):
            try:
                al = json.loads(s["alert"])
            except (KeyError, json.JSONDecodeError):
                continue
            ev = {kk: next((e["t_event"] for e in listen[kk] if e.get("event") == "Quarantine" and
                            al["target"] in e.get("payload", "")), np.nan) for kk in (1, 2)}
            enf_t = {kk: next((e.get("t_enforced", np.nan) for e in listen[kk] if e.get("event") == "Quarantine" and
                               al["target"] in e.get("payload", "")), np.nan) for kk in (1, 2)}
            lat_rows.append({"run": run, "share": share, "op": k, "class": al["class"], "target": al["target"],
                             "result": s.get("result", ""), "t_msg": al.get("tMsg", np.nan),
                             "t_submit": s.get("t_submit", np.nan), "t_committed": s.get("t_committed", np.nan),
                             "t_event_own": ev[k], "t_enforced_own": enf_t[k], "t_event_other": ev[3 - k],
                             "t_enforced_other": enf_t[3 - k], "valid": s.get("valid", False)})
ep = pd.DataFrame(ep_rows)
lat = pd.DataFrame(lat_rows)
if len(lat):
    # latency chain only for the alert that caused each quarantine (later alerts on the same target return
    # QUARANTINED without a new event)
    lat = lat[lat["result"] == "QUARANTINED"].sort_values("t_submit").drop_duplicates(["run", "target"]).copy()
ep.to_csv(os.path.join(OUT, "resp_episodes.csv"), index=False)
lat.to_csv(os.path.join(OUT, "resp_latency.csv"), index=False)
if len(lat):
    lat["d_detect"] = lat["t_submit"] - lat["t_msg"]
    lat["d_commit"] = lat["t_committed"] - lat["t_submit"]
    lat["d_event"] = lat["t_event_own"] - lat["t_committed"]
    lat["d_enforce"] = lat["t_enforced_own"] - lat["t_event_own"]
    lat["d_total"] = lat["t_enforced_own"] - lat["t_msg"]
summary = {
    "answered_op2_by_share": ep[ep["op"] == 2].groupby(["share", "kind"])["answered"].mean().unstack(0).round(2).to_dict(),
    "answered_op2_total": ep[ep["op"] == 2].groupby(["share", "rep"])["answered"].sum().unstack(0).to_dict(),
    "answered_op1_total": ep[ep["op"] == 1].groupby(["share", "rep"])["answered"].sum().unstack(0).to_dict(),
    "latency_median_s": lat[["d_detect", "d_commit", "d_event", "d_enforce", "d_total"]].median().round(3).to_dict()
    if len(lat) else {},
    "n_alerts": int(len(lat)), "n_quarantined": int((lat["result"] == "QUARANTINED").sum()) if len(lat) else 0,
}
json.dump(summary, open(os.path.join(OUT, "resp_summary.json"), "w"), indent=1, default=str)
print(json.dumps(summary, indent=1, default=str))
