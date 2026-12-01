"""Build the SigLedger testbed stream table from one or more campaign runs.

Per operator k of a run: cp.pcap (inside the control-plane container, -i any: NGAP + SBI/HTTP2 + the SMF side of
N4) and n4.pcap (UPF eth0, Ethernet headers). The merged stream keeps NGAP and SBI from cp.pcap and PFCP from
n4.pcap (the UPF sees both genuine and injected N4 traffic).
Labels (ground truth from the attack mechanics, episode type from campaign.log):
  PFCP sent by the attacker container (MAC 02:42:0a:0a:0k:42) and the UPF answers to it   -> episode type
  SBI from/to the compromised-NF address 127.0.0.99                                         -> sbi_recon / sbi_fakenf
  NGAP from/to the rogue gNB 10.10.k.21, and SBI carrying the rogue SUPI range (...00009xxxxx) -> ngap_flood
Classes: 0 benign 1 est_flood 2 del 3 mod_drop 4 mod_dupl 5 mod_buff 6 sbi_recon 7 sbi_fakenf 8 ngap_flood
usage: python make_tb_table.py <out.parquet> <data_root> <run:split> [<run:split> ...]
"""
import os
import sys

import numpy as np
import pandas as pd

from build_seq import featurise
from extract import extract

CLS = {"est_flood": 1, "del": 2, "mod_drop": 3, "mod_dupl": 4, "mod_buff": 5, "sbi_recon": 6, "sbi_fakenf": 7,
       "ngap_flood": 8}


def episodes(path):
    rows = [ln.split(None, 3) for ln in open(path) if ln.strip()]
    return [(float(a), float(b), t) for a, b, t, *_ in rows]


def episode_of(t, eps, slack=3.0):
    for a, b, kind in eps:
        if a - slack <= t <= b + slack:
            return kind
    return None


def operator_stream(root, run, k):
    d = os.path.join(root, run, "op%d" % k)
    cache = os.path.join(d, "msgs.parquet")
    if os.path.exists(cache):
        return pd.read_parquet(cache)
    cp = extract(os.path.join(d, "cp", "cp.pcap"))
    n4 = extract(os.path.join(d, "up", "n4.pcap"))
    cp = cp[cp["pfcp.msg_type"] == ""]                      # N4 is taken from the UPF view
    att_mac = "02:42:0a:0a:%02x:42" % k
    n4["_att"] = n4["eth.src"].str.lower() == att_mac
    cp["_att"] = False
    m = pd.concat([cp, n4], ignore_index=True)
    m = m.drop_duplicates(subset=[c for c in m.columns if c != "_att"]).reset_index(drop=True)
    m.to_parquet(cache, index=False)
    return m


def label(m, f, eps, k):
    """f = featurise(m) (time-sorted, filtered); returns y aligned with f."""
    upf, rogue_gnb, bad_nf = "10.10.%d.11" % k, "10.10.%d.21" % k, "127.0.0.99"
    src, dst = f["src"].to_numpy(), f["dst"].to_numpy()
    tok, t = f["tok"].to_numpy(), f["t"].to_numpy()
    att = f["_att"].to_numpy()
    y = np.zeros(len(f), dtype=np.int64)
    # PFCP: attacker requests and the UPF's answers (same sequence number, within 1 s)
    pend = {}
    for i in range(len(f)):
        if not tok[i].startswith("PFCP:"):
            continue
        q = f["seqno"].iat[i]
        if att[i]:
            kind = episode_of(t[i], eps)
            if kind in CLS:
                y[i] = CLS[kind]
                pend[q] = (y[i], t[i])
        elif src[i] == upf and q in pend and t[i] - pend[q][1] <= 1.0:
            y[i] = pend.pop(q)[0]
    path = f["sbi_path"].to_numpy()
    for i in range(len(f)):
        if tok[i].startswith("SBI:") and (src[i] == bad_nf or dst[i] == bad_nf):
            kind = episode_of(t[i], eps)
            y[i] = CLS.get(kind, CLS["sbi_recon"]) if kind in ("sbi_recon", "sbi_fakenf") else CLS["sbi_recon"]
        elif tok[i].startswith("NGAP:") and (src[i] == rogue_gnb or dst[i] == rogue_gnb):
            y[i] = CLS["ngap_flood"]
        elif tok[i].startswith("SBI:") and "00009000" in path[i]:   # rogue MSINs 0000900000-0000900029
            y[i] = CLS["ngap_flood"]
    # SBI responses inherit the label of the latest request in the opposite direction (within 1 s)
    last = {}
    isreq = f["is_req"].to_numpy()
    for i in range(len(f)):
        if not tok[i].startswith("SBI:"):
            continue
        if isreq[i] > 0:
            last[(src[i], dst[i])] = (y[i], t[i])
        elif y[i] == 0:
            lab = last.get((dst[i], src[i]))
            if lab is not None and lab[0] > 0 and t[i] - lab[1] <= 1.0:
                y[i] = lab[0]
    return y


def main(out, root, specs):
    parts = []
    for spec in specs:
        run, split = spec.split(":")
        for k in (1, 2):
            if not os.path.exists(os.path.join(root, run, "op%d" % k, "campaign.log")):
                continue
            m = operator_stream(root, run, k)
            cut = os.path.join(root, run, "op%d" % k, "cutoff.txt")
            if os.path.exists(cut):  # UPF aborted (session pool exhausted by a flood): keep the stream before it
                m = m[m["frame.time_epoch"] < float(open(cut).read())].reset_index(drop=True)
            f = featurise(m, {"10.10.%d.11" % k}, keep=("_att",))
            eps = episodes(os.path.join(root, run, "op%d" % k, "campaign.log"))
            y = label(m, f, eps, k)
            f["y"] = y
            f["run"] = "%s_op%d" % (run, k)
            f["split"] = split
            parts.append(f)
            print(run, k, split, len(f), dict(zip(*np.unique(y, return_counts=True))))
    d = pd.concat(parts, ignore_index=True)
    d.drop(columns=["src", "dst", "_att", "sbi_path"]).to_parquet(out, index=False)
    print("tokens", d["tok"].nunique())


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
