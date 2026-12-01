"""SigLedger live detector for one operator (VM host, python3.8 + torch CPU).

Two live captures are dissected by tshark and merged:
  cp<k>:  tcpdump -i any 'sctp or tcp port 7777'  (NGAP + SBI)
  up<k>:  tcpdump -i eth0 'udp port 8805'          (N4 as seen by the UPF, with sender MAC)
Every STEP seconds the newest W messages are featurised with the same code as training (build_seq.featurise) and the
causal model scores the messages that have not been scored yet. A message whose attack probability exceeds the
threshold raises an alert (JSON line) that is piped into `slagent -org k submit`; one alert per (target, class) per
HOLD seconds. Attribution of the target uses capture metadata only (sender MAC for N4, client address for SBI,
gNB address for NGAP), never the model input.
usage: python3 detector.py <k> <model.pt> <threshold> | slagent -org <k> submit
"""
import hashlib
import json
import os
import queue
import subprocess
import sys
import threading
import time

import numpy as np
import pandas as pd
import torch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from build_seq import NUM_COLS, featurise  # noqa: E402
from mamba3 import SigEncoder  # noqa: E402

K, MODEL, THR = int(sys.argv[1]), sys.argv[2], float(sys.argv[3])
STEP, W, HOLD = 0.25, 256, 30.0
LAG = 1.0  # reorder delay: score a message only when both mirror streams have delivered everything older
FIELDS = ["frame.time_epoch", "frame.len", "ip.src", "ip.dst", "eth.src", "sll.src.eth",
          "pfcp.msg_type", "pfcp.seid", "pfcp.seqno", "pfcp.cause", "pfcp.apply_action.drop",
          "pfcp.apply_action.forw", "pfcp.apply_action.buff", "pfcp.apply_action.dupl", "pfcp.f_seid.ipv4",
          "pfcp.pdr_id", "pfcp.far_id", "ngap.procedureCode", "ngap.initiatingMessage_element",
          "ngap.successfulOutcome_element", "ngap.unsuccessfulOutcome_element", "nas-5gs.mm.message_type",
          "http2.headers.method", "http2.headers.path", "http2.headers.status",
          "http.request.method", "http.request.uri", "http.response.code"]
# tshark 3.2 (Ubuntu 20.04) names the NAS-5GS field differently from tshark 4.x used for the training tables
ALIAS = {"nas-5gs.mm.message_type": "nas_5gs.mm.message_type"}
BOOL = {"1": "True", "0": "False"}
CLASSES = ["benign", "est_flood", "del", "mod_drop", "mod_dupl", "mod_buff", "sbi_recon", "sbi_fakenf", "ngap_flood"]
ck = torch.load(MODEL, map_location="cpu")
a = ck["args"]
vocab = ck["vocab"]
model = SigEncoder(len(vocab) + 2, len(NUM_COLS), ck["n_classes"], d_model=a["d_model"], n_layers=a["layers"],
                   trapezoid=not a["no_trapezoid"], complex_state=not a["no_complex"], bc_norm=not a["no_bcnorm"])
model.load_state_dict(ck["model"])
model.eval()
torch.set_num_threads(1)
MHASH = hashlib.sha256(open(MODEL, "rb").read()).hexdigest()[:16]
q = queue.Queue()


REMOTE = os.environ.get("REMOTE", "") == "1"   # detector on the analysis host, captures streamed over SSH
VM = ["ssh", "-q", "-o", "LogLevel=QUIET", "-o", "BatchMode=yes", os.environ.get("SIGLEDGER_VM", "ubuntu@testbed-host")]
TSHARK = "C:/Program Files/Wireshark/tshark.exe" if REMOTE else "tshark"
if REMOTE:
    ALIAS.clear()


def reader(container, iface, bpf):
    # tshark 3.2 on the VM cannot read LINUX_SLL2 (tcpdump's default for "any"): force the older SLL header there
    link = ["-y", "LINUX_SLL"] if (iface == "any" and not REMOTE) else []
    tcpd = ["docker", "exec", container, "tcpdump", "-U", "-n", "-i", iface] + link + ["-s", "0", "-w", "-", bpf]
    cmd0 = VM + [" ".join(tcpd[:-1]) + " '%s'" % bpf] if REMOTE else tcpd
    cap = subprocess.Popen(cmd0, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    cmd = [TSHARK, "-l", "-n", "-r", "-", "-d", "tcp.port==7777,http2", "-T", "fields", "-E", "separator=\t",
           "-E", "occurrence=a", "-E", "aggregator=|", "-E", "quote=n",
           "-Y", "pfcp or ngap or http2.headers.method or http2.headers.status"]
    for f in FIELDS:
        cmd += ["-e", ALIAS.get(f, f)]
    ts = subprocess.Popen(cmd, stdin=cap.stdout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    for line in ts.stdout:
        v = line.rstrip("\n").split("\t")
        if len(v) == len(FIELDS):
            r = dict(zip(FIELDS, v))
            for c in ("pfcp.apply_action.drop", "pfcp.apply_action.forw", "pfcp.apply_action.buff",
                      "pfcp.apply_action.dupl"):
                r[c] = "|".join(BOOL.get(x, x) for x in r[c].split("|")) if r[c] else ""
            q.put(r)


readers = [threading.Thread(target=reader, args=("cp%d" % K, "any", "sctp or tcp port 7777"), daemon=True),
           threading.Thread(target=reader, args=("up%d" % K, "eth0", "udp port 8805"), daemon=True)]
for th in readers:
    th.start()

buf, scored_upto, last_alert, n_alert = [], 0.0, {}, 0
seen, n_unk, n_tok, t_stat = 0, 0, 0, time.time()
WARM = 128  # no alert before the stream has T messages of history
log = open(os.environ.get("DETLOG", os.path.expanduser("~/sigledger/live/detector_op%d.log" % K)), "a")
while True:
    time.sleep(STEP)
    if not any(th.is_alive() for th in readers) and q.empty():
        break  # both mirror streams closed (operator torn down)
    while not q.empty():
        r = q.get()
        r["frame.time_epoch"] = float(r["frame.time_epoch"])
        r["frame.len"] = int(r["frame.len"] or 0)
        if r["pfcp.msg_type"] == "" or r["eth.src"] != "":   # N4 only from the UPF view
            buf.append(r)
            seen += 1
    if not buf:
        continue
    buf.sort(key=lambda x: x["frame.time_epoch"])
    buf = buf[-W:]
    df = pd.DataFrame(buf)
    df["mac"] = df["eth.src"].where(df["eth.src"] != "", df["sll.src.eth"])
    try:
        f = featurise(df, {"10.10.%d.11" % K}, keep=("mac",))
    except (IndexError, ValueError, KeyError):
        continue
    if len(f) == 0:
        continue
    horizon = time.time() - LAG
    new = (f["t"].to_numpy() > scored_upto) & (f["t"].to_numpy() <= horizon)
    if not new.any():
        continue
    from collections import Counter
    UNK = globals().setdefault("UNK", Counter())
    unk = ~f["tok"][new].isin(vocab)
    n_unk, n_tok = n_unk + int(unk.sum()), n_tok + int(new.sum())
    UNK.update(f["tok"][new][unk].tolist())
    if time.time() - t_stat > 60:
        sys.stderr.write("stat seen=%d scored=%d unk=%d (%.4f) top_unk=%s\n" % (
            seen, n_tok, n_unk, n_unk / max(n_tok, 1), dict(UNK.most_common(4))))
        sys.stderr.flush()
        t_stat = time.time()
    if seen < WARM:
        scored_upto = float(f["t"][new].max())
        continue
    tok = torch.tensor(f["tok"].map(lambda k: vocab.get(k, 1)).to_numpy(np.int64))[None]
    num = torch.tensor(f[NUM_COLS].to_numpy(np.float32))[None]
    t0 = time.time()
    with torch.no_grad():
        p = torch.softmax(model(tok, num)[0], -1).numpy()
    infer = time.time() - t0
    scored_upto = float(f["t"][new].max())
    for i in np.where(new)[0]:
        pa = 1.0 - p[i, 0]
        if pa < THR:
            continue
        c = int(p[i, 1:].argmax()) + 1
        tk, src, mac = f["tok"].iat[i], f["src"].iat[i], f["mac"].iat[i]
        if tk.startswith("PFCP:"):
            if f["dst"].iat[i] != "10.10.%d.11" % K:      # answers of the UPF are evidence, not a target
                continue
            ttype, target = "N4PEER", mac
        elif tk.startswith("SBI:"):
            # a response is evidence about the client that asked, not about the function that answered
            ttype, target = "SBICLIENT", (src if f["is_req"].iat[i] > 0 else f["dst"].iat[i])
        else:
            amf = "10.10.%d.10" % K
            ttype, target = "GNB", (f["dst"].iat[i] if src == amf else src)
        key = (target, c)
        if time.time() - last_alert.get(key, 0) < HOLD:
            continue
        last_alert[key] = time.time()
        n_alert += 1
        al = {"id": "op%d-%d-%d" % (K, int(time.time() * 1000), n_alert), "tMsg": round(float(f["t"].iat[i]), 6),
              "targetType": ttype,
              "target": "%s/op%d:%s:%s" % (os.environ.get("RUNTAG", "run"), K, ttype, target), "owner": "Org%dMSP" % K, "class": CLASSES[c],
              "score": round(float(pa), 4), "modelHash": MHASH,
              "windowHash": hashlib.sha256(f["tok"].iloc[max(0, i - 63):i + 1].str.cat(sep=" ").encode()).hexdigest()[:16]}
        print(json.dumps(al), flush=True)
        log.write(json.dumps({"t_msg": float(f["t"].iat[i]), "t_alert": time.time(), "infer_s": infer,
                              "alert": al}) + "\n")
        log.flush()
