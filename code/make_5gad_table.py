"""Build the 5GAD-2022 (free5GC) stream table used as a cross-implementation test.

Each attack folder has an allcap capture (all interfaces) and an Attacks_ capture holding only the attack packets.
A message of the allcap stream is malicious when a packet with the same timestamp (1 us) and length is in the
Attacks_ capture; responses are already in the Attacks_ files. Labels are attack families:
  PFCP session tampering (automatedDropWithTimer, automatedRedirectWithTimer) -> 3 (modification class)
  SBI attacks (NRF/UDM abuse) -> 5 (not present in the PFCP training data; only used for the binary view)
"""
import glob
import sys

import numpy as np
import pandas as pd

from build_seq import featurise

P = "data/5gad/parquet/"
FAMILY = {"automatedDropWithTimer": 3, "automatedRedirectWithTimer": 3}
UPF_IP = "127.0.0.8"


def main(out):
    parts = []
    for f in sorted(glob.glob(P + "*__allcap_*.parquet")):
        name = f.replace("\\", "/").split("/")[-1].split("__")[0]
        if name.startswith("normal"):
            continue
        cls = FAMILY.get(name, 5)
        allc = pd.read_parquet(f)
        # the allcap file records loopback traffic on more than one interface: drop duplicate copies of a message
        allc["_ms"] = (allc["frame.time_epoch"] * 1e3).round().astype(np.int64)
        dcols = ["_ms", "frame.len", "ip.src", "ip.dst", "pfcp.seqno", "pfcp.msg_type", "http.request.uri",
                 "http.response.code", "http2.headers.path", "http2.headers.status"]
        allc = allc.drop_duplicates(subset=dcols).drop(columns="_ms").reset_index(drop=True)
        att = pd.read_parquet(f.replace("__allcap_", "__Attacks_"))
        key = set(zip((att["frame.time_epoch"] * 1e6).round().astype(np.int64), att["frame.len"]))
        allc["_mal"] = [(k, l) in key for k, l in zip((allc["frame.time_epoch"] * 1e6).round().astype(np.int64),
                                                       allc["frame.len"])]
        x = featurise(allc.assign(**{"pfcp.seqno": allc["pfcp.seqno"]}), {UPF_IP})
        # featurise sorts by time and may drop non-SBI HTTP; recover labels by re-matching on (time, length)
        lab = set(zip((allc.loc[allc["_mal"], "frame.time_epoch"] * 1e6).round().astype(np.int64),
                      allc.loc[allc["_mal"], "frame.len"]))
        x["y"] = [cls if (int(round(t * 1e6)), int(round(l * 1000))) in lab else 0
                  for t, l in zip(x["t"], x["len_k"])]
        # a response inherits the label of the latest request in the opposite direction (within 1 s)
        y = x["y"].to_numpy()
        last = {}
        for i, (tk, s_, d_, t) in enumerate(zip(x["tok"], x["src"], x["dst"], x["t"])):
            if x["is_req"].iat[i] > 0:
                last[(s_, d_)] = (y[i], t)
            elif (d_, s_) in last and t - last[(d_, s_)][1] <= 1.0 and last[(d_, s_)][0] > 0:
                y[i] = last[(d_, s_)][0]
        x["y"] = y
        x["run"] = "5gad_" + name
        x["split"] = "test"
        parts.append(x)
        print(name, len(x), x["y"].value_counts().to_dict(), x["tok"].value_counts().head(4).to_dict())
    d = pd.concat(parts, ignore_index=True)
    d.drop(columns=["src", "dst"]).to_parquet(out, index=False)


if __name__ == "__main__":
    main(sys.argv[1])
