"""Turn extracted control-plane message tables into token streams with per-message labels.

Common representation (all datasets):
  token  = interface:message-type[:direction]   (PFCP msg type, NGAP procedure/PDU, SBI method+path template / status)
  num[ ] = 10 numeric features (see NUM_COLS)
  y      = attack class of the message (0 = benign); responses inherit the label of their request.
"""
import re

import numpy as np
import pandas as pd

NUM_COLS = ["log_iat", "log_iat_pair", "len_k", "is_req", "seid0", "n_far",
            "drop", "dupl", "forw_buff", "cause_bad"]

PFCP_REQ = {1, 3, 5, 7, 50, 52, 54, 56}
PFCP_RESP = {2, 4, 6, 8, 51, 53, 55, 57}


def _flag(s):
    return s.str.contains("True").astype(np.float32)


def sbi_template(path: str) -> str:
    p = path.split("?")[0]
    p = re.sub(r"imsi-\d+|suci-[\w-]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{14,}", "{id}", p)
    p = re.sub(r"/\d+(?=/|$)", "/{n}", p)
    return p


def featurise(df: pd.DataFrame, upf_ips: set, keep=()) -> pd.DataFrame:
    """Peer identities are NOT exposed (the attacker spoofs the SMF address); PFCP tokens carry only the direction:
    'u' = control plane -> UPF, 'd' = UPF -> control plane."""
    d = df.sort_values("frame.time_epoch", kind="stable").reset_index(drop=True)

    def col(c):
        return d[c].str.split("|").str[0] if c in d else pd.Series([""] * len(d), index=d.index)
    meth = col("http2.headers.method").where(col("http2.headers.method") != "", col("http.request.method"))
    stat = col("http2.headers.status").where(col("http2.headers.status") != "", col("http.response.code"))
    raw_path = col("http2.headers.path").where(col("http2.headers.path") != "", col("http.request.uri"))
    path = raw_path.map(sbi_template)
    # keep only 3GPP service-based-interface HTTP (paths /n<nf>-<service>/...) and the responses between the same
    # endpoints; UE web/SSDP traffic that happens to be HTTP is dropped
    sbi_req = (meth != "") & path.str.match(r"^/n[a-z]+-")
    ends = set(zip(d.loc[sbi_req, "ip.dst"], d.loc[sbi_req, "ip.src"]))
    sbi_resp = (meth == "") & (stat != "") & pd.Series([(s, t) in ends for s, t in zip(d["ip.src"], d["ip.dst"])],
                                                      index=d.index)
    is_http = (meth != "") | (stat != "")
    keep_rows = ~is_http | sbi_req | sbi_resp
    d, meth, stat, path, raw_path = (x[keep_rows].reset_index(drop=True) for x in (d, meth, stat, path, raw_path))
    dirn = np.where(d["ip.dst"].str.split("|").str[0].isin(upf_ips), "u", "d")
    mt = d["pfcp.msg_type"].str.split("|").str[0]
    ng = d["ngap.procedureCode"].str.split("|").str[0]
    nas = col("nas-5gs.mm.message_type").str.split(",").str[0]
    pdu = np.where(d["ngap.initiatingMessage_element"] != "", "I",
                   np.where(d["ngap.successfulOutcome_element"] != "", "S", "U"))
    tok = np.where(mt != "", "PFCP:" + mt + ":" + dirn,
          np.where(ng != "", "NGAP:" + ng + ":" + pdu + np.where(nas != "", ":" + nas, ""),
          np.where(meth != "", "SBI:" + meth + ":" + path, "SBI:resp:" + stat)))
    t = d["frame.time_epoch"].to_numpy()
    iat = np.diff(t, prepend=t[0])
    pair = d["ip.src"] + ">" + d["ip.dst"]
    iat_pair = d.groupby(pair)["frame.time_epoch"].diff().fillna(0).to_numpy()
    mtn = pd.to_numeric(mt, errors="coerce")
    out = pd.DataFrame({
        "t": t, "tok": tok,
        "log_iat": np.log1p(np.clip(iat, 0, None) * 1e3),
        "log_iat_pair": np.log1p(np.clip(iat_pair, 0, None) * 1e3),
        "len_k": d["frame.len"].to_numpy() / 1000.0,
        "is_req": (mtn.isin(PFCP_REQ) | (meth != "") | (pdu == "I")).astype(np.float32),
        "seid0": d["pfcp.seid"].str.startswith("0x0000000000000000").astype(np.float32),
        "n_far": d["pfcp.far_id"].map(lambda s: 0 if s == "" else len(s.split("|"))).astype(np.float32),
        "drop": _flag(d["pfcp.apply_action.drop"]),
        "dupl": _flag(d["pfcp.apply_action.dupl"]),
        "forw_buff": (_flag(d["pfcp.apply_action.forw"]) + _flag(d["pfcp.apply_action.buff"])).clip(0, 1),
        "cause_bad": d["pfcp.cause"].map(lambda c: float(c != "" and c.split("|")[0] != "1")),
        "seqno": d["pfcp.seqno"].str.split("|").str[0],
        "msg_type": mtn.fillna(-1).astype(int),
        "src": d["ip.src"], "dst": d["ip.dst"], "sbi_path": raw_path,
    })
    for c in keep:
        out[c] = d[c].to_numpy()
    return out


def label_pfcp_run(upf: pd.DataFrame, msmf_raw: pd.DataFrame, cls: int, upf_ip: str, tol: float = 0.25) -> np.ndarray:
    """Messages sent by the malicious SMF (seen in its own capture, possibly with a spoofed source IP) are malicious.
    A UPF-side request is matched to an attacker transmission with the same (source IP, sequence number, type)
    within +-tol seconds; the UPF's response to a matched request (same peer and sequence number, type + 1,
    within 1 s) inherits the label. Node-level messages (heartbeat/association) of the rogue SMF get -1 (ignored)."""
    m = msmf_raw[(msmf_raw["ip.dst"] == upf_ip) & (msmf_raw["pfcp.msg_type"] != "")]
    att = pd.DataFrame({"t": m["frame.time_epoch"].to_numpy(), "src": m["ip.src"].to_numpy(),
                        "seqno": m["pfcp.seqno"].str.split("|").str[0].to_numpy(),
                        "msg_type": pd.to_numeric(m["pfcp.msg_type"].str.split("|").str[0]).to_numpy(),
                        "hit": 1}).sort_values("t")
    u = upf.reset_index().rename(columns={"index": "row"})
    req = u[(u["dst"] == upf_ip) & (u["msg_type"] >= 0)].sort_values("t")
    mm = pd.merge_asof(req, att, on="t", by=["src", "seqno", "msg_type"], direction="nearest", tolerance=tol)
    mal_rows = mm.loc[mm["hit"] == 1, ["row", "src", "seqno", "msg_type", "t"]]
    y = np.zeros(len(upf), dtype=np.int64)
    rows = mal_rows["row"].to_numpy()
    y[rows] = np.where(mal_rows["msg_type"].to_numpy() >= 50, cls, -1)
    rq = pd.DataFrame({"t": mal_rows["t"].to_numpy(), "dst": mal_rows["src"].to_numpy(),
                       "seqno": mal_rows["seqno"].to_numpy(), "msg_type": mal_rows["msg_type"].to_numpy() + 1,
                       "lab": y[rows]}).sort_values("t")
    rsp = u[(u["src"] == upf_ip) & (u["msg_type"] >= 0)].sort_values("t")
    mr = pd.merge_asof(rsp, rq, on="t", by=["dst", "seqno", "msg_type"], direction="backward", tolerance=1.0)
    hit = mr["lab"].notna()
    y[mr.loc[hit, "row"].to_numpy()] = mr.loc[hit, "lab"].astype(int).to_numpy()
    return y
