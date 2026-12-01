"""Extract control-plane messages (PFCP / NGAP / SBI HTTP2) from a pcap into a parquet table.

One row per control-plane message (packet), in capture order.
Usage: python extract.py <pcap> <out.parquet>
"""
import io
import subprocess
import sys

import pandas as pd

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
FIELDS = [
    "frame.time_epoch", "frame.len", "ip.src", "ip.dst", "eth.src", "sll.src.eth",
    "pfcp.msg_type", "pfcp.seid", "pfcp.seqno", "pfcp.cause",
    "pfcp.apply_action.drop", "pfcp.apply_action.forw", "pfcp.apply_action.buff",
    "pfcp.apply_action.dupl", "pfcp.f_seid.ipv4", "pfcp.pdr_id", "pfcp.far_id",
    "ngap.procedureCode", "ngap.initiatingMessage_element", "ngap.successfulOutcome_element",
    "ngap.unsuccessfulOutcome_element", "nas-5gs.mm.message_type",
    "http2.headers.method", "http2.headers.path", "http2.headers.status",
    "http.request.method", "http.request.uri", "http.response.code",
]
DFILTER = "pfcp or ngap or http2.headers.method or http2.headers.status or http.request or http.response"


def extract(pcap: str, decode_as=("tcp.port==7777,http2",)) -> pd.DataFrame:
    cmd = [TSHARK, "-r", pcap, "-n", "-Y", DFILTER]
    for d in decode_as:
        cmd += ["-d", d]
    cmd += [ "-T", "fields", "-E", "header=y",
           "-E", "separator=\t", "-E", "occurrence=a", "-E", "aggregator=|", "-E", "quote=n"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, check=True).stdout.decode("utf-8", "replace")
    df = pd.read_csv(io.StringIO(out), sep="\t", dtype=str, keep_default_na=False, quoting=3)
    df["frame.time_epoch"] = df["frame.time_epoch"].astype(float)
    df["frame.len"] = df["frame.len"].astype(int)
    return df


if __name__ == "__main__":
    d = extract(sys.argv[1])
    d.to_parquet(sys.argv[2], index=False)
    print(sys.argv[1], len(d))
