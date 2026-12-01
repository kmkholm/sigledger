"""Fast PFCP-only extractor (dpkt), output columns identical to extract.py for the PFCP fields.

Used for captures where tshark's PFCP dissector is too slow (session-establishment floods). PFCP (TS 29.244):
header = flags(1) type(1) length(2) [SEID(8) if S] seqno(3) spare/prio(1); IEs = type(2) len(2) value.
Grouped IEs scanned recursively: Create/Update FAR (3/10), Create/Update PDR (1/9), Forwarding params, etc.
Usage: python pfcp_fast.py <pcap> <out.parquet>
"""
import socket
import struct
import sys

import dpkt
import pandas as pd

GROUPED = {1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 54, 58, 77, 80, 83, 85, 86, 99, 102, 105, 118, 127, 128,
           129, 130, 132, 143, 147, 165, 166, 167, 168, 169, 170, 175, 176, 183, 187, 188, 189, 190, 195, 200, 201,
           203, 205, 211, 212, 213, 214, 216, 218, 220, 221, 225, 226, 227, 233, 234, 235, 237, 238, 239, 240, 242,
           247, 250, 252, 254, 256, 261, 263, 264, 267, 268, 270, 272, 276, 277, 279, 281, 282, 284, 286, 288}
IE_CAUSE, IE_FSEID, IE_APPLY, IE_FARID, IE_PDRID = 19, 57, 44, 108, 56


def scan(buf, acc):
    i = 0
    while i + 4 <= len(buf):
        t, ln = struct.unpack("!HH", buf[i:i + 4])
        v = buf[i + 4:i + 4 + ln]
        if t & 0x8000:  # enterprise IE: 2-byte enterprise id precedes the value
            v = v[2:]
        if t == IE_CAUSE and v:
            acc["cause"].append(str(v[0]))
        elif t == IE_APPLY and v:
            b = v[0]
            acc["drop"].append(str(bool(b & 1)))
            acc["forw"].append(str(bool(b & 2)))
            acc["buff"].append(str(bool(b & 4)))
            acc["dupl"].append(str(bool(b & 16)))
        elif t == IE_FARID and len(v) >= 4:
            acc["far"].append(str(struct.unpack("!I", v[:4])[0]))
        elif t == IE_PDRID and len(v) >= 2:
            acc["pdr"].append(str(struct.unpack("!H", v[:2])[0]))
        elif t == IE_FSEID and len(v) >= 13:
            acc["fseid"].append(socket.inet_ntoa(v[9:13]) if v[0] & 2 else "")
        elif t in GROUPED:
            scan(v, acc)
        i += 4 + ln


def rows(pcap):
    with open(pcap, "rb") as fh:
        try:
            rd = dpkt.pcap.Reader(fh)
        except ValueError:
            fh.seek(0)
            rd = dpkt.pcapng.Reader(fh)
        lt = rd.datalink()
        for ts, raw in rd:
            try:
                if lt == dpkt.pcap.DLT_LINUX_SLL:
                    ip = dpkt.sll.SLL(raw).data
                elif lt == 276:  # SLL2
                    ip = dpkt.ip.IP(raw[20:])
                else:
                    ip = dpkt.ethernet.Ethernet(raw).data
                if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.udp.UDP):
                    continue
                udp = ip.data
                if 8805 not in (udp.sport, udp.dport):
                    continue
                p = bytes(udp.data)
                if len(p) < 8 or (p[0] >> 5) != 1:
                    continue
                s_flag = p[0] & 1
                mt = p[1]
                if s_flag:
                    seid = "0x%016x" % struct.unpack("!Q", p[4:12])[0]
                    seq = int.from_bytes(p[12:15], "big")
                    body = p[16:]
                else:
                    seid = ""
                    seq = int.from_bytes(p[4:7], "big")
                    body = p[8:]
                acc = {k: [] for k in ("cause", "drop", "forw", "buff", "dupl", "far", "pdr", "fseid")}
                scan(body, acc)
                yield {
                    "frame.time_epoch": float(ts), "frame.len": len(raw),
                    "ip.src": socket.inet_ntoa(ip.src), "ip.dst": socket.inet_ntoa(ip.dst),
                    "pfcp.msg_type": str(mt), "pfcp.seid": seid, "pfcp.seqno": str(seq),
                    "pfcp.cause": "|".join(acc["cause"]),
                    "pfcp.apply_action.drop": "|".join(acc["drop"]), "pfcp.apply_action.forw": "|".join(acc["forw"]),
                    "pfcp.apply_action.buff": "|".join(acc["buff"]), "pfcp.apply_action.dupl": "|".join(acc["dupl"]),
                    "pfcp.f_seid.ipv4": "|".join(acc["fseid"]), "pdr": "|".join(acc["pdr"]),
                    "pfcp.far_id": "|".join(acc["far"]),
                }
            except (dpkt.UnpackError, struct.error, IndexError):
                continue


def extract(pcap):
    d = pd.DataFrame(list(rows(pcap)))
    d = d.rename(columns={"pdr": "pfcp.pdr_id"})
    for c in ["ngap.procedureCode", "ngap.initiatingMessage_element", "ngap.successfulOutcome_element",
              "ngap.unsuccessfulOutcome_element", "nas-5gs.mm.message_type", "http2.headers.method",
              "http2.headers.path", "http2.headers.status", "http.request.method", "http.request.uri",
              "http.response.code"]:
        d[c] = ""
    return d


if __name__ == "__main__":
    d = extract(sys.argv[1])
    d.to_parquet(sys.argv[2], index=False)
    print(sys.argv[1], len(d))
