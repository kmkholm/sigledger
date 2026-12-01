"""Build the 5GC PFCP stream table (UPF view of N4, attacker labels from the malicious SMF capture).

Classes: 0 benign, 1 session-establishment flood, 2 session-deletion flood, 3 modification (DROP), 4 modification (DUPL).
Split per run, chronological: first 60 % train, next 10 % val, last 30 % test (no shuffling across time).
"""
import sys

import numpy as np
import pandas as pd

from build_seq import featurise, label_pfcp_run

P = "data/pfcp/parquet/"
RUNS = {
    "20221005_PFCP_Sess_Establishment_DoS_Test_05_4h": 1,
    "20221310_PFCP_PFCP_Sess_Deletion_DoS_Test_07_4h": 2,
    "20221101_PFCP_PFCP_Sess_Modification_DoS_DROP_Test_07_4h": 3,
    "20221122_PFCP_PFCP_Sess_Modification_DoS_DUPL_Test_08_4h": 4,
}
UPF_IP = "172.21.0.110"


def main(out):
    parts = []
    for run, cls in RUNS.items():
        upf = pd.read_parquet(P + run + "__UPF.parquet")
        ms = pd.read_parquet(P + run + "__MSMF.parquet")
        f = featurise(upf, {UPF_IP})
        f["y"] = label_pfcp_run(f, ms, cls, UPF_IP)
        f["run"] = run
        n = len(f)
        f["split"] = np.where(np.arange(n) < 0.6 * n, "train", np.where(np.arange(n) < 0.7 * n, "val", "test"))
        parts.append(f)
        print(run, n, f.groupby(["split", "y"]).size().unstack(fill_value=0).to_dict("index"))
    d = pd.concat(parts, ignore_index=True)
    d.drop(columns=["src", "dst"]).to_parquet(out, index=False)
    print("tokens", d["tok"].nunique(), sorted(d["tok"].unique()))


if __name__ == "__main__":
    main(sys.argv[1])
