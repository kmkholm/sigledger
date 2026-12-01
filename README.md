# SigLedger

SigLedger is a control-plane intrusion detection and response system for multi-operator 5G and 6G core networks. Each operator mirrors its N2 (NGAP), N11/SBI (HTTP/2) and N4 (PFCP) traffic into one time-ordered message stream, a causal Mamba-3 encoder labels every message, and alerts are written to a Hyperledger Fabric channel shared by the operators. A chaincode on this channel quarantines the reported entity, and an enforcement agent at each operator installs the corresponding filtering rules.

This repository contains the code, the testbed captures and the experimental results.

## Contents

- `code/testbed/` builds and runs the two-operator testbed (Open5GS 2.7, UERANSIM 3.2.6, Docker). It includes the benign workload driver (`drv/workload.py`), the attack scripts (`att/attack.py`) and the campaign generator (`gen.py`, `campaign.py`).
- `code/chaincode/sigledger/` holds the Fabric chaincode (Go) for signed alerts and k-of-n quarantine. `code/slagent/` is the client that submits alerts and listens for quarantine events.
- `code/live/` contains the online detector, the response experiment driver and the enforcement script (`enforce.sh`).
- `code/extract.py`, `pfcp_fast.py`, `build_seq.py`, `make_tb_table.py`, `make_pfcp_table.py`, `make_5gad_table.py` and `make_splits.py` turn packet captures into labelled message tables and token streams.
- `code/mamba3.py` is a pure-PyTorch Mamba-3 encoder (exponential-trapezoidal discretisation, complex-valued state through data-dependent rotations, B/C normalisation). `train.py`, `eval_tb.py`, `predict_with.py` and `analyze_resp.py` handle training, evaluation, transfer tests and the analysis of the live experiments. `grid_*.sh` are the experiment grids.
- `data/testbed/runA`, `runB`, `runC` are the campaign runs of the two operators. Each operator folder holds the control-plane capture (`cp/cp.pcap.gz`, NGAP + SBI + SMF side of N4), the UPF capture (`up/n4.pcap.gz`), the campaign and attack logs, the workload log and the extracted message table (`msgs.parquet`).
- `data/testbed_live/` holds the six live response repetitions. Besides the captures, each one contains the submitted alerts (`submit.jsonl`), the received ledger events (`listen.jsonl`) and the installed iptables rules.
- `data/tables/` contains the labelled stream tables used for training and testing (`tb_main`, `tb_cross`, `tb_n4only`, `tb_live` and others).
- `results/` holds the run outputs: per-run metrics and predictions for the PFCP benchmark (`pfcp/`), the testbed grid (`tb/`), the pilot and transfer runs, the live response experiment (`live/`) and the request-level analysis.

The packet captures are gzip-compressed; use `gunzip -k` before opening them in Wireshark or passing them to `extract.py`.

## Class labels

0 benign, 1 PFCP session establishment flood, 2 PFCP session deletion, 3 PFCP modification with DROP, 4 PFCP modification with DUPL, 5 PFCP modification with BUFF, 6 SBI NRF reconnaissance, 7 SBI fake NF registration, 8 NGAP flood from a rogue gNB.

## Public datasets

Two public datasets were also used. They are not redistributed here:

- the 5GC PFCP Intrusion Detection Dataset (Zenodo record 7888347);
- the 5GAD-2022 dataset (Idaho National Laboratory).

`make_pfcp_table.py` and `make_5gad_table.py` build the corresponding tables from the original files.

## Running

```bash
pip install -r requirements.txt
# testbed (on the Linux host): build images and start both operators
bash code/testbed/tb.sh build
bash code/testbed/tb.sh up runX
# offline training and evaluation on the released tables
cd code
python train.py --help
```

The scripts that contact the testbed host read its SSH address from the environment variable `SIGLEDGER_VM` (for example `export SIGLEDGER_VM=ubuntu@<host>`).

## Licence

The code is released under the MIT licence. The testbed captures and tables in `data/` are released under CC BY 4.0.

## Author

Mohammed Tawfik (ORCID 0000-0002-1227-387X)
