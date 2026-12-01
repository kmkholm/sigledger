"""Live response experiment (VM host): the same attack campaign hits operator 1 and, shortly after, operator 2.

Condition SHARE=0: each operator acts only on its own detector's alerts (local quarantine through the ledger).
Condition SHARE=1: operator 2 also hardens the attacked interface class when operator 1's quarantine is committed.
Per repetition: fresh cores, benign workload on both operators, live detectors + ledger listeners + enforcement.
Campaign per attack class: op1 attack (N messages, persistent), wait GAP s, op2 attack, wait GAP s.
usage: python3 response.py <model.pt> <threshold> <share 0|1> <rep> <seed>
Outputs in ~/sigledger/tb/data/resp_s<share>_r<rep>/: campaign.log per op, detector/listener/submit logs, pcaps.
"""
import os
import random
import subprocess
import sys
import time

MODEL, THR, SHARE, REP, SEED = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
RUN = "resp_s%d_r%d" % (SHARE, REP)
TB, LIVE, AG = os.path.expanduser("~/sigledger/tb"), os.path.expanduser("~/sigledger/live"), \
    os.path.expanduser("~/sigledger/slagent/slagent")
rng = random.Random(SEED)
GAP, N_PFCP = 20, 20


def sh(cmd, timeout=600):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def log(k, t0, kind, detail):
    with open("%s/data/%s/op%d/campaign.log" % (TB, RUN, k), "a") as f:
        f.write("%.6f %.6f %s %s\n" % (t0, time.time(), kind, detail))


def attack(k, kind):
    t0 = time.time()
    if kind in ("mod_buff", "mod_drop", "del"):
        sh("docker exec att%d python3 /att/attack.py %d %s %d %d" % (k, k, kind, N_PFCP, rng.getrandbits(30)))
        detail = "n=%d" % N_PFCP
    elif kind == "est_flood":
        sh("docker exec att%d python3 /att/attack.py %d est_flood 200 %d" % (k, k, rng.getrandbits(30)))
        detail = "n=200"
    elif kind == "sbi_recon":
        for _ in range(15):
            sh("docker exec cp%d curl -s -m 2 -o /dev/null --http2-prior-knowledge --interface 127.0.0.99 "
               "'http://127.0.0.10:7777/nnrf-disc/v1/nf-instances?target-nf-type=UDM&requester-nf-type=AMF'" % k)
            time.sleep(1.0)
        detail = "n=15"
    elif kind == "ngap_flood":
        sh("docker exec -d ran%d sh -c 'nr-gnb -c /cfg/gnb_rogue.yaml > /data/rogue_gnb.out 2>&1'" % k)
        time.sleep(2)
        sh("docker exec -d ran%d sh -c 'nr-ue -c /cfg/ue_rogue.yaml -n 20 > /data/rogue_ue.out 2>&1'" % k)
        time.sleep(20)
        sh("docker exec ran%d sh -c 'pkill -f ue_rogue.yaml; pkill -f gnb_rogue.yaml'" % k)
        detail = "n_ue=20 dur=20"
    log(k, t0, kind, detail)


sh("pkill -x slagent; pkill -x tcpdump")       # no listener or capture of an earlier repetition may survive
time.sleep(2)
sh("cd %s && ./tb.sh down && ./tb.sh up %s '1 2'" % (TB, RUN))
time.sleep(25)  # subscribers register and open their sessions
procs = []
for k in (1, 2):
    D = "%s/data/%s/op%d" % (TB, RUN, k)
    # ledger listeners first, so that no quarantine event of this repetition can be missed
    procs.append(subprocess.Popen("OWN=%d SHARE=%d exec %s -org %d -exec %s/enforce.sh listen > %s/listen.jsonl 2>&1"
                                  % (k, SHARE, AG, k, LIVE, D), shell=True))
time.sleep(5)
for k in (1, 2):
    procs.append(subprocess.Popen("docker exec ran%d python3 /drv/workload.py 1500 %d %d 1.0" % (k, SEED + k, k),
                                  shell=True))
open(os.path.join(LIVE, "current_run"), "w").write(RUN)   # host-side detectors follow this file
time.sleep(120)  # benign warm-up: detectors need T messages of history
kinds = ["mod_buff", "mod_drop", "del", "est_flood", "sbi_recon", "ngap_flood"]
rng.shuffle(kinds)
for kind in kinds:
    attack(1, kind)
    time.sleep(GAP)
    attack(2, kind)
    time.sleep(GAP)
time.sleep(10)
for p in procs:
    p.terminate()
sh("pkill -x slagent")
sh("docker exec ran1 pkill -f workload.py; docker exec ran2 pkill -f workload.py")
for k in (1, 2):
    sh("docker exec up%d iptables -S > %s/data/%s/op%d/iptables_up.txt; docker exec cp%d iptables -S > "
       "%s/data/%s/op%d/iptables_cp.txt" % (k, TB, RUN, k, k, TB, RUN, k))
open(os.path.join(LIVE, "current_run"), "w").write("none")
time.sleep(5)
sh("cd %s && ./tb.sh down" % TB)
print("done", RUN)
