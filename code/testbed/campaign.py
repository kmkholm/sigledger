"""Run one capture campaign on one operator (VM host, python3.8): benign workload + randomly timed attack episodes.

usage: python3 campaign.py <run> <k> <minutes> <seed> [episode types, comma separated]
Ground truth: data/<run>/op<k>/campaign.log lines "<t_start> <t_end> <type> <detail>".
"""
import os
import random
import subprocess
import sys
import time

RUN, K, MIN, SEED = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4])
TYPES = (sys.argv[5].split(",") if len(sys.argv) > 5 and sys.argv[5] else
         ["mod_drop", "mod_dupl", "mod_buff", "del", "est_flood", "sbi_recon", "sbi_fakenf", "ngap_flood"])
rng = random.Random(SEED)
GAP = tuple(float(x) for x in os.environ.get("GAP", "20,50").split(","))
LOG = open("/home/ubuntu/sigledger/tb/data/%s/op%d/campaign.log" % (RUN, K), "a")
UUID = "6b1d1c3e-0000-4000-8000-0000000000%02d" % K


def sh(cmd, timeout=900):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def curl(args):
    return sh("docker exec cp%d curl -s -o /dev/null -w '%%{http_code}' --http2-prior-knowledge "
              "--interface 127.0.0.99 %s" % (K, args))


def episode(kind):
    t0 = time.time()
    if kind in ("mod_drop", "mod_dupl", "mod_buff", "del"):
        detail = sh("docker exec att%d python3 /att/attack.py %d %s 1 %d" % (K, K, kind, rng.getrandbits(30))).stdout
    elif kind == "est_flood":
        n = rng.choice([50, 100, 200])
        detail = sh("docker exec att%d python3 /att/attack.py %d est_flood %d %d" % (K, K, n, rng.getrandbits(30))).stdout
    elif kind == "sbi_recon":
        n = rng.randint(5, 15)
        for _ in range(n):
            tgt = rng.choice(["UDM", "AUSF", "SMF", "PCF", "UDR"])
            curl("'http://127.0.0.10:7777/nnrf-disc/v1/nf-instances?target-nf-type=%s&requester-nf-type=AMF'" % tgt)
            time.sleep(rng.uniform(0.3, 1.5))
        detail = "n=%d" % n
    elif kind == "sbi_fakenf":
        body = ('{"nfInstanceId":"%s","nfType":"SMF","nfStatus":"REGISTERED","ipv4Addresses":["127.0.0.99"],'
                '"allowedPlmns":[]}' % UUID)
        curl("-X PUT -H 'Content-Type: application/json' -d '%s' http://127.0.0.10:7777/nnrf-nfm/v1/nf-instances/%s"
             % (body, UUID))
        time.sleep(rng.uniform(2, 6))
        curl("-X DELETE http://127.0.0.10:7777/nnrf-nfm/v1/nf-instances/%s" % UUID)
        detail = "uuid=%s" % UUID
    elif kind == "ngap_flood":
        n, dur = rng.choice([10, 20, 30]), rng.uniform(10, 25)
        sh("docker exec -d ran%d sh -c 'nr-gnb -c /cfg/gnb_rogue.yaml > /data/rogue_gnb.out 2>&1'" % K)
        time.sleep(2)
        sh("docker exec -d ran%d sh -c 'nr-ue -c /cfg/ue_rogue.yaml -n %d > /data/rogue_ue.out 2>&1'" % (K, n))
        time.sleep(dur)
        sh("docker exec ran%d sh -c 'pkill -f ue_rogue.yaml; pkill -f gnb_rogue.yaml'" % K)
        detail = "n_ue=%d dur=%.0f" % (n, dur)
    else:
        raise ValueError(kind)
    LOG.write("%.6f %.6f %s %s\n" % (t0, time.time(), kind, detail.strip().replace("\n", " ")))
    LOG.flush()


wl = subprocess.Popen("docker exec ran%d python3 /drv/workload.py %d %d %d 1.0" % (K, MIN * 60, SEED, K), shell=True)
t_end = time.time() + MIN * 60 - 30
time.sleep(60)  # benign warm-up
order = []
while time.time() < t_end:
    if not order:
        order = TYPES[:]
        rng.shuffle(order)
    episode(order.pop())
    time.sleep(rng.uniform(GAP[0], GAP[1]))
wl.wait()
print("campaign done", RUN, K)
