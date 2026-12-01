"""Benign subscriber workload for one operator (runs inside the ran container).

Poisson stream of subscriber events (mean rate RATE events/s), each one a real procedure in the core:
  idle      gNB-initiated UE context release  -> N2 UEContextRelease, N11 update (deactivate), N4 modification
  data      uplink packets on a UE tunnel      -> if the UE is idle: Service Request, N11 update, N4 modification
  sess_rel  PDU session release (later re-established) -> N11 release, N4 deletion / N1N2 signalling
  sess_est  PDU session establishment                 -> N11 create, N4 establishment
Every action is appended to /data/workload.log as "<epoch> <action> <target>".
usage: python3 workload.py <seconds> <seed> <operator k> [rate]
"""
import random
import subprocess
import sys
import time

DUR, SEED = float(sys.argv[1]), int(sys.argv[2])
K = int(sys.argv[3])
RATE = float(sys.argv[4]) if len(sys.argv) > 4 else 1.0
rng = random.Random(SEED)
log = open("/data/workload.log", "a")


def cli(node, cmd, timeout=8):
    try:
        return subprocess.run(["nr-cli", node, "-e", cmd], capture_output=True, text=True, timeout=timeout).stdout
    except subprocess.TimeoutExpired:
        return ""


nodes = subprocess.run(["nr-cli", "--dump"], capture_output=True, text=True).stdout.split()
gnb = [n for n in nodes if n.startswith("UERANSIM-gnb")][0]
ues = [n for n in nodes if n.startswith("imsi-")]
released = {}  # ue -> time its PDU session was released


def tunnels():
    out = subprocess.run(["ip", "-br", "addr"], capture_output=True, text=True).stdout
    return [ln.split()[0] for ln in out.splitlines() if ln.startswith("uesimtun")]


t_end = time.time() + DUR
while time.time() < t_end:
    time.sleep(rng.expovariate(RATE))
    now = time.time()
    # re-establish sessions released more than 5-15 s ago
    for ue, tr in list(released.items()):
        if now - tr > rng.uniform(5, 15):
            cli(ue, "ps-establish IPv4 --sst 1 --dnn internet")
            log.write("%.6f sess_est %s\n" % (time.time(), ue))
            del released[ue]
    r = rng.random()
    if r < 0.40:
        ids = [ln.split(":")[1].strip() for ln in cli(gnb, "ue-list").splitlines() if "ue-id" in ln]
        if ids:
            i = rng.choice(ids)
            cli(gnb, "ue-release %s" % i)
            log.write("%.6f idle ue-id-%s\n" % (time.time(), i))
    elif r < 0.80:
        tun = tunnels()
        if tun:
            t = rng.choice(tun)
            subprocess.run(["ping", "-c", str(rng.randint(1, 3)), "-i", "0.3", "-W", "1", "-I", t, "10.4%d.0.1" % K],
                           capture_output=True)
            log.write("%.6f data %s\n" % (time.time(), t))
    else:
        cand = [u for u in ues if u not in released]
        if cand:
            ue = rng.choice(cand)
            cli(ue, "ps-release-all")
            released[ue] = time.time()
            log.write("%.6f sess_rel %s\n" % (time.time(), ue))
    log.flush()
