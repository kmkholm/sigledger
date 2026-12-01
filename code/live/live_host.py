"""Host side of the live response experiment: one detector per operator follows the run announced by the VM
(~/sigledger/live/current_run), streams both mirror points over SSH, scores them with the same tshark/featuriser
as training, and pipes alerts into the operator's Fabric client on the VM (slagent submit).
usage: python live_host.py <model.pt> <threshold> <outdir>"""
import os
import subprocess
import sys
import threading
import time

MODEL, THR, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
VM = ["ssh", "-q", "-o", "LogLevel=QUIET", "-o", "BatchMode=yes", os.environ.get("SIGLEDGER_VM", "ubuntu@testbed-host")]
HERE = os.path.dirname(os.path.abspath(__file__))


def current():
    r = subprocess.run(VM + ["cat ~/sigledger/live/current_run 2>/dev/null"], capture_output=True, text=True)
    return r.stdout.strip()


def worker(k):
    done = set()
    while True:
        run = current()
        if run.startswith("resp_") and run not in done:
            time.sleep(5)
            os.makedirs(os.path.join(OUT, run), exist_ok=True)
            # the ledger keeps every target ever quarantined: give each attempt its own tag
            tag = "%s-%d" % (run, int(time.time()) // 600)
            env = dict(os.environ, REMOTE="1", RUNTAG=tag, DETLOG=os.path.join(OUT, run, "detector_op%d.log" % k))
            det = subprocess.Popen([sys.executable, os.path.join(HERE, "detector.py"), str(k), MODEL, THR], env=env,
                                   stdout=subprocess.PIPE, stderr=open(os.path.join(OUT, run, "det_op%d.err" % k), "w"))
            sub = subprocess.Popen(VM + ["~/sigledger/slagent/slagent -org %d submit >> "
                                         "~/sigledger/tb/data/%s/op%d/submit.jsonl 2>&1" % (k, run, k)],
                                   stdin=det.stdout)
            det.wait()
            sub.wait()
            if current() == run:      # detector stopped while the repetition is still running: restart it
                print(time.strftime("%H:%M:%S"), "op%d restart detector %s rc=%s" % (k, run, det.returncode), flush=True)
                continue
            done.add(run)
            print(time.strftime("%H:%M:%S"), "op%d finished %s" % (k, run), flush=True)
        if run == "ALLDONE":
            return
        time.sleep(5)


th = [threading.Thread(target=worker, args=(k,)) for k in (1, 2)]
for t in th:
    t.start()
for t in th:
    t.join()
