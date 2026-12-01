"""Generate Open5GS / UERANSIM configuration for the two-operator SigLedger testbed.

Operator k (k = 1, 2) lives on docker network sl_n<k>, subnet 10.10.<k>.0/24:
  .5 mongo   .10 cp (AMF NGAP; SBI of all CP functions on the container loopback)   .11 up (UPF: PFCP + GTP-U)
  .20 ran (gNB; UEs in the same container)   .21 rogue gNB (alias in the ran container)   .66 att (attacker)
SMF <-> UPF signalling (N4/PFCP) therefore crosses the bridge, where the attacker can inject spoofed messages.
usage: python3 gen.py <outdir>
"""
import json
import os
import sys

OUT = sys.argv[1]
OPS = {1: {"mcc": "001", "mnc": "01", "name": "OperatorA"}, 2: {"mcc": "999", "mnc": "70", "name": "OperatorB"}}
K = "465B5CE8B199B49FAA5F0A2EE238A6BC"
OPC = "E8ED289DEBA952E4283B54E88E6183CA"
N_UE = 20


def ip(k, h):
    return "10.10.%d.%d" % (k, h)


def open5gs(k, o):
    plmn = "{mcc: '%s', mnc: '%s'}" % (o["mcc"], o["mnc"])
    nrf = "    client:\n      nrf:\n        - uri: http://127.0.0.10:7777\n"
    log = lambda n: "logger:\n  file:\n    path: /data/%s.log\n  level: info\nglobal:\n  max:\n    ue: 1024\n" % n

    def sbi(addr):
        return "  sbi:\n    server:\n      - address: %s\n        port: 7777\n%s" % (addr, nrf)
    db = "db_uri: mongodb://%s/open5gs\n" % ip(k, 5)
    return {
        "nrf": log("nrf") + "nrf:\n  serving:\n    - plmn_id: %s\n  sbi:\n    server:\n      - address: 127.0.0.10\n"
                             "        port: 7777\n" % plmn,
        "ausf": log("ausf") + "ausf:\n" + sbi("127.0.0.11"),
        "udm": log("udm") + "udm:\n" + sbi("127.0.0.12"),
        "udr": db + log("udr") + "udr:\n" + sbi("127.0.0.20"),
        "pcf": db + log("pcf") + "pcf:\n" + sbi("127.0.0.13"),
        "bsf": log("bsf") + "bsf:\n" + sbi("127.0.0.15"),
        "nssf": log("nssf") + "nssf:\n  sbi:\n    server:\n      - address: 127.0.0.14\n        port: 7777\n"
                "    client:\n      nrf:\n        - uri: http://127.0.0.10:7777\n      nsi:\n"
                "        - uri: http://127.0.0.10:7777\n          s_nssai:\n            sst: 1\n",
        "amf": log("amf") + "amf:\n" + sbi("127.0.0.5") +
               "  ngap:\n    server:\n      - address: %s\n" % ip(k, 10) +
               "  guami:\n    - plmn_id: %s\n      amf_id:\n        region: 2\n        set: 1\n" % plmn +
               "  tai:\n    - plmn_id: %s\n      tac: 1\n" % plmn +
               "  plmn_support:\n    - plmn_id: %s\n      s_nssai:\n        - sst: 1\n" % plmn +
               "  security:\n    integrity_order: [NIA2, NIA1, NIA0]\n    ciphering_order: [NEA0, NEA1, NEA2]\n"
               "  network_name:\n    full: %s\n  amf_name: open5gs-amf%d\n" % (o["name"], k) +
               "  time:\n    t3512:\n      value: 540\n",
        "smf": log("smf") + "smf:\n" + sbi("127.0.0.4") +
               "  pfcp:\n    server:\n      - address: %s\n    client:\n      upf:\n        - address: %s\n"
               % (ip(k, 10), ip(k, 11)) +
               "  gtpc:\n    server:\n      - address: 127.0.0.4\n  gtpu:\n    server:\n      - address: 127.0.0.4\n"
               "  session:\n    - subnet: 10.4%d.0.0/16\n      gateway: 10.4%d.0.1\n  dns:\n    - 8.8.8.8\n  mtu: 1400\n"
               % (k, k),
        "upf": log("upf") + "upf:\n  pfcp:\n    server:\n      - address: %s\n    client:\n" % ip(k, 11) +
               "  gtpu:\n    server:\n      - address: %s\n" % ip(k, 11) +
               "  session:\n    - subnet: 10.4%d.0.0/16\n      gateway: 10.4%d.0.1\n" % (k, k),
    }


def gnb(k, o, host, nci):
    return ("mcc: '%s'\nmnc: '%s'\nnci: '%s'\nidLength: 32\ntac: 1\nlinkIp: %s\nngapIp: %s\ngtpIp: %s\n"
            "amfConfigs:\n  - address: %s\n    port: 38412\nslices:\n  - sst: 1\nignoreStreamIds: true\n"
            % (o["mcc"], o["mnc"], nci, ip(k, host), ip(k, host), ip(k, host), ip(k, 10)))


def ue(k, o, supi, gnb_host):
    return ("supi: 'imsi-%s'\nmcc: '%s'\nmnc: '%s'\nkey: '%s'\nop: '%s'\nopType: 'OPC'\namf: '8000'\n"
            "imei: '356938035643803'\nimeiSv: '4370816125816151'\ngnbSearchList:\n  - %s\n"
            "uacAic:\n  mps: false\n  mcs: false\nuacAcc:\n  normalClass: 0\n  class11: false\n  class12: false\n"
            "  class13: false\n  class14: false\n  class15: false\n"
            "sessions:\n  - type: 'IPv4'\n    apn: 'internet'\n    slice:\n      sst: 1\n"
            "configured-nssai:\n  - sst: 1\ndefault-nssai:\n  - sst: 1\n    sd: 1\n"
            "integrity:\n  IA1: true\n  IA2: true\n  IA3: true\nciphering:\n  EA1: true\n  EA2: true\n  EA3: true\n"
            "integrityMaxRate:\n  uplink: 'full'\n  downlink: 'full'\n" % (supi, o["mcc"], o["mnc"], K, OPC, ip(k, gnb_host)))


def sub_js(imsis):
    docs = []
    for imsi in imsis:
        docs.append(
            "db.subscribers.deleteMany({imsi:'%s'}); db.subscribers.insertOne({imsi:'%s', msisdn:[], imeisv:[], "
            "mme_host:[], mme_realm:[], purge_flag:[], security:{k:'%s', op:null, opc:'%s', amf:'8000', "
            "sqn:NumberLong(1)}, ambr:{downlink:{value:1,unit:3}, uplink:{value:1,unit:3}}, slice:[{sst:1, "
            "default_indicator:true, session:[{name:'internet', type:3, qos:{index:9, arp:{priority_level:8, "
            "pre_emption_capability:1, pre_emption_vulnerability:1}}, ambr:{downlink:{value:1,unit:3}, "
            "uplink:{value:1,unit:3}}, pcc_rule:[]}]}], access_restriction_data:32, subscriber_status:0, "
            "network_access_mode:0, subscribed_rau_tau_timer:12, __v:0});" % (imsi, imsi, K, OPC))
    return "\n".join(docs) + "\n"


for k, o in OPS.items():
    d = os.path.join(OUT, "op%d" % k)
    os.makedirs(d, exist_ok=True)
    for n, txt in open5gs(k, o).items():
        open(os.path.join(d, n + ".yaml"), "w").write(txt)
    open(os.path.join(d, "gnb.yaml"), "w").write(gnb(k, o, 20, "0x0000001%d0" % k))
    # rogue gNB of the attacker: same PLMN, its own NCI; its UEs use SUPIs that are not provisioned
    open(os.path.join(d, "gnb_rogue.yaml"), "w").write(gnb(k, o, 21, "0x0000009%d0" % k))
    first = "%s%s%010d" % (o["mcc"], o["mnc"], 1)
    open(os.path.join(d, "ue.yaml"), "w").write(ue(k, o, first, 20))
    open(os.path.join(d, "ue_rogue.yaml"), "w").write(ue(k, o, "%s%s%010d" % (o["mcc"], o["mnc"], 900000), 21))
    imsis = ["%s%s%010d" % (o["mcc"], o["mnc"], i) for i in range(1, N_UE + 1)]
    open(os.path.join(d, "subscribers.js"), "w").write(sub_js(imsis))
    json.dump({"k": k, "plmn": o, "imsis": imsis, "n_ue": N_UE}, open(os.path.join(d, "op.json"), "w"), indent=1)
print("configs in", OUT)
