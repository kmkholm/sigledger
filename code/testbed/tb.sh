#!/bin/bash
# SigLedger testbed orchestrator (runs on the VM).
#   tb.sh build            build the three images
#   tb.sh up <run> [ops]   start operators (default "1 2") with captures in data/<run>/op<k>/
#   tb.sh down             remove all testbed containers and networks
#   tb.sh status           short health summary
set -u
ROOT=$HOME/sigledger/tb
cd "$ROOT"
OPS=${3:-"1 2"}
case "$1" in
build)
  docker build -q -t sl-core -f images/Dockerfile.core images
  docker build -q -t sl-ran -f images/Dockerfile.ran images
  docker build -q -t sl-att -f images/Dockerfile.att images
  ;;
up)
  RUN=$2
  python3 gen.py cfg >/dev/null
  for K in $OPS; do
    D=$ROOT/data/$RUN/op$K
    mkdir -p "$D/cp" "$D/up" "$D/ran" "$D/att"
    docker network create --subnet 10.10.$K.0/24 sl_n$K >/dev/null 2>&1
    docker run -d --name mongo$K --network sl_n$K --ip 10.10.$K.5 mongo:6.0 --bind_ip_all --quiet >/dev/null
    for i in $(seq 1 30); do docker exec mongo$K mongosh --quiet --eval 'db.runCommand({ping:1}).ok' 2>/dev/null | grep -q 1 && break; sleep 1; done
    docker exec -i mongo$K mongosh open5gs --quiet < cfg/op$K/subscribers.js >/dev/null
    docker run -d --name up$K --network sl_n$K --ip 10.10.$K.11 --cap-add NET_ADMIN --device /dev/net/tun \
      -v $ROOT/cfg/op$K:/cfg:ro -v $D/up:/data -v $ROOT/up.sh:/up.sh:ro sl-core bash /up.sh $K >/dev/null
    docker run -d --name cp$K --network sl_n$K --ip 10.10.$K.10 --cap-add NET_ADMIN \
      -e DB_URI=mongodb://10.10.$K.5/open5gs \
      -v $ROOT/cfg/op$K:/cfg:ro -v $D/cp:/data -v $ROOT/cp.sh:/cp.sh:ro sl-core bash /cp.sh >/dev/null
    sleep 12
    docker run -d --name ran$K --network sl_n$K --ip 10.10.$K.20 --cap-add NET_ADMIN --device /dev/net/tun \
      -v $ROOT/cfg/op$K:/cfg:ro -v $D/ran:/data -v $ROOT/ran.sh:/ran.sh:ro -v $ROOT/drv:/drv:ro \
      sl-ran bash /ran.sh $K 20 >/dev/null
    docker run -d --name att$K --network sl_n$K --ip 10.10.$K.66 --cap-add NET_ADMIN --cap-add NET_RAW \
      -v $ROOT/att:/att:ro -v $D/att:/data sl-att sleep infinity >/dev/null
  done
  echo "up $RUN ($OPS)"
  ;;
down)
  for K in 1 2; do
    docker rm -f mongo$K up$K cp$K ran$K att$K >/dev/null 2>&1
    docker network rm sl_n$K >/dev/null 2>&1
  done
  echo down
  ;;
status)
  for K in $OPS; do
    echo "== op$K"
    docker exec ran$K nr-cli -d 2>/dev/null | tr '\n' ' '; echo
    docker exec cp$K sh -c 'grep -c "Registration complete" /data/amf.log 2>/dev/null; tail -2 /data/smf.log' 2>/dev/null
  done
  ;;
esac
