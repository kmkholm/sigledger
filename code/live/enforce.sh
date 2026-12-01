#!/bin/bash
# SigLedger enforcement agent action for operator $OWN (env), called by "slagent listen -exec":
#   enforce.sh <target "opX:TYPE:value"> <rule>
# Own target  -> block that entity locally.  Other operator's target -> only when SHARE=1, harden the same
# interface class locally (allow-list the operator's own peers on N4 / SBI / N2).
T="${1#*/}"; OP=${T%%:*}; OP=${OP#op}; REST=${T#*:}; TYPE=${REST%%:*}; VAL=${REST#*:}
K=$OWN
# safeguard: the operator's own registered functions are never blocked automatically (alert stays on the ledger)
case "$TYPE:$VAL" in
  N4PEER:02:42:0a:0a:0$K:0a|GNB:10.10.$K.20) [ "$OP" = "$K" ] && { echo "protected-skip $TYPE $VAL"; exit 0; } ;;
  SBICLIENT:127.0.0.[0-9]|SBICLIENT:127.0.0.1[0-9]|SBICLIENT:127.0.0.20) [ "$OP" = "$K" ] && { echo "protected-skip $TYPE $VAL"; exit 0; } ;;
esac
if [ "$OP" = "$K" ]; then
  case $TYPE in
    N4PEER)    docker exec up$K iptables -I INPUT -p udp --dport 8805 -m mac --mac-source "$VAL" -j DROP ;;
    SBICLIENT) docker exec cp$K iptables -I INPUT -i lo -s "$VAL" -p tcp --dport 7777 -j DROP ;;
    GNB)       docker exec cp$K iptables -I INPUT -s "$VAL" -p sctp -j DROP ;;
  esac
  echo "local-block $TYPE $VAL"
elif [ "${SHARE:-0}" = "1" ]; then
  case $TYPE in
    N4PEER)    docker exec up$K sh -c "iptables -C INPUT -p udp --dport 8805 -m mac ! --mac-source 02:42:0a:0a:0$K:0a -j DROP 2>/dev/null || iptables -I INPUT -p udp --dport 8805 -m mac ! --mac-source 02:42:0a:0a:0$K:0a -j DROP" ;;
    SBICLIENT) docker exec cp$K sh -c "iptables -C INPUT -i lo -p tcp --dport 7777 -m iprange ! --src-range 127.0.0.1-127.0.0.20 -j DROP 2>/dev/null || iptables -I INPUT -i lo -p tcp --dport 7777 -m iprange ! --src-range 127.0.0.1-127.0.0.20 -j DROP" ;;
    GNB)       docker exec cp$K sh -c "iptables -C INPUT -p sctp ! -s 10.10.$K.20 -j DROP 2>/dev/null || iptables -I INPUT -p sctp ! -s 10.10.$K.20 -j DROP" ;;
  esac
  echo "shared-harden $TYPE from op$OP"
else
  echo "ignored op$OP $TYPE"
fi
