#!/bin/bash
# =============================================================================
# osmo-agreger.sh - THIS NODE JOINS THE WAN OF THE HUB, WITH THE ADMIN'S CODE.
#
#   sudo osmo-agreger CODE [--nom NOM] [--hub https://c54x.org]
#   sudo osmo-agreger --relais          (a node already on the WAN) only the relay below
#
# The code (6 digits, it turns every 5 minutes) is shown to the administrator of
# the hub, in its console. This script:
#   1. sends the WireGuard public key of this machine with the code (the private
#      key never leaves it); the hub gives back 10.99.0.N, a dialing code, its key;
#   2. brings the tunnel up (osmo-wg.sh: wg0.conf, wg-quick@wg0 at each start);
#   3. Asterisk: the hub as a trunk (setup-wan-mesh.sh, table « hub + this node »),
#      and THE RELAY: every N001XX that is not this node's goes to the hub, which
#      knows all the nodes - a node that arrives later needs nothing here.
# On the hub, nothing is restarted: the new node is there for the others at once.
# The numbers of this node's mobiles must be N001XX (N = its number on the WAN).
# =============================================================================
set -u
HUB_URL="https://c54x.org"
NOM="$(hostname -s 2>/dev/null)"
CODE=""; RELAIS_SEUL=0
DIR=/etc/wireguard; IF=wg0
WG=/opt/GSM/wireguard/tools/osmo-wg.sh
MESH=/opt/GSM/wan/network/setup-wan-mesh.sh
RELAIS=/etc/asterisk/extensions_relais.conf

RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'
_ok()  { echo -e "  ${GREEN}✓${NC} $*"; }
_say() { echo -e "  ${CYAN}→${NC} $*"; }
_err() { echo -e "  ${RED}✗${NC} $*" >&2; }

while [ $# -gt 0 ]; do
    case "$1" in
        --nom) NOM="${2:-}"; shift ;;
        --hub) HUB_URL="${2%/}"; shift ;;
        --relais) RELAIS_SEUL=1 ;;
        -h|--help) sed -n '4,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) CODE="$1" ;;
    esac
    shift
done
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"

# THE RELAY: the mobiles of the other nodes (N001XX, N = 1..9) by the hub. The own
# N001XX of this node, more precise in the dialplan, keeps winning.
relais() {
    [ -d /etc/asterisk ] || { _err "pas d'Asterisk ici : relais non pose"; return 1; }
    cat > "$RELAIS" <<'EOF'
; extensions_relais.conf - ecrit par osmo-agreger.sh, ne pas editer
; Les mobiles des autres noeuds (N001XX) : par le hub (10.99.0.1), qui relaie.
; Les numeros de CE noeud (son _N001XX, plus precis) passent devant.
[internal]
exten => _[1-9]001XX,1,NoOp(=== RELAIS -> hub : ${EXTEN} ===)
 same => n,Dial(PJSIP/${EXTEN}@wan_n1_op1,60,rT)
 same => n,Congestion()
[gsm_in]
exten => _[1-9]001XX,1,NoOp(=== RELAIS -> hub : ${EXTEN} ===)
 same => n,Dial(PJSIP/${EXTEN}@wan_n1_op1,60,rT)
 same => n,Congestion()
EOF
    grep -q '#include "extensions_relais.conf"' /etc/asterisk/extensions.conf \
        || printf '\n; les autres noeuds du WAN, par le hub (osmo-agreger.sh)\n#include "extensions_relais.conf"\n' >> /etc/asterisk/extensions.conf
    asterisk -rx 'dialplan reload' >/dev/null 2>&1 && _ok "relais vers le hub en place (dialplan recharge)" \
        || _ok "relais vers le hub ecrit (lu au prochain demarrage d'Asterisk)"
}

if [ "$RELAIS_SEUL" -eq 1 ]; then relais; exit $?; fi
[[ "$CODE" =~ ^[0-9]{6}$ ]] || { _err "usage : osmo-agreger CODE   (6 chiffres, donnes par l'administrateur du hub)"; exit 1; }
for c in wg wg-quick curl python3; do
    command -v "$c" >/dev/null || { _err "$c absent : apt install wireguard-tools curl python3"; exit 1; }
done
if [ -f "$DIR/$IF.conf" ] && grep -q '^Address *= *10\.99\.0\.' "$DIR/$IF.conf"; then
    _err "ce noeud est deja sur le WAN ($(sed -n 's/^Address *= *//p' "$DIR/$IF.conf" | head -1)) : rien a faire"
    _say "pour les autres noeuds par le hub seulement : osmo-agreger --relais"
    exit 1
fi

# 1. the key of this machine (osmo-wg.sh keeps it in wg0.priv), the public half to the hub
install -d -m700 "$DIR"
[ -s "$DIR/$IF.priv" ] || (umask 077; wg genkey > "$DIR/$IF.priv")
PUB="$(wg pubkey < "$DIR/$IF.priv")"
_say "envoi de la cle publique au hub ($HUB_URL)"
REP="$(python3 -c 'import json,sys; print(json.dumps({"code":sys.argv[1],"cle":sys.argv[2],"nom":sys.argv[3]}))' "$CODE" "$PUB" "$NOM" \
      | curl -sS -m 30 -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}' "$HUB_URL/noeud/agreger")" \
      || { _err "hub injoignable : $HUB_URL"; exit 1; }
HTTP="${REP##*$'\n'}"; JSON="${REP%$'\n'*}"
champ() { printf '%s' "$JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1],""))' "$1" 2>/dev/null; }
if [ "$HTTP" != 200 ]; then
    _err "refuse par le hub ($HTTP) : $(champ erreur)"
    exit 1
fi
N="$(champ id)"; ADR="$(champ adresse)"; IND="$(champ indicatif)"; HUBPUB="$(champ hub_cle)"; EP="$(champ endpoint)"
[[ "$N" =~ ^[0-9]+$ ]] && [ -n "$HUBPUB" ] && [ -n "$EP" ] || { _err "reponse du hub illisible : $JSON"; exit 1; }
_ok "accepte : noeud $N ($ADR), indicatif $IND"

# 2. the tunnel
bash "$WG" "$ADR" "$EP" "$HUBPUB" >/dev/null || { _err "le tunnel ne monte pas : journalctl -u wg-quick@$IF"; exit 1; }
for i in 1 2 3 4 5; do ping -c1 -W2 10.99.0.1 >/dev/null 2>&1 && break; sleep 2; done
ping -c1 -W2 10.99.0.1 >/dev/null 2>&1 && _ok "tunnel monte : le hub (10.99.0.1) repond" \
    || _err "tunnel monte mais le hub ne repond pas encore au ping"

# 3. Asterisk: the hub as a trunk, then the relay to the other nodes
if [ -x "$MESH" ] || [ -f "$MESH" ]; then
    bash "$MESH" --nodes "1:10.99.0.1:11 $N:$ADR:$IND" --id "$N" >/tmp/osmo-agreger-mesh.log 2>&1 \
        && _ok "Asterisk : le hub en trunk (setup-wan-mesh.sh)" \
        || _err "setup-wan-mesh.sh a echoue : /tmp/osmo-agreger-mesh.log"
else
    _err "$MESH absent (paquet osmo-banc-wan) : trunk vers le hub non configure"
fi
relais

echo
_ok "noeud $N sur le WAN. Ses mobiles doivent etre numerotes ${N}001XX ; depuis les autres noeuds : ${N}001XX ou ${IND} + numero."
[ -f /opt/GSM/node/network/set-node-id.sh ] && \
    _say "identite SS7 (codes point) : sudo /opt/GSM/node/network/set-node-id.sh --node $N --hub-ip 10.99.0.1, puis relancer le coeur"
