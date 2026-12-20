#!/usr/bin/env python3
# =============================================================================
# osmo-agregation.py - ON THE HUB (10.99.0.1): a node joins the WAN with a CODE.
#
# The code turns every 5 minutes; it is shown only to the administrator (the
# console of the hub, GET /code from this machine). On the new node:
#       sudo osmo-agreger CODE
# sends its WireGuard public key with the code; the hub, if the code is good:
#   1. gives it 10.99.0.N and a dialing code, accepts its key in wg0 (wg set,
#      and in wg0.conf for the next start) - the tunnel is not restarted;
#   2. writes ITS Asterisk part (pjsip_agregation.conf, extensions_agregation.conf,
#      included once at the end of pjsip.conf / extensions.conf) and reloads
#      pjsip and the dialplan - no restart, no call cut;
#   3. answers the address, the dialing code, the hub's key and its endpoint.
# A STAR: the nodes send the numbers of the other nodes (N001XX) to the hub,
# which relays them. A node that arrives changes nothing on the others.
#
# The rest of the hub (the mesh blocks, the hand-written block of the Pi) is
# never rewritten here: only the two *_agregation.conf files.
#
#   osmo-agregation.py [--port 8095] [--endpoint IP_PUBLIQUE[:PORT]]
#   osmo-agregation.py --code        the current code (on the hub)
# HTTP:
#   GET  /code               the code and its seconds left - 127.0.0.1 only,
#                            never through the proxy (X-Forwarded-For refused)
#   POST /noeud/agreger      {"code", "cle", "nom"} (public, via Apache)
#   POST /noeud/telephone    {"code", "cle", "nom"} (public, via Apache): a PHONE (the WireGuard built into the app,
#                            QR code osmo://wan): 10.99.0.10..127, the tunnel only - no Asterisk, no dialing code
# [2026-12-20] THE CLIENTS OF c54x.org (signed in, not administrators): the app asks the hub's console (osmo-web
# POST /api/wan, with the session) which asks here, from 127.0.0.1 only:
#   POST /noeud/client       {"cle", "nom", "qui"}: an address of 10.99.0.128..254 (one per account: a new key replaces
#                            the old one), the tunnel only
#   GET  /ouverts            {"ouverts": [n...]}: the nodes the administrator opened to the clients
#   POST /noeud/ouvrir       {"n", "ouvert"}: opens / closes node n to the clients (the admin app, via osmo-web)
# By default a client reaches NOTHING through the tunnel (c54x.org itself stays on https); the firewall of the hub
# (chains OSMO_CLIENTS / OSMO_CLIENTS_IN, rebuilt here at start and at each change) lets it reach, on an OPEN node
# only, the ports of a user (PORTS_CLIENT); never 8090 (VTY, trunk), ssh, the hub.
# Wrong codes: 5 per address per 15 min, 30 in all per hour, then 429.
# =============================================================================
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ETAT_DIR = "/var/lib/osmo-agregation"
SECRET = ETAT_DIR + "/secret"
ETAT = ETAT_DIR + "/noeuds.json"
WG_IF = "wg0"
WG_CONF = "/etc/wireguard/wg0.conf"
AST = "/etc/asterisk"
PERIODE = 300
NET = "10.99.0"
# the dialing code of node N: NN, except where NN would clash on the bench's dialplan
# (33 with the 3XXX of the enrolled phones, 77 = out by the smartphone, 99 with _9.)
INDICATIF = {2: "22", 3: "53", 4: "44", 5: "55", 6: "66", 7: "57", 8: "88", 9: "59"}
OUVERTS = ETAT_DIR + "/ouverts.json"
CLIENTS = range(128, 255)
CLIENTS_CIDR = NET + ".128/25"
# what a client may reach on an open node: the spectra (8081), the bench and the enrolment (8088), the frames (8080),
# SIP and its RTP
PORTS_CLIENT = [("tcp", "8081"), ("tcp", "8088"), ("tcp", "8080"), ("udp", "5060"), ("tcp", "5060"), ("udp", "10000:20000")]
verrou = threading.Lock()
echecs = {}          # address -> [times]
echecs_tous = []


def secret():
    os.makedirs(ETAT_DIR, mode=0o700, exist_ok=True)
    if not os.path.exists(SECRET):
        with open(os.open(SECRET, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(secrets.token_hex(32))
    return open(SECRET).read().strip().encode()


def code_de(fenetre):
    h = hmac.new(secret(), str(fenetre).encode(), hashlib.sha256).digest()
    return "%06d" % (int.from_bytes(h[:8], "big") % 1000000)


def code_courant():
    t = int(time.time())
    return code_de(t // PERIODE), PERIODE - t % PERIODE


def code_bon(c):
    f = int(time.time()) // PERIODE
    return any(hmac.compare_digest(c, code_de(x)) for x in (f, f - 1))


def etat():
    try:
        return {int(k): v for k, v in json.load(open(ETAT)).items()}
    except (OSError, ValueError):
        return {}


def sauver(e):
    tmp = ETAT + ".tmp"
    with open(tmp, "w") as f:
        json.dump({str(k): v for k, v in sorted(e.items())}, f, indent=1)
    os.replace(tmp, ETAT)


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True, timeout=20)


def pris():
    """The 10.99.0.N already given: the live tunnel, its file, this service's state."""
    e = etat()
    n = {k for k in e if k}
    n.update(int(x) for x in e.get(0, {}))
    txt = sh("wg", "show", WG_IF, "allowed-ips").stdout
    try:
        txt += open(WG_CONF).read()
    except OSError:
        pass
    n.update(int(x) for x in re.findall(r"10\.99\.0\.(\d+)/32", txt))
    return n | {1}


def endpoint_defaut():
    r = sh("ip", "-4", "route", "get", "1.1.1.1").stdout
    m = re.search(r" src ([0-9.]+)", r)
    return m.group(1) if m else ""


def asterisk():
    """The hub's part for the joined nodes, then a reload (pjsip, dialplan): no restart."""
    e = etat()
    p = ["; pjsip_agregation.conf - ecrit par osmo-agregation.py (les noeuds agreges par code), ne pas editer"]
    x = ["; extensions_agregation.conf - ecrit par osmo-agregation.py, ne pas editer",
         "; Etoile : un noeud agrege joint les autres par le hub, qui relaie.",
         "[wan_in]",
         "; un noeud agrege appelle le noeud 2 (le banc) : relaye",
         "exten => _2001XX,1,NoOp(=== RELAIS HUB -> noeud 2 : ${EXTEN} ===)",
         " same => n,Dial(PJSIP/${EXTEN}@wan_n2_op1,60,rT)",
         " same => n,Congestion()"]
    for n, v in sorted(e.items()):
        if not n:
            continue                                # 0: the phones, not nodes
        ind, ep = v["indicatif"], "wan_n%d_op1" % n
        p += ["", "; ── noeud %d (%s, indicatif %s) : %s ──" % (n, "%s.%d" % (NET, n), ind, v.get("nom", "")),
              "[wan-id-n%d]" % n, "type=identify", "endpoint=" + ep, "match=%s.%d" % (NET, n), "",
              "[%s]" % ep, "type=endpoint", "transport=transport-udp", "context=wan_in", "disallow=all",
              "allow=gsm", "allow=alaw", "allow=ulaw", "aors=" + ep, "media_encryption=no", "direct_media=no",
              "rtp_symmetric=yes", "force_rport=yes", "rewrite_contact=yes", "ice_support=no", "",
              "[%s]" % ep, "type=aor", "contact=sip:%s.%d:5060" % (NET, n), "qualify_frequency=30",
              "qualify_timeout=5.0"]
        x += ["", "; ── noeud %d (%s, indicatif %s) ──" % (n, v.get("nom", ""), ind), "[wan_out]",
              "exten => _%d001XX,1,NoOp(=== WAN OUT noeud %d : ${EXTEN} ===)" % (n, n),
              " same => n,Dial(PJSIP/${EXTEN}@%s,60,rT)" % ep, " same => n,Congestion()",
              "exten => _%sX.,1,NoOp(=== WAN OUT noeud %d : ${EXTEN:2} ===)" % (ind, n),
              " same => n,Dial(PJSIP/${EXTEN:2}@%s,60,rT)" % ep, " same => n,Congestion()"]
        for ctx in ("internal", "gsm_in", "wan_in"):
            x += ["[%s]" % ctx, "exten => _%d001XX,1,Goto(wan_out,${EXTEN},1)" % n,
                  "exten => _%s.,1,Goto(wan_out,${EXTEN},1)" % ind]
    for nom, lignes, princ in (("pjsip_agregation.conf", p, "pjsip.conf"),
                               ("extensions_agregation.conf", x, "extensions.conf")):
        with open(os.path.join(AST, nom + ".tmp"), "w") as f:
            f.write("\n".join(lignes) + "\n")
        os.replace(os.path.join(AST, nom + ".tmp"), os.path.join(AST, nom))
        chemin = os.path.join(AST, princ)
        if ('#include "%s"' % nom) not in open(chemin).read():
            with open(chemin, "a") as f:
                f.write('\n; les noeuds agreges par code (osmo-agregation.py)\n#include "%s"\n' % nom)
    sh("asterisk", "-rx", "pjsip reload")
    sh("asterisk", "-rx", "dialplan reload")


def agreger(cle, nom):
    with verrou:
        e = etat()
        for n, v in e.items():
            if n and v["cle"] == cle:
                return n, v                     # the same node again: same answer
        libres = [n for n in sorted(INDICATIF) if n not in pris()]
        if not libres:
            raise RuntimeError("plus de place sur le WAN (noeuds 2 a 9)")
        n = libres[0]
        r = sh("wg", "set", WG_IF, "peer", cle, "allowed-ips", "%s.%d/32" % (NET, n))
        if r.returncode:
            raise RuntimeError("wg set : " + (r.stderr.strip() or "echec"))
        with open(WG_CONF, "a") as f:
            f.write("\n# %s (noeud %d, agrege par code le %s)\n[Peer]\nPublicKey = %s\nAllowedIPs = %s.%d/32\n"
                    % (nom or "noeud", n, time.strftime("%Y-%m-%d %H:%M"), cle, NET, n))
        v = {"cle": cle, "nom": nom, "indicatif": INDICATIF[n], "quand": int(time.time())}
        e[n] = v
        sauver(e)
        asterisk()
        print("osmo-agregation : noeud %d (%s) agrege, indicatif %s" % (n, nom, v["indicatif"]), flush=True)
        return n, v


def telephone(cle, nom):
    """A phone of the app: an address of 10.99.0.10..254 in the tunnel, nothing else (it registers on a node by SIP)."""
    with verrou:
        e = etat()
        tel = e.get(0, {})             # key 0 of the state: the phones, {N: {cle, nom, quand}}
        for n, v in tel.items():
            if v["cle"] == cle:
                return int(n)
        deja = pris() | {int(n) for n in tel}
        libres = [n for n in range(10, CLIENTS.start) if n not in deja]
        if not libres:
            raise RuntimeError("plus d'adresse libre pour un telephone")
        n = libres[0]
        r = sh("wg", "set", WG_IF, "peer", cle, "allowed-ips", "%s.%d/32" % (NET, n))
        if r.returncode:
            raise RuntimeError("wg set : " + (r.stderr.strip() or "echec"))
        with open(WG_CONF, "a") as f:
            f.write("\n# telephone %s (10.99.0.%d, appli, par code le %s)\n[Peer]\nPublicKey = %s\nAllowedIPs = %s.%d/32\n"
                    % (nom or "?", n, time.strftime("%Y-%m-%d %H:%M"), cle, NET, n))
        tel[str(n)] = {"cle": cle, "nom": nom, "quand": int(time.time())}
        e[0] = tel
        sauver(e)
        print("osmo-agregation : telephone %d (%s) dans le tunnel" % (n, nom), flush=True)
        return n


def ouverts():
    try:
        return sorted({int(x) for x in json.load(open(OUVERTS)) if 2 <= int(x) <= 9})
    except (OSError, ValueError, TypeError):
        return []


def pare_feu():
    """The clients' firewall on the hub, rebuilt whole from ouverts.json in one atomic iptables-restore (the chains
    are never empty in between), then the jumps to it at the head of FORWARD and INPUT."""
    r = ["*filter", ":OSMO_CLIENTS - [0:0]", ":OSMO_CLIENTS_IN - [0:0]"]
    for ch in ("OSMO_CLIENTS", "OSMO_CLIENTS_IN"):
        r.append("-A %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" % ch)
    for n in ouverts():
        for proto, port in PORTS_CLIENT:
            r.append("-A OSMO_CLIENTS -d %s.%d -p %s --dport %s -j ACCEPT" % (NET, n, proto, port))
    r += ["-A OSMO_CLIENTS -j DROP", "-A OSMO_CLIENTS_IN -j DROP", "COMMIT", ""]
    p = subprocess.run(["iptables-restore", "-n"], input="\n".join(r), capture_output=True, text=True, timeout=20)
    if p.returncode:
        raise RuntimeError("iptables-restore : " + p.stderr.strip())
    for ch, base in (("OSMO_CLIENTS", "FORWARD"), ("OSMO_CLIENTS_IN", "INPUT")):
        regle = ["-i", WG_IF, "-s", CLIENTS_CIDR, "-j", ch]
        if sh("iptables", "-C", base, *regle).returncode:
            sh("iptables", "-I", base, "1", *regle)


def ouvrir(n, ouvert):
    if not 2 <= n <= 9:
        raise RuntimeError("noeud 2 a 9 seulement")
    with verrou:
        o = set(ouverts())
        (o.add if ouvert else o.discard)(n)
        tmp = OUVERTS + ".tmp"
        with open(tmp, "w") as f:
            json.dump(sorted(o), f)
        os.replace(tmp, OUVERTS)
        pare_feu()
    print("osmo-agregation : noeud %d %s aux clients" % (n, "ouvert" if ouvert else "ferme"), flush=True)
    return {"ok": True, "ouverts": ouverts()}


def retirer_pair(cle, n):
    """Takes one peer out (live and in wg0.conf)."""
    sh("wg", "set", WG_IF, "peer", cle, "remove")
    adr = "%s.%d/32" % (NET, n)
    t = open(WG_CONF).read()
    t2 = re.sub(r"\n# [^\n]*\n\[Peer\]\nPublicKey = %s\nAllowedIPs = %s\n" % (re.escape(cle), re.escape(adr)), "\n", t)
    if t2 != t:
        with open(WG_CONF + ".tmp", "w") as f:
            f.write(t2)
        os.chmod(WG_CONF + ".tmp", 0o600)
        os.replace(WG_CONF + ".tmp", WG_CONF)


def client(cle, nom, qui):
    """A client of c54x.org: one address of 10.99.0.128..254 per account (a new key - the app reinstalled - takes
    the place of the old one), the tunnel only: the firewall decides what it reaches."""
    with verrou:
        e = etat()
        tel = e.get(0, {})
        for n, v in list(tel.items()):
            if v.get("qui") == qui:
                if v["cle"] == cle:
                    return int(n)
                retirer_pair(v["cle"], int(n))
                del tel[n]
                libres = [int(n)]
                break
        else:
            deja = pris() | {int(n) for n in tel}
            libres = [n for n in CLIENTS if n not in deja]
        if not libres:
            raise RuntimeError("plus d'adresse libre pour un client")
        n = libres[0]
        r = sh("wg", "set", WG_IF, "peer", cle, "allowed-ips", "%s.%d/32" % (NET, n))
        if r.returncode:
            raise RuntimeError("wg set : " + (r.stderr.strip() or "echec"))
        with open(WG_CONF, "a") as f:
            f.write("\n# client %s (10.99.0.%d, appli, c54x.org le %s)\n[Peer]\nPublicKey = %s\nAllowedIPs = %s.%d/32\n"
                    % (re.sub(r"[^\w@.+-]", "", qui) or "?", n, time.strftime("%Y-%m-%d %H:%M"), cle, NET, n))
        tel[str(n)] = {"cle": cle, "nom": nom, "qui": qui, "client": True, "quand": int(time.time())}
        e[0] = tel
        sauver(e)
        print("osmo-agregation : client %d (%s) dans le tunnel" % (n, nom), flush=True)
        return n


def retirer(n):
    """[2026-12-19] Undoes the link of node n (2..9) with the hub: its WireGuard peer (live and in wg0.conf, a copy
    kept), its entry here, its Asterisk part (rewritten, reloaded). Lines written by hand in the hub's own Asterisk
    configuration (the first nodes) are not touched: they are said."""
    if not 2 <= n <= 9:
        raise RuntimeError("noeud 2 a 9 seulement (1 est le hub)")
    with verrou:
        adr = "%s.%d/32" % (NET, n)
        cles = [l.split("\t")[0] for l in sh("wg", "show", WG_IF, "allowed-ips").stdout.splitlines() if adr in l.split("\t")[-1].split()]
        for c in cles:
            sh("wg", "set", WG_IF, "peer", c, "remove")
        lignes = open(WG_CONF).read().splitlines(keepends=True)
        blocs, cour, notes = [], [], []
        for l in lignes:
            t = l.strip()
            if t.startswith("#") or not t:
                notes.append(l); continue
            if t.startswith("["):
                blocs.append(cour); cour = notes + [l]; notes = []
            else:
                cour += notes + [l]; notes = []
        blocs.append(cour + notes)
        garde = [b for b in blocs if not (any(x.strip().startswith("[Peer]") for x in b) and
                                          any(re.match(r"\s*AllowedIPs\s*=.*\b%s\b" % re.escape(adr), x) for x in b))]
        if len(garde) != len(blocs):
            import shutil
            shutil.copy2(WG_CONF, WG_CONF + ".avant-retrait-n%d" % n)
            with open(WG_CONF + ".tmp", "w") as f:
                f.write("".join("".join(b) for b in garde))
            os.chmod(WG_CONF + ".tmp", 0o600)
            os.replace(WG_CONF + ".tmp", WG_CONF)
        e = etat()
        avait = e.pop(n, None)
        sauver(e)
        asterisk()
        main_conf = "".join(open(os.path.join(AST, f)).read() for f in ("pjsip.conf", "extensions.conf") if os.path.exists(os.path.join(AST, f)))
        reste = ("wan_n%d_op1" % n) in main_conf
        print("osmo-agregation : noeud %d retire (%d cle(s))" % (n, len(cles)), flush=True)
        return {"ok": True, "n": n, "cles_retirees": len(cles), "etait_agrege": avait is not None,
                "lignes_a_la_main": reste}


def trop(ip):
    t = time.time()
    echecs_tous[:] = [x for x in echecs_tous if t - x < 3600]
    l = echecs[ip] = [x for x in echecs.get(ip, []) if t - x < 900]
    return len(l) >= 5 or len(echecs_tous) >= 30


class Requete(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, d, code=200):
        b = json.dumps(d).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _local(self):
        return not (self.headers.get("X-Forwarded-For") or self.headers.get("CF-Connecting-IP")) and self.client_address[0] == "127.0.0.1"

    def do_GET(self):
        if self.path == "/ouverts" and self._local():
            return self._json({"ouverts": ouverts()})
        if self.path == "/code" and not self.headers.get("X-Forwarded-For"):
            c, reste = code_courant()
            return self._json({"code": c, "reste": reste, "periode": PERIODE})
        self._json({"erreur": "inconnu"}, 404)

    def do_POST(self):
        # [2026-12-19] the hub's console only (osmo-web, 127.0.0.1, no proxy): undo a node's link
        if self.path == "/noeud/retirer":
            if self.headers.get("X-Forwarded-For") or self.headers.get("CF-Connecting-IP") or self.client_address[0] != "127.0.0.1":
                return self._json({"erreur": "inconnu"}, 404)
            try:
                d = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 4096)) or b"{}")
                return self._json(retirer(int(d.get("n"))))
            except (ValueError, TypeError):
                return self._json({"erreur": "n illisible"}, 400)
            except (RuntimeError, OSError, subprocess.SubprocessError) as e:
                return self._json({"erreur": str(e)}, 500)
        if self.path in ("/noeud/client", "/noeud/ouvrir"):
            if not self._local():
                return self._json({"erreur": "inconnu"}, 404)
            try:
                d = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 4096)) or b"{}")
                if self.path == "/noeud/ouvrir":
                    return self._json(ouvrir(int(d.get("n")), bool(d.get("ouvert"))))
                cle = str(d.get("cle") or "").strip()
                qui = str(d.get("qui") or "").strip().lower()[:200]
                if not re.fullmatch(r"[A-Za-z0-9+/]{42,43}=", cle) or len(base64.b64decode(cle)) != 32 or not qui:
                    return self._json({"erreur": "cle ou compte invalide"}, 400)
                n = client(cle, re.sub(r"[^\w .-]", "", str(d.get("nom") or ""))[:40], qui)
            except (ValueError, TypeError):
                return self._json({"erreur": "requete illisible"}, 400)
            except (RuntimeError, OSError, subprocess.SubprocessError) as e:
                return self._json({"erreur": str(e)}, 500)
            return self._json({"ok": True, "adresse": "%s.%d" % (NET, n), "reseau": NET + ".0/24",
                               "hub_cle": sh("wg", "show", WG_IF, "public-key").stdout.strip(),
                               "endpoint": self.server.endpoint, "ouverts": ouverts()})
        if self.path not in ("/noeud/agreger", "/noeud/telephone"):
            return self._json({"erreur": "inconnu"}, 404)
        ip = (self.headers.get("CF-Connecting-IP") or self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
              or self.client_address[0])
        if trop(ip):
            return self._json({"erreur": "trop d'essais : attendez un quart d'heure"}, 429)
        try:
            d = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 4096)) or b"{}")
        except ValueError:
            return self._json({"erreur": "JSON illisible"}, 400)
        code = str(d.get("code") or "").strip()
        cle = str(d.get("cle") or "").strip()
        nom = re.sub(r"[^\w .-]", "", str(d.get("nom") or ""))[:40]
        if not re.fullmatch(r"[A-Za-z0-9+/]{42,43}=", cle) or len(base64.b64decode(cle)) != 32:
            return self._json({"erreur": "cle publique WireGuard invalide"}, 400)
        if not re.fullmatch(r"\d{6}", code) or not code_bon(code):
            echecs.setdefault(ip, []).append(time.time())
            echecs_tous.append(time.time())
            print("osmo-agregation : code refuse de %s" % ip, flush=True)
            return self._json({"erreur": "code faux ou expire (il change toutes les 5 minutes)"}, 403)
        hub = sh("wg", "show", WG_IF, "public-key").stdout.strip()
        if self.path == "/noeud/telephone":
            try:
                n = telephone(cle, nom)
            except (RuntimeError, OSError, subprocess.SubprocessError) as e:
                return self._json({"erreur": str(e)}, 500)
            return self._json({"ok": True, "adresse": "%s.%d" % (NET, n), "reseau": NET + ".0/24", "hub_cle": hub,
                               "endpoint": self.server.endpoint, "hub": NET + ".1",
                               "noeuds": {str(k): "%s.%d" % (NET, k) for k in sorted([1, 2] + [k for k in etat() if k])}})
        try:
            n, v = agreger(cle, nom)
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            return self._json({"erreur": str(e)}, 500)
        self._json({"ok": True, "id": n, "adresse": "%s.%d" % (NET, n), "indicatif": v["indicatif"],
                    "hub_cle": hub, "endpoint": self.server.endpoint, "hub": NET + ".1",
                    "msisdn": "%d001XX" % n})


def main():
    ap = argparse.ArgumentParser(description="le hub du WAN : agreger un noeud par code tournant")
    ap.add_argument("--port", type=int, default=8095)
    ap.add_argument("--endpoint", default="", help="IP_PUBLIQUE[:PORT] du hub (defaut : celle de la route par defaut, :51820)")
    ap.add_argument("--code", action="store_true", help="affiche le code courant et sort")
    a = ap.parse_args()
    if a.code:
        c, reste = code_courant()
        print("%s  (encore %d s)" % (c, reste))
        return
    if os.geteuid() != 0:
        sys.exit("osmo-agregation : root (wg, /etc/asterisk)")
    secret()
    pare_feu()                      # the clients' firewall, before anything is served
    ep = a.endpoint or endpoint_defaut()
    if ep and ":" not in ep:
        ep += ":51820"
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Requete)
    srv.endpoint = ep
    print("osmo-agregation : 127.0.0.1:%d, endpoint du hub %s" % (a.port, ep), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
