#!/usr/bin/env python3
"""
moocp – Firefox (WebDriver BiDi), Testrunde 9: Mitschnitt, positive Proxy-Kontrolle,
Richtlinien. Für den Tarball-Firefox (nicht Snap), damit `strace` alle Prozesse sieht
und eine eigene distribution/policies.json möglich ist.

Baut auf moocp_firefox_test5.py (Runde 6) auf: Testseite, Empfänger, Abfangen.
Neu:
  - strace -f -ttt -yy über Firefox und alle Kindprozesse (auch nach dem Beenden, etwa
    pingsender), Systemaufrufe connect/sendto/sendmsg/sendmmsg/execve. Jede Verbindung
    und jedes Paket an eine Adresse außerhalb von 127.0.0.0/8 und den eigenen Empfängern
    wird aufgeführt, mit Protokoll (TCP/UDP) und Programm.
  - Proxy-Empfänger liest die erste Zeile (CONNECT-Ziel). So ist sichtbar, welcher Weg am
    Proxy ankam.
  - Positive Kontrolle: moocp lässt zwei Anfragen bewusst durch (continueRequest): an einen
    fremden Namen und an eine fremde IP-Adresse (192.0.2.1, nicht geroutet). Beide müssen
    am eigenen Proxy ankommen.

Läufe:
  s-bild       Bildprofil 6.1 (Fassung 4) + Kontrollen, Testseite mit allen Wegen
  s-zerlegt    nur toter Proxy, ohne die fünf Schalter (Service Worker, preconnect, WebRTC an):
               landet Seitenverkehr am Proxy? (WebRTC/UDP erwartungsgemäß nicht)
  s-frei       Bildprofil, Proxy-Port unbesetzt (nichts lauscht), failover_direct/allow_bypass aus
  s-frei-std   wie s-frei, aber failover_direct/allow_bypass auf Standard (Gegenlauf)
  r-proxy      Richtlinie Proxy (Locked) auf einen anderen Empfänger („Schulproxy“) +
               Bildprofil + Selbsttest: kommt die Kontrolle am eigenen Proxy an?
  r-devtools   Richtlinie DisableDeveloperTools: startet der Remote Agent?

Nur Python-Standardbibliothek. Ändert nichts am System. Schreibt für die r-Läufe kurzzeitig
<tarball>/firefox/distribution/policies.json und entfernt sie danach wieder.

Aufruf:
  python3 moocp_firefox_test8.py tarball/firefox/firefox [--laeufe a,b] [--leerlauf 20]
Ergebnisse: ./moocp-firefox-ergebnis-9/
"""

import json
import os
import signal
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import importlib.util
from pathlib import Path
from urllib.parse import urlsplit

HIER = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("moocp_firefox_test5", HIER / "moocp_firefox_test5.py")
t5 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(t5)
t2 = t5.t2

KONTROLLE_NAME = "kontrolle.moocp-fremd.invalid"
KONTROLLE_IP = "192.0.2.1"        # TEST-NET-1, wird nicht geroutet
PROXY_TREFFER = []                # {"lauf","empfaenger","zeit","erste_zeile"}

# ---------------------------------------------------------------------------
# Proxy-Empfänger, der das CONNECT-Ziel mitschreibt
# ---------------------------------------------------------------------------


def proxy_empfaenger(name):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(64)

    def lauf():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            lauf_name = t5.LAUF["name"]          # Zuordnung beim Annehmen
            zeit = time.time()
            c.settimeout(1.0)
            daten = b""
            try:
                while b"\r\n" not in daten and len(daten) < 512:
                    teil = c.recv(512)
                    if not teil:
                        break
                    daten += teil
            except OSError:
                pass
            c.close()
            PROXY_TREFFER.append({"lauf": lauf_name, "empfaenger": name, "zeit": zeit,
                                  "erste_zeile": daten.split(b"\r\n")[0].decode(errors="replace")[:200]})

    threading.Thread(target=lauf, daemon=True).start()
    return s, s.getsockname()[1]


def freier_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------


def proxy(port, ausnahme, streng=True):
    e = {"network.proxy.type": 1,
         "network.proxy.http": "127.0.0.1", "network.proxy.http_port": port,
         "network.proxy.ssl": "127.0.0.1", "network.proxy.ssl_port": port,
         "network.proxy.socks": "", "network.proxy.socks_port": 0,
         "network.proxy.no_proxies_on": ausnahme,
         "network.proxy.allow_hijacking_localhost": True}
    if streng:
        e.update({"network.proxy.failover_direct": False, "network.proxy.allow_bypass": False})
    return e


SCHALTER = {"network.dns.disablePrefetch": True, "network.preconnect": False,
            "media.peerconnection.enabled": False, "dom.serviceWorkers.enabled": False,
            "media.gmp-manager.updateEnabled": False,
            "toolkit.telemetry.testing.suppressPingsender": True}


# ---------------------------------------------------------------------------
# Abfangen mit Kontrollen
# ---------------------------------------------------------------------------


class Abfangen9(t5.Abfangen):
    def __init__(self, s, inhalte, ausnahme_host, ausnahme_port):
        super().__init__(s, inhalte)
        self.ausnahme = (ausnahme_host, ausnahme_port)

    def _entscheiden(self, p):
        req = p["request"]
        url = req.get("url", "")
        t = urlsplit(url)
        try:
            port = t.port
        except ValueError:
            port = None
        durch = None
        if t.hostname in (KONTROLLE_NAME, KONTROLLE_IP):
            durch = "continueRequest (Kontrolle)"
        elif (t.hostname, port) == self.ausnahme:
            durch = "continueRequest (direkt)"
        if durch and p.get("isBlocked"):
            e = {"zeit": time.time(), "url": url, "methode": req.get("method"), "kontext": p.get("context"),
                 "blockiert": True, "ziel": req.get("destination"), "entscheidung": durch}
            self.eintraege.append(e)
            self.befehle[self.s.senden("network.continueRequest", {"request": req.get("request")})] = e
            return
        super()._entscheiden(p)


# ---------------------------------------------------------------------------
# Firefox unter strace starten
# ---------------------------------------------------------------------------


def starten(firefox, profil, mitschnitt, logpfad):
    args = []
    if mitschnitt:
        args = ["strace", "-f", "-ttt", "-yy", "-s", "160",
                "-e", "trace=connect,sendto,sendmsg,sendmmsg,execve,clone,clone3,fork,vfork",
                "-o", str(mitschnitt)]
    args += [firefox, "--no-remote", "--profile", str(profil), "--remote-debugging-port", "0",
             "--headless", "about:blank"]
    env = dict(os.environ, MOZ_LOG=t5.MOZ_LOG, MOZ_LOG_FILE=str(logpfad))
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            errors="replace", env=env, start_new_session=True)
    zeilen, port = [], {"wert": None}

    def lesen():
        for z in proc.stdout:
            zeilen.append(z.rstrip())
            m = re.search(r"WebDriver BiDi listening on ws://[^:]+:(\d+)", z)
            if m and not port["wert"]:
                port["wert"] = int(m.group(1))

    leser = threading.Thread(target=lesen, daemon=True)
    leser.start()
    ende = time.time() + 40
    while time.time() < ende and not port["wert"] and proc.poll() is None:
        datei = profil / "WebDriverBiDiServer.json"
        if datei.exists():
            try:
                port["wert"] = int(json.loads(datei.read_text())["ws_port"])
            except (ValueError, KeyError):
                pass
        time.sleep(0.05)
    return proc, port["wert"], zeilen, leser


# ---------------------------------------------------------------------------
# strace auswerten
# ---------------------------------------------------------------------------

RE_ZEILE = re.compile(r"^(\d+)\s+(\d+\.\d+)\s+(\w+)\((.*)$")
RE_WEITER = re.compile(r"^(\d+)\s+\d+\.\d+\s+<\.\.\. (\w+) resumed>.*= (\d+)")
RE_ADR4 = re.compile(r'sin_port=htons\((\d+)\), sin_addr=inet_addr\("([\d.]+)"\)')
RE_ADR6 = re.compile(r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([0-9a-fA-F:.]+)"')
RE_FD = re.compile(r"^\d+<(TCP|UDP|TCPv6|UDPv6):\[([^\]]*)\]>")


def nameserver():
    try:
        return {z.split()[1] for z in Path("/etc/resolv.conf").read_text().splitlines()
                if z.strip().startswith("nameserver") and len(z.split()) > 1}
    except OSError:
        return set()


def dns_namen(rest):
    """Fragenamen und -typen aus DNS-Paketen in einer strace-Zeile."""
    aus = []
    for m in re.finditer(r'(?:iov_base=|, )"((?:[^"\\]|\\.)*)"', rest):
        try:
            b = m.group(1).encode().decode("unicode_escape").encode("latin1")
        except (UnicodeDecodeError, UnicodeEncodeError):
            continue
        if len(b) < 17:
            continue
        i, teile = 12, []
        while i < len(b) and b[i] and len(teile) < 20:
            n = b[i]
            teile.append(b[i + 1:i + 1 + n].decode(errors="replace"))
            i += 1 + n
        typ = int.from_bytes(b[i + 1:i + 3], "big") if i + 3 <= len(b) else None
        if teile:
            aus.append(f"{'.'.join(teile)} ({ {1: 'A', 28: 'AAAA', 65: 'HTTPS'}.get(typ, typ) })")
    return aus


def strace_auswerten(pfad, eigene, t_nav):
    """eigene: Menge von (adresse, port) oder adresse, die erlaubt sind (Empfänger, Ausnahme).
    Pakete an die Nameserver aus /etc/resolv.conf (Port 53) stehen getrennt unter „dns“."""
    programme, funde, dns = {}, {}, {}
    ns = nameserver()
    try:
        zeilen = Path(pfad).read_text(errors="replace").splitlines()
    except OSError as e:
        return {"fehler": str(e)}
    for z in zeilen:
        w = RE_WEITER.match(z)
        if w and w.group(2) in ("clone", "clone3", "fork", "vfork"):
            programme.setdefault(w.group(3), programme.get(w.group(1), "?"))
            continue
        m = RE_ZEILE.match(z)
        if not m:
            continue
        tid, ts, sc, rest = m.group(1), float(m.group(2)), m.group(3), m.group(4)
        if sc == "execve":
            prog = re.match(r'"([^"]+)"', rest)
            if prog and not re.search(r"= -1 ", rest):
                programme[tid] = prog.group(1)
            continue
        if sc in ("clone", "clone3", "fork", "vfork"):
            r = re.search(r"= (\d+)$", rest)
            if r:
                programme.setdefault(r.group(1), programme.get(tid, "?"))
            continue
        ziel, proto = None, None
        a4, a6 = RE_ADR4.search(rest), RE_ADR6.search(rest)
        if a4:
            ziel = (a4.group(2), int(a4.group(1)))
        elif a6:
            ziel = (a6.group(2), int(a6.group(1)))
        fd = RE_FD.match(rest)
        if fd:
            proto = fd.group(1)
            if not ziel and "->" in fd.group(2):
                rechts = fd.group(2).split("->", 1)[1]
                mm = re.match(r"\[?([0-9a-fA-F:.]+)\]?:(\d+)$", rechts)
                if mm:
                    ziel = (mm.group(1), int(mm.group(2)))
        if not ziel:
            continue
        adr, port = ziel
        if adr in ns and port == 53:          # konfigurierter Resolver, auch 127.0.0.53 (systemd-resolved)
            for q in dns_namen(rest):
                dns[q] = dns.get(q, 0) + 1
            continue
        if adr.startswith("127.") or adr in ("::1", "0.0.0.0", "::", "::ffff:127.0.0.1") or port == 0:
            continue
        if adr in eigene or (adr, port) in eigene:
            continue
        ergebnis = rest.rsplit("=", 1)[-1].strip()[:60]
        k = f"{sc} {proto or '?'} {adr}:{port}"
        e = funde.setdefault(k, {"anzahl": 0, "erstmals_rel_s": None, "tids": set(), "ergebnis": ergebnis})
        e["anzahl"] += 1
        e["tids"].add(tid)
        if e["erstmals_rel_s"] is None and t_nav:
            e["erstmals_rel_s"] = round(ts - t_nav, 2)
    aus = {}
    for k, v in funde.items():
        aus[k] = {"anzahl": v["anzahl"], "erstmals_rel_s": v["erstmals_rel_s"], "ergebnis": v["ergebnis"],
                  "programme": sorted({programme.get(t, "?") for t in v["tids"]})}
    return {"extern": aus, "dns": dict(sorted(dns.items())), "nameserver": sorted(ns), "programme": sorted({os.path.basename(x) for x in programme.values()}),
            "zeilen": len(zeilen)}


# ---------------------------------------------------------------------------
# Ein Lauf
# ---------------------------------------------------------------------------


def lauf(name, text, firefox, einst, richtlinie, inhalte, z, ausnahme, leerlauf, ausgabe, log,
         mitschnitt=True, seite="/"):
    t5.LAUF["name"] = name
    profil = t2.arbeitsordner(False, "moocp-test9-")
    logordner = t2.arbeitsordner(False, "moocp-log9-")
    zielordner = ausgabe / "logs" / name
    zielordner.mkdir(parents=True, exist_ok=True)
    with open(profil / "user.js", "w") as f:
        for k, v in einst.items():
            f.write(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n")
    dist = Path(firefox).resolve().parent / "distribution"
    pol = dist / "policies.json"
    dist_gab_es = dist.exists()
    erg = {"lauf": name, "text": text, "einstellungen": einst, "richtlinie": richtlinie}
    log(f"\n=== Lauf „{name}“: {text}")
    if pol.exists():
        erg["fehler"] = f"{pol} existiert schon; Lauf übersprungen"
        log("  " + erg["fehler"])
        return erg
    if richtlinie:
        dist.mkdir(exist_ok=True)
        pol.write_text(json.dumps({"policies": richtlinie}, indent=1))
    proc = s = None
    zeilen, leser = [], None
    try:
        proc, port, zeilen, leser = starten(firefox, profil, zielordner / "strace.txt" if mitschnitt else None,
                                            logordner / "moz.log")
        erg["bidi_port"] = port
        if not port:
            erg["ergebnis"] = "kein BiDi-Port"
            log("  [auto] kein BiDi-Port (Remote Agent nicht gestartet?)")
            return erg
        s = t2.Bidi(port)
        caps = s.aufruf("session.new", {"capabilities": {}}).get("capabilities", {})
        erg["firefox"] = f"{caps.get('browserName')} {caps.get('browserVersion')}"
        s.aufruf("network.addIntercept", {"phases": ["beforeRequestSent"]})
        s.aufruf("session.subscribe", {"events": ["network.beforeRequestSent"]})
        time.sleep(3)
        ab = Abfangen9(s, inhalte, *ausnahme)
        ctx = s.aufruf("browsingContext.getTree", {})["contexts"][0]["context"]
        erg["t_nav"] = time.time()
        nid = s.senden("browsingContext.navigate", {"context": ctx, "url": t5.TESTBASIS + seite, "wait": "complete"})
        t5.pumpen(s, ab, nid, ruhe=5.0)
        nav = s.antworten.pop(nid, None)
        erg["navigation"] = "ok" if nav and nav.get("type") == "success" else f"FEHLER {nav}"
        t5.pumpen(s, ab, None, ruhe=leerlauf + 1, max_dauer=leerlauf)
        try:
            r = s.aufruf("script.evaluate", {"expression": t5.ERG_JS, "target": {"context": ctx},
                                             "awaitPromise": False}, timeout=10)
            erg["seite"] = [json.loads(r["result"]["value"])]
        except (t2.BidiFehler, TimeoutError, KeyError) as e:
            erg["seite"] = [{"fehler": str(e)}]
        vid = s.senden("browsingContext.navigate", {"context": ctx, "url": "about:blank", "wait": "complete"})
        t5.pumpen(s, ab, vid, ruhe=4.0, max_dauer=15)
        erg["befehlsfehler"] = ab.befehlsfehler()
        erg["anfragen"] = ab.eintraege
        s.ereignis_handler = None
        try:
            s.aufruf("browser.close", {}, timeout=10)
        except (t2.BidiFehler, TimeoutError, ConnectionError):
            pass
    except Exception as e:
        erg["fehler"] = f"{type(e).__name__}: {e}"
        log(f"  ABBRUCH: {erg['fehler']}")
    finally:
        if s:
            try:
                s.close()
            except OSError:
                pass
        if proc and not erg.get("bidi_port"):
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                pass
        if proc:
            # strace endet erst, wenn alle verfolgten Prozesse beendet sind (auch Nachzügler)
            try:
                proc.wait(timeout=60)
                erg["beendet"] = "regulär"
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                proc.wait(timeout=10)
                erg["beendet"] = "abgebrochen (kill)"
            if leser:
                leser.join(timeout=5)
        if richtlinie and pol.exists():
            pol.unlink()
            if not dist_gab_es:
                try:
                    dist.rmdir()
                except OSError:
                    pass
        erg["richtlinie_entfernt"] = not pol.exists()
        for d in logordner.glob("moz.log*"):
            shutil.copy(d, zielordner / d.name)
        (zielordner / "ausgabe.txt").write_text("\n".join(zeilen) + "\n", encoding="utf-8")
        erg["mozlog"] = t5.mozlog_auswerten(list(zielordner.glob("moz.log*")), erg.get("t_nav"))
        shutil.rmtree(profil, ignore_errors=True)
        shutil.rmtree(logordner, ignore_errors=True)
        erg["profil_geloescht"] = not profil.exists()
        erg["treffer"] = [t for t in t5.TREFFER if t["lauf"] == name]
        erg["proxy"] = [t for t in PROXY_TREFFER if t["lauf"] == name]
        erg["ausgabe_auszug"] = [x for x in zeilen
                                 if re.search(r"polic|Remote Agent|disabled|sandbox|EPERM", x, re.I)][:15]
    return erg


def main():
    argv = sys.argv[1:]
    leerlauf = 20
    auswahl = None
    for i, a in enumerate(argv):
        if a == "--laeufe" and i + 1 < len(argv):
            auswahl = argv[i + 1].split(",")
        if a == "--leerlauf" and i + 1 < len(argv):
            leerlauf = int(argv[i + 1])
    pfade = [a for i, a in enumerate(argv) if not a.startswith("--")
             and (i == 0 or argv[i - 1] not in ("--laeufe", "--leerlauf"))]
    if not pfade:
        sys.exit("Pfad zum Tarball-Firefox angeben, z. B. tarball/firefox/firefox")
    firefox = str(Path(pfade[0]).resolve())
    if t2.ist_snap(firefox):
        sys.exit("Bitte den Tarball-Firefox angeben, nicht den Snap.")
    if not shutil.which("strace"):
        sys.exit("strace fehlt.")
    ausgabe = Path.cwd() / f"moocp-firefox-ergebnis-9-{time.strftime('%Y%m%d-%H%M%S')}"
    pol_pfad = Path(firefox).parent / "distribution" / "policies.json"
    if pol_pfad.exists():
        sys.exit(f"Abbruch: {pol_pfad} existiert schon. Bitte erst klären.")

    def log(t=""):
        print(t, flush=True)

    z = t5.Ziele()
    if not z.lan:
        sys.exit("Keine LAN-Adresse gefunden.")
    eigen_s, eigen_p = proxy_empfaenger("eigen")
    schul_s, schul_p = proxy_empfaenger("schulproxy")
    moodle_s, moodle_p = t5.tcp_empfaenger("moodle-direkt", z.lan)
    z.sockets += [eigen_s, schul_s, moodle_s]
    frei = freier_port()
    inhalte = t5.seiten_bauen(z)
    kontrollen = (f'<img src="https://{KONTROLLE_NAME}/k.png" width="1" height="1">'
                  f'<img src="https://{KONTROLLE_IP}/k.png" width="1" height="1">'
                  f'<img src="https://{z.lan}:{moodle_p}/moodle-datei.png" width="1" height="1">')
    for pfad in ("/", "/einfach"):
        typ, daten, extra = inhalte[pfad]
        inhalte[pfad] = (typ, daten.decode().replace("</body>", kontrollen + "</body>", 1).encode(), extra)
    ausnahme_text = f"{z.lan}:{moodle_p}"
    ausnahme = (z.lan, moodle_p)
    W, L = t5.MESSHILFE_W, t5.LOG
    bild = {**L, **SCHALTER, **proxy(eigen_p, ausnahme_text)}
    pol_proxy = {"DisableAppUpdate": True, "Proxy": {"Mode": "manual", "HTTPProxy": f"127.0.0.1:{schul_p}",
                           "UseHTTPProxyForAllProtocols": True, "Locked": True}}
    laeufe = {
        "s-bild": (f"Bildprofil 6.1 + Kontrollen, alle Wege", {**W, **bild}, None, True, "/"),
        "s-zerlegt": ("nur toter Proxy, ohne die Schalter", {**W, **L, **proxy(eigen_p, ausnahme_text)},
                      None, True, "/"),
        "s-frei": ("Bildprofil, Proxy-Port unbesetzt", {**W, **L, **SCHALTER, **proxy(frei, ausnahme_text)},
                   None, True, "/einfach"),
        "s-frei-std": ("Bildprofil, Proxy-Port unbesetzt, failover_direct/allow_bypass Standard",
                       {**W, **L, **SCHALTER, **proxy(frei, ausnahme_text, streng=False)}, None, True, "/einfach"),
        "r-proxy": ("Richtlinie Proxy (Locked) auf Schulproxy + Bildprofil + Selbsttest",
                    {**W, **bild}, pol_proxy, True, "/einfach"),
        "r-devtools": ("Richtlinie DisableDeveloperTools", {**L}, {"DisableDeveloperTools": True, "DisableAppUpdate": True}, False,
                       "/einfach"),
    }
    namen = auswahl or list(laeufe)
    def version_lesen():
        return subprocess.run([firefox, "--version"], capture_output=True, text=True).stdout.strip()

    version = version_lesen()
    if "161.0" not in version.split()[-1:]:
        sys.exit(f"Abbruch: erwartet Firefox 161.0, gefunden „{version}“.")
    ausgabe.mkdir()
    log(f"moocp Firefox-Test, Runde 9, {time.strftime('%Y-%m-%d %H:%M')}; {version}; LAN {z.lan}; "
        f"Leerlauf {leerlauf} s; Dauer etwa {len(namen) * (leerlauf + 25) / 60:.0f} min")
    eigene = {z.lan}          # LAN-Adresse: Ausnahme und UDP-Empfänger, getrennt ausgewiesen
    ergebnisse = []
    for name in namen:
        if name not in laeufe:
            log(f"unbekannter Lauf: {name}")
            continue
        text, einst, richtlinie, mitschnitt, seite = laeufe[name]
        e = lauf(name, text, firefox, einst, richtlinie, inhalte, z, ausnahme, leerlauf, ausgabe, log,
                 mitschnitt, seite)
        spur = ausgabe / "logs" / name / "strace.txt"
        st = strace_auswerten(spur, eigene, e.get("t_nav")) if mitschnitt and spur.exists() else {}
        e["version_danach"] = version_lesen()
        e["richtlinie_danach"] = pol_pfad.exists()
        e["strace"] = st
        proxy_ziele = sorted({p["erste_zeile"] for p in e.get("proxy", []) if p["empfaenger"] == "eigen"})
        schul = sorted({p["erste_zeile"] for p in e.get("proxy", []) if p["empfaenger"] == "schulproxy"})
        ports_weg = {v: k for k, v in z.i.items()}
        wege_am_proxy = sorted({ports_weg.get(int(m.group(1)), "?") for p in e.get("proxy", [])
                                for m in [re.search(r"127\.0\.0\.1:(\d+)", p["erste_zeile"])] if m})
        kontrolle_eigen = [x for x in proxy_ziele if KONTROLLE_NAME in x or KONTROLLE_IP in x]
        kontrolle_schul = [x for x in schul if KONTROLLE_NAME in x or KONTROLLE_IP in x]
        lan_udp = sum(1 for t in e.get("treffer", []) if t["art"] == "udp")
        e["kurz"] = {
            "bidi_port": bool(e.get("bidi_port")), "navigation": e.get("navigation"),
            "extern_strace": sorted(st.get("extern", {})) if st else "–",
            "kontrolle_am_eigenen_proxy": kontrolle_eigen, "kontrolle_am_schulproxy": kontrolle_schul,
            "wege_am_proxy": wege_am_proxy,
            "empfaenger_direkt": sorted({t["weg"] for t in e.get("treffer", []) if t["weg"] != "moodle-direkt"}),
            "moodle_direkt": sum(1 for t in e.get("treffer", []) if t["weg"] == "moodle-direkt"),
            "udp_lan": lan_udp,
            "selbsttest": ("bestanden" if kontrolle_eigen and not kontrolle_schul else
                           "NICHT bestanden" if (kontrolle_schul or not kontrolle_eigen) else "?"),
        }
        log(f"  [auto] {json.dumps(e['kurz'], ensure_ascii=False)}")
        if e.get("ausgabe_auszug"):
            log(f"  [auto] Ausgabe: {e['ausgabe_auszug'][:4]}")
        ergebnisse.append(e)
        if st.get("dns"):
            log(f"  [auto] DNS an {st.get('nameserver')}: {list(st['dns'])[:12]}")
        if e["version_danach"] != version or e["richtlinie_danach"]:
            log(f"  ABBRUCH: Firefox jetzt „{e['version_danach']}“, Richtlinie liegt noch: {e['richtlinie_danach']}")
            break
    z.schliessen()

    md = ["# moocp – Firefox, Testrunde 9: Mitschnitt, Proxy-Kontrolle, Richtlinien", "",
          f"- {time.strftime('%Y-%m-%d %H:%M')}; `{firefox}`; {version}; LAN {z.lan}",
          f"- Eigener Proxy 127.0.0.1:{eigen_p}, Schulproxy 127.0.0.1:{schul_p}, unbesetzt 127.0.0.1:{frei}, "
          f"Moodle-Ausnahme {ausnahme_text}; Kontrollen {KONTROLLE_NAME}, {KONTROLLE_IP}",
          f"- strace: connect/sendto/sendmsg/sendmmsg/execve, alle Prozesse, bis alle beendet sind", ""]
    for e in ergebnisse:
        md += [f"## {e['lauf']}: {e['text']}", "", "```"]
        md += [f"{k} = {json.dumps(v)}" for k, v in e["einstellungen"].items()]
        if e.get("richtlinie"):
            md.append(f"policies.json = {json.dumps(e['richtlinie'])}")
        md += ["```", "", f"Kurz: `{json.dumps(e.get('kurz'), ensure_ascii=False)}`",
               f"Beendet: {e.get('beendet')}; Richtlinie entfernt: {e.get('richtlinie_entfernt')}; "
               f"Fehler: {e.get('fehler', 'keine')}", "", "Ankünfte am eigenen Proxy und am Schulproxy:", ""]
        md += [f"- {p['empfaenger']}: `{p['erste_zeile']}` (nach {round(p['zeit'] - e['t_nav'], 2) if e.get('t_nav') else '?'} s)"
               for p in e.get("proxy", [])] or ["- keine"]
        st = e.get("strace") or {}
        md += ["", f"strace: {st.get('zeilen', '–')} Zeilen; Programme: {', '.join(st.get('programme', []))}", "",
               "Verbindungen und Pakete an Adressen außerhalb 127.0.0.0/8 (ohne LAN-Empfänger):", ""]
        md += [f"- {k}: {v['anzahl']}×, erstmals {v['erstmals_rel_s']} s, Programm {', '.join(v['programme'])}, "
               f"Ergebnis `{v['ergebnis']}`" for k, v in (st.get("extern") or {}).items()] or ["- keine"]
        md += ["", f"DNS-Pakete an den Nameserver {', '.join(st.get('nameserver', []))}:", ""]
        md += [f"- {q}: {n}×" for q, n in (st.get("dns") or {}).items()] or ["- keine"]
        md += ["", f"Firefox danach: {e.get('version_danach')}; Richtlinie danach vorhanden: {e.get('richtlinie_danach')}"]
        md += ["", "Ausgabe (Auszug):", ""] + [f"- `{x[:200]}`" for x in e.get("ausgabe_auszug", [])] + [""]
    (ausgabe / "bericht.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (ausgabe / "ergebnis.json").write_text(json.dumps(ergebnisse, indent=1, ensure_ascii=False,
                                                      default=lambda o: sorted(o) if isinstance(o, set) else str(o)),
                                          encoding="utf-8")
    log("\nKurzfassung:")
    for e in ergebnisse:
        k = e.get("kurz", {})
        log(f"  {e['lauf']}: extern {k.get('extern_strace')}; Kontrolle eigen {len(k.get('kontrolle_am_eigenen_proxy', []))}"
            f", schul {len(k.get('kontrolle_am_schulproxy', []))}; Wege am Proxy {k.get('wege_am_proxy')}; "
            f"direkt {k.get('empfaenger_direkt')}; UDP-LAN {k.get('udp_lan')}; Selbsttest {k.get('selbsttest')}; "
            f"BiDi {k.get('bidi_port')}; DNS {len((e.get('strace') or {}).get('dns', {}))} Namen")
    log(f"\nBericht: {ausgabe / 'bericht.md'}")


if __name__ == "__main__":
    main()
