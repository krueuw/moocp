#!/usr/bin/env python3
"""
moocp – Gegenprobe mit Chrome: Welche Netzwege lässt der Chrome-Weg für Bildschirmfotos durch?

Startet Google Chrome mit den Schaltern, die moocp vor #528 für Bildschirmfotos nutzte
(lib/plattform/browser_art.dart: --headless=new, --remote-debugging-pipe,
--disable-background-networking usw., siehe MOOCP_SCHALTER) und richtet das Abfangen ein.
Einzige Zugabe zur Messung: --log-net-log (Chrome-eigenes Netzprotokoll).

Testseite und Empfänger kommen aus moocp_firefox_test5.py (gleicher Ordner).
Zusätzlich ein Service-Worker-Beweis: Eine zweite Seite kommt von https://127.0.0.1:<Port>
(über das Abfangen beantwortet) und registriert /sw.js.

Läufe:
  c-moocp       Fetch.enable auf Browser-Ebene, ohne Sitzung (wie lib/moodle/cdp_adapter.dart)
  c-seite       Fetch.enable nur in der Sitzung der Seite (Vergleich, frühere Fehlannahme)
  c-autoattach  zusätzlich Target.setAutoAttach und Fetch.enable in jedem neuen Ziel
  c-struktur    nur mit --struktur: dazu toter Proxy (--proxy-server, --proxy-bypass-list=<-loopback>)
                und --force-webrtc-ip-handling-policy=disable_non_proxied_udp

Nur Python-Standardbibliothek. Linux. Ändert nichts am System; das Profil ist ein
Wegwerf-Ordner. Aufruf:
    python3 moocp_chrome_gegenprobe.py [Pfad-zu-chrome] [--struktur]
Ergebnisse: ./moocp-chrome-ergebnis-1/ (bericht.md, ergebnis.json, logs/)
"""

import base64
import importlib.util
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

HIER = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("moocp_firefox_test5", HIER / "moocp_firefox_test5.py")
t5 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(t5)
t2 = t5.t2

TESTHOST = t5.TESTHOST
FREMD = t5.FREMD
BREITE, HOEHE = 1280, 900   # Fenstergröße; der Wert in moocp ändert am Netzverhalten nichts

MOOCP_SCHALTER = [
    "--headless=new", "--remote-debugging-pipe", None,  # None = --user-data-dir
    "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync",
    "--disable-default-apps", "--disable-component-update",
    "--disable-background-networking", "--mute-audio", "--hide-scrollbars",
    f"--window-size={BREITE},{HOEHE}",
]

SW_SEITE = """<!doctype html><html><head><meta charset="utf-8"><title>SW-Probe</title></head><body>
<p>Service-Worker-Probe von einer IP-Adresse</p>
<script>
window.__erg = {};
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').then(() => window.__erg.sw_ip = 'registriert',
    e => window.__erg.sw_ip = 'fehler:' + e.name + ':' + e.message);
} else { window.__erg.sw_ip = 'nicht vorhanden'; }
</script></body></html>"""
SW_SKRIPT = "self.addEventListener('install', e => self.skipWaiting());"


def chrome_finden(argv):
    for a in argv:
        if a.startswith("/") and not a.startswith("--"):
            return a
    for k in ("google-chrome-stable", "google-chrome", "chromium", "chromium-browser"):
        p = shutil.which(k)
        if p:
            return p
    sys.exit("Chrome nicht gefunden. Pfad als Argument angeben.")


# ---------------------------------------------------------------------------
# CDP über die Pipe (fd 3: Chrome liest, fd 4: Chrome schreibt; je Nachricht \0)
# ---------------------------------------------------------------------------


class Pipe:
    def __init__(self, chrome, schalter, netlog):
        r_ein, w_ein = os.pipe()     # wir schreiben -> Chrome liest (fd 3)
        r_aus, w_aus = os.pipe()     # Chrome schreibt (fd 4) -> wir lesen
        cmd = ["bash", "-c", f'exec 3<&{r_ein} 4>&{w_aus} {r_ein}<&- {w_aus}>&-; exec "$@"', "x",
               chrome, *schalter, f"--log-net-log={netlog}", "--net-log-capture-mode=Default", "about:blank"]
        self.proc = subprocess.Popen(cmd, pass_fds=(r_ein, w_aus), stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, errors="replace")
        os.close(r_ein)
        os.close(w_aus)
        self.w = os.fdopen(w_ein, "wb", buffering=0)
        self.r = os.fdopen(r_aus, "rb", buffering=0)
        self.ausgabe = []
        self.eingang = queue.Queue()
        self.antworten = {}
        self.naechste = 1
        threading.Thread(target=self._lesen, daemon=True).start()
        threading.Thread(target=self._ausgabe, daemon=True).start()

    def _ausgabe(self):
        for z in self.proc.stdout:
            self.ausgabe.append(z.rstrip())

    def _lesen(self):
        puffer = b""
        while True:
            try:
                d = self.r.read(65536)
            except OSError:
                d = b""
            if not d:
                self.eingang.put(None)
                return
            puffer += d
            while b"\0" in puffer:
                teil, puffer = puffer.split(b"\0", 1)
                try:
                    self.eingang.put(json.loads(teil))
                except ValueError:
                    pass

    def senden(self, methode, params=None, sitzung=None):
        mid = self.naechste
        self.naechste += 1
        msg = {"id": mid, "method": methode, "params": params or {}}
        if sitzung:
            msg["sessionId"] = sitzung
        self.w.write(json.dumps(msg).encode() + b"\0")
        return mid


class Lauf:
    def __init__(self, pipe, inhalte, autoattach):
        self.p, self.inhalte, self.autoattach = pipe, inhalte, autoattach
        self.anfragen, self.befehle, self.ziele, self.ereignisse = [], {}, [], []
        self.geladen = 0

    def pumpen(self, bis_id=None, dauer=0.0, max_dauer=60):
        """Verarbeitet Nachrichten, bis die Antwort auf bis_id da ist bzw. dauer um ist."""
        start = time.time()
        while True:
            if bis_id is not None and bis_id in self.p.antworten:
                return self.p.antworten.pop(bis_id)
            if bis_id is None and time.time() - start >= dauer:
                return None
            if time.time() - start > max_dauer:
                raise TimeoutError(f"keine Antwort auf {bis_id}")
            try:
                msg = self.p.eingang.get(timeout=0.2)
            except queue.Empty:
                continue
            if msg is None:
                raise ConnectionError("Pipe geschlossen")
            if "id" in msg:
                self.p.antworten[msg["id"]] = msg
            else:
                self._ereignis(msg)

    def aufruf(self, methode, params=None, sitzung=None, timeout=30):
        r = self.pumpen(self.p.senden(methode, params, sitzung), max_dauer=timeout)
        if "error" in r:
            raise RuntimeError(f"{methode}: {r['error']}")
        return r.get("result", {})

    def _ereignis(self, msg):
        m, par, sid = msg.get("method"), msg.get("params", {}), msg.get("sessionId")
        if m == "Fetch.requestPaused":
            self._entscheiden(par, sid)
        elif m == "Page.loadEventFired":
            self.geladen += 1
        elif m == "Target.attachedToTarget":
            info = par.get("targetInfo", {})
            neu = par.get("sessionId")
            self.ziele.append({"typ": info.get("type"), "url": info.get("url"), "angehaengt": True})
            if self.autoattach:
                # Im neuen Ziel Abfangen einschalten, dann weiterlaufen lassen
                self.p.senden("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}, neu)
                self.p.senden("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True,
                                                       "flatten": True}, neu)
                self.p.senden("Runtime.runIfWaitingForDebugger", {}, neu)
        elif m in ("Target.targetCreated", "Target.targetInfoChanged"):
            info = par.get("targetInfo", {})
            if m == "Target.targetCreated":
                self.ziele.append({"typ": info.get("type"), "url": info.get("url"), "angehaengt": False})

    def _entscheiden(self, par, sid):
        req = par.get("request", {})
        url, methode, rid = req.get("url", ""), req.get("method"), par.get("requestId")
        t = urlsplit(url)
        e = {"zeit": time.time(), "url": url, "methode": methode, "typ": par.get("resourceType"),
             "sitzung": sid}
        self.anfragen.append(e)
        try:
            port = t.port
        except ValueError:
            port = None
        schluessel = None
        if t.hostname == TESTHOST and t.path in self.inhalte:
            schluessel = t.path
        elif t.hostname == "127.0.0.1" and port == SW_PORT["wert"] and t.path in ("/", "/sw.js"):
            schluessel = "SW:" + t.path
        if url.startswith(("blob:", "data:")):
            e["entscheidung"] = "continueRequest (lokal)"
            mid = self.p.senden("Fetch.continueRequest", {"requestId": rid}, sid)
        elif schluessel and methode == "GET":
            if schluessel == "SW:/":
                typ, daten, extra = "text/html; charset=utf-8", SW_SEITE.encode(), []
            elif schluessel == "SW:/sw.js":
                typ, daten, extra = "text/javascript", SW_SKRIPT.encode(), []
            else:
                typ, daten, extra = self.inhalte[schluessel]
            e["entscheidung"] = "fulfillRequest"
            hdr = [("Content-Type", typ), ("Content-Length", str(len(daten)))] + extra
            mid = self.p.senden("Fetch.fulfillRequest", {
                "requestId": rid, "responseCode": 200,
                "responseHeaders": [{"name": k, "value": v} for k, v in hdr],
                "body": base64.b64encode(daten).decode()}, sid)
        else:
            e["entscheidung"] = "failRequest"
            mid = self.p.senden("Fetch.failRequest", {"requestId": rid, "errorReason": "BlockedByClient"}, sid)
        self.befehle[mid] = e

    def befehlsfehler(self):
        aus = []
        for mid, e in self.befehle.items():
            r = self.p.antworten.pop(mid, None)
            if r and "error" in r:
                aus.append({"url": e["url"], "entscheidung": e["entscheidung"], "fehler": r["error"].get("message")})
        return aus


SW_PORT = {"wert": None}
# c-moocp: genau wie lib/moodle/cdp_adapter.dart (Fetch.enable auf Browser-Ebene, ohne Sitzung)
# c-seite: Fetch.enable nur in der Sitzung der Seite (zum Vergleich)
MODUS = {"c-moocp": "browser", "c-seite": "seite", "c-autoattach": "browser", "c-struktur": "browser"}

# ---------------------------------------------------------------------------
# NetLog auswerten
# ---------------------------------------------------------------------------


def netlog_auswerten(pfad, t_nav):
    try:
        text = Path(pfad).read_text(errors="replace")
    except OSError as e:
        return {"fehler": str(e)}
    text = text.rstrip().rstrip(",")
    if not text.endswith("}"):
        text += "]}"
    try:
        d = json.loads(text)
    except ValueError:
        # Abgebrochene Datei: Ereignisse zeilenweise retten
        d = {"constants": json.loads(text.split('"events"')[0].rstrip().rstrip(",") + "}")["constants"]
             if text.startswith("{") else {}, "events": []}
        for z in text.splitlines():
            z = z.strip().rstrip(",")
            if z.startswith('{"params"') or z.startswith('{"phase"') or z.startswith('{"source"'):
                try:
                    d["events"].append(json.loads(z))
                except ValueError:
                    pass
    namen = {v: k for k, v in d.get("constants", {}).get("logEventTypes", {}).items()}
    t0 = d.get("constants", {}).get("timeTickOffset")
    resolver, verbindungen, url_jobs = {}, {}, {}

    def host_von(h):
        m = re.match(r"(?:[a-z]+://)?\[?([^\]/:]+)", str(h))
        return m.group(1) if m else str(h)

    for ev in d.get("events", []):
        typ = namen.get(ev.get("type"), str(ev.get("type")))
        par = ev.get("params") or {}
        if typ.startswith("HOST_RESOLVER") and "host" in par:
            h = host_von(par["host"])
            resolver.setdefault(h, {}).setdefault(typ, 0)
            resolver[h][typ] += 1
        if typ in ("TCP_CONNECT_ATTEMPT", "UDP_CONNECT", "TCP_CONNECT") and "address" in par:
            verbindungen.setdefault(f"{typ} {par['address']}", 0)
            verbindungen[f"{typ} {par['address']}"] += 1
        if typ == "URL_REQUEST_START_JOB" and "url" in par:
            url_jobs.setdefault(par["url"][:200], 0)
            url_jobs[par["url"][:200]] += 1
    return {"resolver": resolver, "verbindungen": verbindungen, "url_jobs": url_jobs,
            "ereignisse": len(d.get("events", []))}


# ---------------------------------------------------------------------------
# Ein Lauf
# ---------------------------------------------------------------------------


def lauf(name, chrome, z, inhalte, autoattach, ausgabe, log, extra=()):
    t5.LAUF["name"] = name
    profil = Path(tempfile.mkdtemp(prefix="moocp-chrome-"))
    logordner = ausgabe / "logs" / name
    logordner.mkdir(parents=True, exist_ok=True)
    netlog = logordner / "netlog.json"
    schalter = [s if s else f"--user-data-dir={profil}" for s in MOOCP_SCHALTER] + list(extra)
    erg = {"lauf": name, "autoattach": autoattach, "schalter": schalter}
    log(f"\n=== Lauf „{name}“ (Fetch: {MODUS[name]}; {'mit' if autoattach else 'ohne'} Auto-Attach)")
    p = Pipe(chrome, schalter, netlog)
    messung = t2.SocketMessung(p.proc.pid)
    L = Lauf(p, inhalte, autoattach)
    try:
        v = L.aufruf("Browser.getVersion", timeout=30)
        erg["chrome"] = v.get("product")
        ziele = []
        for _ in range(50):
            ziele = [t for t in L.aufruf("Target.getTargets").get("targetInfos", []) if t.get("type") == "page"]
            if ziele:
                break
            time.sleep(0.1)
        sid = L.aufruf("Target.attachToTarget", {"targetId": ziele[0]["targetId"], "flatten": True})["sessionId"]
        L.aufruf("Page.enable", sitzung=sid)
        if MODUS[name] == "seite":   # Abfangen nur in der Sitzung der Seite (frühere Annahme)
            L.aufruf("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}, sitzung=sid)
        else:                         # wie lib/moodle/cdp_adapter.dart: Fetch.enable auf Browser-Ebene
            L.aufruf("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
            erg["fetch_browserebene"] = "ok"
        if autoattach:
            L.aufruf("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True},
                     sitzung=sid)
            L.aufruf("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True})
        log(f"  [auto] {erg['chrome']}; Abfangen aktiv")
        time.sleep(3)
        erg["t_nav"] = time.time()
        L.aufruf("Page.navigate", {"url": t5.TESTBASIS + "/"}, sitzung=sid)
        L.pumpen(dauer=10)
        r = L.aufruf("Runtime.evaluate", {"expression": t5.ERG_JS, "returnByValue": True}, sitzung=sid)
        erg["seite"] = [json.loads(r.get("result", {}).get("value") or "{}")]
        L.aufruf("Page.navigate", {"url": "about:blank"}, sitzung=sid)
        L.pumpen(dauer=4)
        # Service-Worker-Beweis von einer IP-Adresse
        L.aufruf("Page.navigate", {"url": f"https://127.0.0.1:{SW_PORT['wert']}/"}, sitzung=sid)
        L.pumpen(dauer=6)
        r = L.aufruf("Runtime.evaluate", {"expression": t5.ERG_JS, "returnByValue": True}, sitzung=sid)
        erg["seite"].append(json.loads(r.get("result", {}).get("value") or "{}"))
        L.pumpen(dauer=2)
        erg["befehlsfehler"] = L.befehlsfehler()
        erg["anfragen"] = L.anfragen
        erg["ziele"] = L.ziele
        try:
            L.aufruf("Browser.close", timeout=10)
        except (RuntimeError, TimeoutError, ConnectionError):
            pass
    except Exception as e:
        erg["fehler"] = f"{type(e).__name__}: {e}"
        log(f"  ABBRUCH: {erg['fehler']}")
    finally:
        try:
            p.proc.wait(timeout=20)
            erg["beendet"] = "regulär"
        except subprocess.TimeoutExpired:
            p.proc.kill()
            p.proc.wait(timeout=10)
            erg["beendet"] = "kill"
        erg["sockets"] = messung.beenden()
        (logordner / "ausgabe.txt").write_text("\n".join(p.ausgabe) + "\n", encoding="utf-8")
        erg["netlog"] = netlog_auswerten(netlog, erg.get("t_nav"))
        shutil.rmtree(profil, ignore_errors=True)
    erg["treffer"] = [t for t in t5.TREFFER if t["lauf"] == name]
    return erg


def wege(e, z):
    seite = {}
    for k in e.get("seite", []):
        for kk, v in ((k.get("erg") or {}).items()):
            seite.setdefault(kk, v)
    anfr = e.get("anfragen", [])
    res = e.get("netlog", {}).get("resolver", {})
    zeilen = []
    alle = t5.WEGE_N + [w for w in t5.WEGE_I if w not in t5.WEGE_N] + [w for w in t5.WEGE_U if w not in t5.WEGE_N]
    for weg in alle:
        sk = t5.SEITE_SCHLUESSEL.get(weg, (None, None))
        host = f"{weg}.{FREMD}"
        zn = None
        if weg in t5.WEGE_N:
            zn = {"seite": seite.get(sk[0], "–") if sk[0] else "–",
                  "abgefangen": ", ".join(sorted({a["entscheidung"] for a in anfr
                                                  if urlsplit(a["url"]).hostname == host})) or "–",
                  "resolver": ", ".join(f"{k.replace('HOST_RESOLVER_', '')}:{v}" for k, v in res.get(host, {}).items())
                  or "0"}
        zi = None
        if weg in t5.WEGE_I:
            port = z.i[weg]
            zi = {"seite": seite.get(sk[1], "–") if sk[1] else "–",
                  "abgefangen": ", ".join(sorted({a["entscheidung"] for a in anfr if t5._port(a["url"]) == port})) or "–",
                  "empfaenger": sum(1 for t in e.get("treffer", []) if t["weg"] == weg)}
        elif weg in t5.WEGE_U:
            tr = [t for t in e.get("treffer", []) if t["weg"] == weg]
            adr, port = z.u[weg]
            zi = {"seite": seite.get(sk[1], "–") if sk[1] else "–",
                  "abgefangen": ", ".join(sorted({a["entscheidung"] for a in anfr if t5._port(a["url"]) == port})) or "–",
                  "empfaenger": f"{len(tr)} (STUN {sum(1 for t in tr if t.get('stun'))}, "
                                f"QUIC {sum(1 for t in tr if t.get('quic'))})"}
        zeilen.append({"weg": weg, "n": zn, "i": zi})
    return zeilen


def main():
    chrome = chrome_finden(sys.argv[1:])
    ausgabe = Path.cwd() / "moocp-chrome-ergebnis-1"
    ausgabe.mkdir(exist_ok=True)

    def log(t=""):
        print(t, flush=True)

    z = t5.Ziele()
    s, SW_PORT["wert"] = t5.tcp_empfaenger("sw-ip")
    z.sockets.append(s)
    inhalte = t5.seiten_bauen(z)
    version = subprocess.run([chrome, "--version"], capture_output=True, text=True).stdout.strip()
    log(f"moocp Chrome-Gegenprobe, {time.strftime('%Y-%m-%d %H:%M')}; {chrome}: {version}; LAN: {z.lan}")
    ergebnisse = []
    ps, pport = t5.tcp_empfaenger("proxy")
    z.sockets.append(ps)
    struktur = [f"--proxy-server=http://127.0.0.1:{pport}", "--proxy-bypass-list=<-loopback>",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
    laeufe = [("c-moocp", False, ()), ("c-seite", False, ()), ("c-autoattach", True, ())]
    if "--struktur" in sys.argv:
        laeufe.append(("c-struktur", True, struktur))
    for name, aa, extra in laeufe:
        e = lauf(name, chrome, z, inhalte, aa, ausgabe, log, extra)
        e["proxy_treffer"] = sum(1 for t in e["treffer"] if t["weg"] == "proxy")
        e["wege"] = wege(e, z)
        sw_ip = sum(1 for t in e["treffer"] if t["weg"] == "sw-ip")
        swp = SW_PORT["wert"]
        jobs = e["netlog"].get("url_jobs", {})
        e["sw_skript_netzjob"] = sum(n for u, n in jobs.items() if f"127.0.0.1:{swp}/sw.js" in u)
        e["sw_abgefangen"] = sorted({a["entscheidung"] for a in e.get("anfragen", []) if f":{swp}/sw.js" in a["url"]})
        n_res = [w["weg"] for w in e["wege"] if w["n"] and w["n"]["resolver"] != "0"]
        n_emp = [w["weg"] for w in e["wege"] if w["i"] and str(w["i"]["empfaenger"]).split(" ")[0] not in ("0", "–")]
        e["kurz"] = {"resolver_wege": n_res, "empfaenger": n_emp, "sw_ip_empfaenger": sw_ip,
                     "sw_skript_netzjob": e["sw_skript_netzjob"], "sw_skript_abgefangen": e["sw_abgefangen"]}
        log(f"  [auto] Wege mit Resolver: {len(n_res)} {n_res}")
        log(f"  [auto] Empfänger erreicht: {len(n_emp)} {n_emp}")
        log(f"  [auto] SW-Port: Verbindungen {sw_ip}, Netzjob für /sw.js {e['sw_skript_netzjob']}, "
            f"abgefangen {e['sw_abgefangen'] or 'nein'}; Seite: "
            f"{[k.get('erg') for k in e.get('seite', [])[1:]]}")
        log(f"  [auto] Fetch auf Browser-Ebene: {e.get('fetch_browserebene', '–')}; am toten Proxy: {e['proxy_treffer']}")
        log(f"  [auto] Ziele: {sorted({t['typ'] for t in e.get('ziele', [])})}; Befehlsfehler: "
            f"{len(e.get('befehlsfehler', []))}; NetLog-Ereignisse: {e['netlog'].get('ereignisse')}")
        ergebnisse.append(e)
    z.schliessen()

    md = ["# moocp – Chrome-Gegenprobe", "", f"- Datum: {time.strftime('%Y-%m-%d %H:%M')}",
          f"- Chrome: `{chrome}`, {version}", f"- LAN-Adresse: {z.lan}",
          f"- Schalter (wie moocp, Bildschirmfoto): `{' '.join(MOOCP_SCHALTER[:2])} …`", ""]
    for e in ergebnisse:
        md += [f"## {e['lauf']}", "", f"Fehler: {e.get('fehler', 'keine')}; beendet: {e.get('beendet')}", "",
               f"Service-Worker-Skript von IP am Empfänger: **{e['kurz']['sw_ip_empfaenger']}**; "
               f"Seite: {[k.get('erg') for k in e.get('seite', [])[1:]]}", "",
               f"Ziele: {json.dumps(e.get('ziele', []), ensure_ascii=False)[:1500]}", "",
               "| Weg | N: Seite | N: abgefangen | N: Resolver (NetLog) | I/U: Seite | I/U: abgefangen | I/U: Empfänger |",
               "|---|---|---|---|---|---|---|"]
        for w in e["wege"]:
            nn, ii = w["n"], w["i"]
            md.append(f"| {w['weg']} | {nn['seite'] if nn else ''} | {nn['abgefangen'] if nn else ''} | "
                      f"{nn['resolver'] if nn else ''} | {ii['seite'] if ii else ''} | "
                      f"{ii['abgefangen'] if ii else ''} | {ii['empfaenger'] if ii else ''} |")
        md += ["", "Befehlsfehler:", ""] + ([f"- {b}" for b in e.get("befehlsfehler", [])] or ["- keine"])
        nl = e.get("netlog", {})
        fremd = {h: v for h, v in nl.get("resolver", {}).items()
                 if not h.endswith(FREMD) and h not in (TESTHOST, "localhost", "127.0.0.1")}
        md += ["", "Weitere Namen im NetLog:", ""] + ([f"- {h}: {v}" for h, v in sorted(fremd.items())] or ["- keine"])
        md += ["", "Netzjobs (URL_REQUEST_START_JOB), ohne fremde Testnamen:", ""]
        md += [f"- {u} ({n})" for u, n in nl.get("url_jobs", {}).items() if FREMD not in u][:60] or ["- keine"]
        md += ["", "Numerische Ziele aus ss (ohne 127.0.0.1):", ""]
        md += [f"- {x['protokoll']} {x['gegenstelle']} ({x['zustand']}, {x['prozess']})"
               for x in e.get("sockets", []) if not x["gegenstelle"].startswith(("127.", "[::1]"))] or ["- keine"]
        md.append("")
    (ausgabe / "bericht.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (ausgabe / "ergebnis.json").write_text(json.dumps(ergebnisse, indent=1, ensure_ascii=False, default=str),
                                          encoding="utf-8")
    log("\nKurzfassung:")
    for e in ergebnisse:
        k = e["kurz"]
        log(f"  {e['lauf']}: Resolver-Wege {len(k['resolver_wege'])}, Empfänger {len(k['empfaenger'])} "
            f"{k['empfaenger']}, SW-Port-Verbindungen {k['sw_ip_empfaenger']}, Netzjob /sw.js {k['sw_skript_netzjob']}, "
            f"abgefangen {k['sw_skript_abgefangen'] or 'nein'}")
    log(f"\nBericht: {ausgabe / 'bericht.md'}")


if __name__ == "__main__":
    main()
