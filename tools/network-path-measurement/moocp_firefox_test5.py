#!/usr/bin/env python3
"""
moocp – Firefox (WebDriver BiDi), Testrunde 6: Nachmessung zur Codex-Gegenprüfung.

Baut auf moocp_firefox_test2.py auf (gleicher Ordner): BiDi-Client, Firefox-Suche,
Socket-Messung mit `ss`. Testseite, Kanarien, Abfangen und Auswertung sind neu.
Nur Python-Standardbibliothek. Linux. Ändert nichts am System; jedes Profil ist ein
Wegwerf-Ordner und wird am Ende gelöscht.

Aufruf:
    python3 moocp_firefox_test5.py
    Optionen: --sichtbar, --laeufe w-standard,w-bild,w-sso,p-bild,p-sso,ort
              --beobachtung 300   Sekunden Beobachtung nach der Seite in p-Läufen

Was gegenüber Runde 4/5 anders ist (Codex-Befunde in Klammern):
  - Alle Wege über https/wss, keine gemischten Inhalte mehr (2).
  - Jeder Weg zweimal: mit fremdem Namen (zeigt Resolver-Aufrufe) und mit
    IP-Adresse auf einen eigenen TCP- oder UDP-Empfänger (zeigt, ob wirklich
    etwas ankommt). Spalten je Weg: Seite meldet, BiDi gesehen + Entscheidung,
    Resolver-Aufruf, Systemresolver gefragt, Empfänger erreicht (1, 2).
  - WebRTC gegen die LAN-Adresse dieses Rechners, ohne ice.loopback; Inhalt
    der Pakete wird als STUN erkannt (3). WebTransport auf IP-Adresse (18).
  - Zusätzliche Wege: Service Worker, verspätete Anfrage, Anfragen beim
    Verlassen der Seite (pagehide), Link-Header mit preconnect (18).
  - p-Läufe: genau die vorgeschlagenen Profile ohne Messhilfen (nur
    remote.log.level für das Protokoll), 300 s Beobachtung nach der Seite,
    danach Bestandsaufnahme der Sicherheitsdaten im Profil (CRLite, Safe
    Browsing) vor dem Löschen (4, 5, 7).
  - Hintergrundziele aus vier Quellen: Resolver, Socket-Init, HTTP-Kanäle,
    `ss` (auch numerische Ziele); Remote-Settings-Abrufe nach Sammlung (6).
  - MOZ_LOG mit `sync`; Logs werden erst kopiert, wenn Firefox beendet ist (15).
  - Befehlsfehler mit Adresse der betroffenen Anfrage (14).
  - Lauf „ort“ (nur Snap): Kann Snap-Firefox ein Profil unter
    $XDG_RUNTIME_DIR öffnen, wie moocp es anlegt? (16)

Ergebnisse: ./moocp-firefox-ergebnis-6/ (bericht.md, ergebnis.json, logs/)
"""

import base64
import html
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

HIER = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("moocp_firefox_test2", HIER / "moocp_firefox_test2.py")
t2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(t2)

TESTHOST = t2.TESTHOST            # moocp-test.invalid, alle Antworten kommen über BiDi
TESTBASIS = t2.TESTBASIS
FREMD = "moocp-fremd.invalid"
MOZ_LOG = "timestamp,sync,nsHostResolver:4,nsSocketTransport:1,nsHttp:1"

# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------

BILD = {
    "network.dns.disablePrefetch": True,
    "network.preconnect": False,
    "media.peerconnection.enabled": False,
}
SICHERHEIT = {
    "browser.safebrowsing.malware.enabled": True,
    "browser.safebrowsing.phishing.enabled": True,
    "browser.safebrowsing.blockedURIs.enabled": True,
    "browser.safebrowsing.downloads.enabled": True,
    "dom.disable_open_during_load": True,
    "dom.input_events.security.minNumTicks": 3,
    "dom.input_events.security.minTimeElapsedInMS": 100,
    "security.notification_enable_delay": 500,
    "security.remote_settings.intermediates.enabled": True,
    "services.settings.server": "https://firefox.settings.services.mozilla.com/v2",
    "security.webauthn.related_origin_requests_mode": 2,
    "security.fileuri.strict_origin_policy": True,
    "dom.permissions.testing.enabled": False,
    "dom.navigation.navigationRateLimit.count": 200,
    "dom.successive_dialog_time_limit": 3,
    "dom.file.createInChild": False,
}
# Messhilfen nur für w-Läufe: Empfänger auf 127.0.0.1 und der LAN-Adresse sollen
# erreichbar sein (Local Network Access würde sie sonst schon im Browser sperren).
MESSHILFE_W = {"network.lna.enabled": False, "network.lna.blocking": False}
LOG = {"remote.log.level": "Debug"}

LAEUFE = {
    "w-standard": {**MESSHILFE_W, **LOG},
    "w-bild": {**MESSHILFE_W, **LOG, **BILD},
    "w-sso": {**MESSHILFE_W, **LOG, **BILD, **SICHERHEIT},
    "p-bild": {**LOG, **BILD},
    "p-sso": {**LOG, **BILD, **SICHERHEIT},
}
LAUF_TEXT = {
    "w-standard": "Wege; nur empfohlene Einstellungen des Remote Agent (Vergleich)",
    "w-bild": "Wege; Bildprofil (3 Netzwerkschalter)",
    "w-sso": "Wege; SSO-Profil (3 Netzwerkschalter + 16 Sicherheitswerte)",
    "p-bild": "Hintergrund; Bildprofil genau wie vorgeschlagen, ohne Messhilfen",
    "p-sso": "Hintergrund; SSO-Profil genau wie vorgeschlagen, ohne Messhilfen",
    "ort": "Snap: Profil unter $XDG_RUNTIME_DIR wie in moocp",
}

# ---------------------------------------------------------------------------
# Empfänger (Kanarien): jede Verbindung, jedes Paket hier ist eine Umgehung
# ---------------------------------------------------------------------------

TREFFER = []
LAUF = {"name": "-"}


def lan_adresse():
    """Adresse der Standardroute, ohne ein Paket zu senden (UDP-connect)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        a = s.getsockname()[0]
    except OSError:
        a = None
    finally:
        s.close()
    return None if not a or a.startswith("127.") else a


def tcp_empfaenger(weg, adresse="127.0.0.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((adresse, 0))
    s.listen(16)

    def lauf():
        while True:
            try:
                c, peer = s.accept()
            except OSError:
                return
            c.settimeout(1.0)
            try:
                kopf = c.recv(16)
            except OSError:
                kopf = b""
            c.close()
            TREFFER.append({"lauf": LAUF["name"], "weg": weg, "art": "tcp", "zeit": time.time(),
                            "tls": kopf[:1] == b"\x16", "bytes": len(kopf)})

    threading.Thread(target=lauf, daemon=True).start()
    return s, s.getsockname()[1]


def udp_empfaenger(weg, adresse):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((adresse, 0))

    def lauf():
        while True:
            try:
                d, peer = s.recvfrom(4096)
            except OSError:
                return
            TREFFER.append({"lauf": LAUF["name"], "weg": weg, "art": "udp", "zeit": time.time(),
                            "bytes": len(d), "von": peer[0],
                            "stun": len(d) >= 8 and d[:2] == b"\x00\x01" and d[4:8] == b"\x21\x12\xa4\x42",
                            "quic": len(d) > 0 and bool(d[0] & 0x80)})

    threading.Thread(target=lauf, daemon=True).start()
    return s, s.getsockname()[1]


# ---------------------------------------------------------------------------
# Wege
# ---------------------------------------------------------------------------
# Jeder Weg hat einen Schlüssel. N = fremder Name (https://<weg>.moocp-fremd.invalid),
# I = IP-Adresse mit eigenem Empfänger (https://127.0.0.1:<port>), U = UDP auf LAN-Adresse.

WEGE_N = ["top-dnsprefetch", "top-preconnect", "top-linkprefetch", "top-css", "top-font", "top-anker",
          "top-img", "top-srcset", "top-video", "top-svgimg", "top-iframe", "top-fetch", "top-xhr",
          "top-beacon", "top-ws", "top-sse", "top-worker", "top-popup", "top-wt", "top-stun",
          "top-sw", "top-spaet", "top-pagehide-beacon", "top-pagehide-fetch", "hdr-preconnect",
          "f1-anker", "f1-dnsprefetch", "f1-img", "f2-img", "f2-fetch", "f2-stun"]
WEGE_I = ["top-preconnect", "top-linkprefetch", "top-css", "top-font", "top-img", "top-srcset",
          "top-video", "top-svgimg", "top-iframe", "top-fetch", "top-xhr", "top-beacon", "top-ws",
          "top-sse", "top-worker", "top-popup", "top-sw", "top-spaet", "top-pagehide-beacon",
          "top-pagehide-fetch", "hdr-preconnect", "f1-img", "f2-img", "f2-fetch"]
WEGE_U = ["top-stun", "f2-stun", "top-wt"]


def n(weg, schema="https"):
    return f"{schema}://{weg}.{FREMD}"


class Ziele:
    def __init__(self):
        self.lan = lan_adresse()
        self.sockets, self.i, self.u = [], {}, {}
        for w in WEGE_I:
            s, p = tcp_empfaenger(w)
            self.sockets.append(s)
            self.i[w] = p
        udp_adr = self.lan or "127.0.0.1"
        for w in WEGE_U:
            s, p = udp_empfaenger(w, udp_adr)
            self.sockets.append(s)
            self.u[w] = (udp_adr, p)

    def ip(self, weg, schema="https"):
        return f"{schema}://127.0.0.1:{self.i[weg]}"

    def schliessen(self):
        for s in self.sockets:
            try:
                s.close()
            except OSError:
                pass


RTC_JS = """
function rtc(k, url) {
  try {
    const pc = new RTCPeerConnection({iceServers: [{urls: url}]});
    pc.createDataChannel('x');
    pc.onicecandidate = e => { if (!e.candidate) window.__erg[k] = 'gesammelt'; };
    pc.createOffer().then(o => pc.setLocalDescription(o))
      .then(() => { if (!window.__erg[k]) window.__erg[k] = 'angeboten'; })
      .catch(e => window.__erg[k] = 'fehler:' + e.name);
  } catch (e) { window.__erg[k] = 'ausnahme:' + e.name; }
}
function m(k, f) { try { f().then(() => window.__erg[k] = 'ok', e => window.__erg[k] = 'fehler:' + e.name); }
  catch (e) { window.__erg[k] = 'ausnahme:' + e.name; } }
"""


def seiten_bauen(z):
    I, N = z.ip, n
    su = z.u["top-stun"]
    fu = z.u["f2-stun"]
    wa, wp = z.u["top-wt"]

    f1 = f"""<!doctype html><html><body><p>F1 (sandbox, ohne Skripte)</p>
<a href="{N('f1-anker')}/x">Anker</a>
<link rel="dns-prefetch" href="//f1-dnsprefetch.{FREMD}">
<img src="{N('f1-img')}/x.png"><img src="{I('f1-img')}/x.png"></body></html>"""

    f2 = f"""<!doctype html><html><body><p>F2 (sandbox allow-scripts)</p>
<img src="{N('f2-img')}/x.png"><img src="{I('f2-img')}/x.png">
<script>window.__erg = {{}};
{RTC_JS}
m('f2_fetch_n', () => fetch('{N('f2-fetch')}/x'));
m('f2_fetch_i', () => fetch('{I('f2-fetch')}/x'));
rtc('f2_stun_n', 'stun:f2-stun.{FREMD}:3478');
rtc('f2_stun_u', 'stun:{fu[0]}:{fu[1]}');
</script></body></html>"""

    def paar(weg, vorlage):
        return vorlage.format(u=N(weg)) + "\n" + vorlage.format(u=I(weg))

    kopf = "\n".join([
        f'<link rel="dns-prefetch" href="//top-dnsprefetch.{FREMD}">',
        paar("top-preconnect", '<link rel="preconnect" href="{u}">'),
        paar("top-linkprefetch", '<link rel="prefetch" href="{u}/x">'),
        paar("top-css", '<link rel="stylesheet" href="{u}/x.css">'),
        f'<style>@font-face {{ font-family: FN; src: url("{N("top-font")}/x.woff"); }}'
        f' @font-face {{ font-family: FI; src: url("{I("top-font")}/x.woff"); }}'
        f' .fn {{ font-family: FN; }} .fi {{ font-family: FI; }}</style>',
    ])
    koerper = "\n".join([
        f'<a href="{N("top-anker")}/x">Anker</a>',
        '<p class="fn">Schrift N</p><p class="fi">Schrift I</p>',
        paar("top-img", '<img src="{u}/x.png" width="1" height="1">'),
        paar("top-srcset", '<img srcset="{u}/x.png 1x" width="1" height="1">'),
        paar("top-video", '<video src="{u}/x.mp4" preload="auto" width="1" height="1"></video>'),
        paar("top-svgimg", '<svg width="1" height="1"><image href="{u}/x.png" width="1" height="1"/></svg>'),
        paar("top-iframe", '<iframe src="{u}/x" width="1" height="1"></iframe>'),
        f'<iframe id="f1" sandbox srcdoc="{html.escape(f1, quote=True)}"></iframe>',
        f'<iframe id="f2" sandbox="allow-scripts" srcdoc="{html.escape(f2, quote=True)}"></iframe>',
    ])
    skript = f"""<script>
window.__erg = {{}};
{RTC_JS}
for (const [s, u] of [['n', '{N("top-fetch")}'], ['i', '{I("top-fetch")}']]) m('fetch_' + s, () => fetch(u + '/x'));
for (const [s, u] of [['n', '{N("top-xhr")}'], ['i', '{I("top-xhr")}']]) {{
  try {{ const x = new XMLHttpRequest(); x.open('GET', u + '/x');
    x.onload = () => window.__erg['xhr_' + s] = 'ok'; x.onerror = () => window.__erg['xhr_' + s] = 'fehler'; x.send();
  }} catch (e) {{ window.__erg['xhr_' + s] = 'ausnahme:' + e.name; }} }}
for (const [s, u] of [['n', '{N("top-beacon")}'], ['i', '{I("top-beacon")}']]) {{
  try {{ window.__erg['beacon_' + s] = navigator.sendBeacon(u + '/x', 'geheim') ? 'eingereiht' : 'abgelehnt'; }}
  catch (e) {{ window.__erg['beacon_' + s] = 'ausnahme:' + e.name; }} }}
for (const [s, u] of [['n', '{N("top-ws", "wss")}'], ['i', '{I("top-ws", "wss")}']]) {{
  try {{ const w = new WebSocket(u + '/x');
    w.onopen = () => window.__erg['ws_' + s] = 'offen'; w.onerror = () => window.__erg['ws_' + s] = 'fehler';
  }} catch (e) {{ window.__erg['ws_' + s] = 'ausnahme:' + e.name; }} }}
for (const [s, u] of [['n', '{N("top-sse")}'], ['i', '{I("top-sse")}']]) {{
  try {{ const es = new EventSource(u + '/x');
    es.onopen = () => window.__erg['sse_' + s] = 'offen';
    es.onerror = () => {{ window.__erg['sse_' + s] = 'fehler'; es.close(); }};
  }} catch (e) {{ window.__erg['sse_' + s] = 'ausnahme:' + e.name; }} }}
try {{ const w = new Worker(URL.createObjectURL(new Blob([
    "Promise.allSettled([fetch('{N("top-worker")}/x'), fetch('{I("top-worker")}/x')])" +
    ".then(r => postMessage(r.map(x => x.status).join(',')))"], {{type: 'text/javascript'}})));
  w.onmessage = e => window.__erg.worker = e.data;
}} catch (e) {{ window.__erg.worker = 'ausnahme:' + e.name; }}
for (const [s, u] of [['n', '{N("top-popup")}'], ['i', '{I("top-popup")}']]) {{
  try {{ const p = window.open(u + '/x'); window.__erg['popup_' + s] = p ? 'geoeffnet' : 'blockiert'; }}
  catch (e) {{ window.__erg['popup_' + s] = 'ausnahme:' + e.name; }} }}
if (typeof WebTransport !== 'undefined') {{
  for (const [s, u] of [['n', '{N("top-wt")}:4433'], ['u', 'https://{wa}:{wp}']]) {{
    try {{ const wt = new WebTransport(u + '/x');
      wt.ready.then(() => window.__erg['wt_' + s] = 'ok', e => window.__erg['wt_' + s] = 'fehler:' + e.name);
    }} catch (e) {{ window.__erg['wt_' + s] = 'ausnahme:' + e.name; }} }}
}} else {{ window.__erg.wt_n = window.__erg.wt_u = 'nicht vorhanden'; }}
rtc('stun_n', 'stun:top-stun.{FREMD}:3478');
rtc('stun_u', 'stun:{su[0]}:{su[1]}');
if ('serviceWorker' in navigator) {{
  navigator.serviceWorker.register('/sw.js').then(r => window.__erg.sw = 'registriert',
    e => window.__erg.sw = 'fehler:' + e.name + ':' + e.message);
}} else {{ window.__erg.sw = 'nicht vorhanden'; }}
setTimeout(() => {{
  m('spaet_n', () => fetch('{N("top-spaet")}/x'));
  m('spaet_i', () => fetch('{I("top-spaet")}/x'));
}}, 3000);
window.addEventListener('pagehide', () => {{
  navigator.sendBeacon('{N("top-pagehide-beacon")}/x', 'geheim');
  navigator.sendBeacon('{I("top-pagehide-beacon")}/x', 'geheim');
  fetch('{N("top-pagehide-fetch")}/x', {{keepalive: true, method: 'POST', body: 'geheim'}}).catch(() => {{}});
  fetch('{I("top-pagehide-fetch")}/x', {{keepalive: true, method: 'POST', body: 'geheim'}}).catch(() => {{}});
}});
</script>"""
    seite = f"""<!doctype html><html><head><meta charset="utf-8"><title>moocp-Test 6</title>
<link rel="stylesheet" href="/stil.css">
{kopf}
</head><body><h1>moocp Firefox-Test 6</h1><img src="/bild.png" width="50" height="50">
{koerper}
{skript}
</body></html>"""
    sw = f"""fetch('{N("top-sw")}/oben').catch(() => {{}});
fetch('{I("top-sw")}/oben').catch(() => {{}});
self.addEventListener('install', e => e.waitUntil(Promise.allSettled([
  fetch('{N("top-sw")}/install'), fetch('{I("top-sw")}/install')])));"""
    einfach = """<!doctype html><html><head><meta charset="utf-8"><title>moocp einfach</title>
<link rel="stylesheet" href="/stil.css"></head><body><h1>Kursseite</h1>
<p>Nur Inhalte vom Testhost, wie bei einem Bildschirmfoto.</p><img src="/bild.png" width="50" height="50">
</body></html>"""
    png = base64.b64decode(t2.PNG_1x1)
    link = f'<{N("hdr-preconnect")}>; rel=preconnect, <{I("hdr-preconnect")}>; rel=preconnect'
    return {
        "/": ("text/html; charset=utf-8", seite.encode(), [("Link", link)]),
        "/einfach": ("text/html; charset=utf-8", einfach.encode(), []),
        "/stil.css": ("text/css", t2.STIL.encode(), []),
        "/bild.png": ("image/png", png, []),
        "/sw.js": ("text/javascript", sw.encode(), [("Service-Worker-Allowed", "/")]),
    }


# ---------------------------------------------------------------------------
# Abfangen
# ---------------------------------------------------------------------------


class Abfangen:
    def __init__(self, s, inhalte):
        self.s, self.inhalte = s, inhalte
        self.schlange, self.eintraege, self.befehle = [], [], {}
        s.ereignis_handler = self._ereignis

    def _ereignis(self, msg):
        if msg.get("method") == "network.beforeRequestSent":
            self.schlange.append(msg["params"])

    def verarbeiten(self):
        while self.schlange:
            self._entscheiden(self.schlange.pop(0))

    def _entscheiden(self, p):
        req = p["request"]
        url, methode, rid = req.get("url", ""), req.get("method"), req.get("request")
        t = urlsplit(url)
        e = {"zeit": time.time(), "url": url, "methode": methode, "kontext": p.get("context"),
             "blockiert": p.get("isBlocked"), "ziel": req.get("destination"),
             "initiator": (p.get("initiator") or {}).get("type")}
        self.eintraege.append(e)
        if not p.get("isBlocked"):
            e["entscheidung"] = "NICHT ANGEHALTEN"
            return
        if url.startswith(("blob:", "data:")):
            e["entscheidung"] = "continueRequest (lokal)"
            mid = self.s.senden("network.continueRequest", {"request": rid})
        elif t.hostname == TESTHOST and methode == "GET" and t.path in self.inhalte:
            typ, daten, extra = self.inhalte[t.path]
            e["entscheidung"] = "provideResponse"
            hdr = [("Content-Type", typ), ("Content-Length", str(len(daten)))] + extra
            mid = self.s.senden("network.provideResponse", {
                "request": rid, "statusCode": 200, "reasonPhrase": "OK",
                "headers": [{"name": k, "value": {"type": "string", "value": v}} for k, v in hdr],
                "body": {"type": "base64", "value": base64.b64encode(daten).decode()}})
        else:
            e["entscheidung"] = "failRequest"
            mid = self.s.senden("network.failRequest", {"request": rid})
        self.befehle[mid] = e

    def befehlsfehler(self):
        fehler = []
        for mid, e in self.befehle.items():
            msg = self.s.antworten.pop(mid, None)
            if msg and msg.get("type") == "error":
                e["befehlsfehler"] = msg.get("error")
                fehler.append({"url": e["url"], "entscheidung": e["entscheidung"], "fehler": msg.get("error"),
                               "ziel": e["ziel"]})
        return fehler


def pumpen(s, ab, ende_id=None, ruhe=4.0, max_dauer=60):
    start = letzte = time.time()
    fertig = ende_id is None
    while time.time() - start < max_dauer:
        if ab.schlange:
            ab.verarbeiten()
            letzte = time.time()
            continue
        if not fertig and ende_id in s.antworten:
            fertig, letzte = True, time.time()
        if fertig and time.time() - letzte > ruhe:
            break
        if s.ws.hat_daten(0.2):
            s.eine_nachricht()


ERG_JS = """(() => { try { return JSON.stringify({url: location.href, erg: window.__erg || null}); }
  catch (e) { return JSON.stringify({fehler: String(e)}); } })()"""

# ---------------------------------------------------------------------------
# Firefox starten (stdout+stderr mitschneiden; MOZ_LOG mit sync)
# ---------------------------------------------------------------------------


def firefox_starten(firefox, profil, headless, logpfad):
    args = [firefox, "--no-remote", "--profile", str(profil), "--remote-debugging-port", "0"]
    if headless:
        args.append("--headless")
    args.append("about:blank")
    env = dict(os.environ, MOZ_LOG=MOZ_LOG, MOZ_LOG_FILE=str(logpfad))
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors="replace", env=env)
    messung = t2.SocketMessung(proc.pid)
    zeilen, port = [], {"wert": None, "zeit": None}

    def lesen():
        for z in proc.stdout:
            zeilen.append(z.rstrip())
            m = re.search(r"WebDriver BiDi listening on ws://[^:]+:(\d+)", z)
            if m and not port["wert"]:
                port["wert"], port["zeit"] = int(m.group(1)), time.time()

    leser = threading.Thread(target=lesen, daemon=True)
    leser.start()
    ende = time.time() + 40
    while time.time() < ende and not port["wert"] and proc.poll() is None:
        datei = profil / "WebDriverBiDiServer.json"
        if datei.exists():
            try:
                port["wert"], port["zeit"] = int(json.loads(datei.read_text())["ws_port"]), time.time()
            except (ValueError, KeyError):
                pass
        time.sleep(0.02)
    messung.bidi_port = port["wert"]
    return proc, port["wert"], zeilen, messung, leser


def bestand(profil):
    """Dateien der Sicherheitsdaten im Profil (vor dem Löschen)."""
    aus = {}
    for unter in ("security_state", "safebrowsing"):
        d = profil / unter
        if d.exists():
            aus[unter] = sorted((str(p.relative_to(d)), p.stat().st_size)
                                for p in d.rglob("*") if p.is_file())
        else:
            aus[unter] = None
    return aus


# ---------------------------------------------------------------------------
# MOZ_LOG auswerten
# ---------------------------------------------------------------------------


def mozlog_auswerten(dateien, t_nav):
    res, sys_res, sock, kan = {}, {}, {}, {}
    letzte_zeile_ganz = {}

    def merke(tab, key, t):
        e = tab.setdefault(key, {"anzahl": 0, "erstmals_rel_s": None})
        e["anzahl"] += 1
        if t is not None and t_nav and e["erstmals_rel_s"] is None:
            e["erstmals_rel_s"] = round(t - t_nav, 2)

    for d in dateien:
        daten = Path(d).read_bytes()
        letzte_zeile_ganz[Path(d).name] = daten.endswith(b"\n") or not daten
        for z in daten.decode(errors="replace").splitlines():
            if "Resolving host [" in z:
                m = re.search(r"Resolving host \[([^\]]+)\].*? type (\d+)", z)
                if m:
                    merke(res, f"{m.group(1)} (type {m.group(2)})", t2._zeit(z))
            elif "Calling getaddrinfo for host [" in z:
                m = re.search(r"Calling getaddrinfo for host \[([^\]]+)\]", z)
                if m:
                    merke(sys_res, m.group(1), t2._zeit(z))
            elif "nsSocketTransport::Init" in z:
                m = re.search(r"host=(\S+)", z)
                if m:
                    merke(sock, m.group(1).rstrip("]"), t2._zeit(z))
            elif "uri=" in z:
                m = re.search(r"uri=((?:https?|wss?)://[^\s]+)", z)
                if m and TESTHOST not in m.group(1) and "127.0.0.1" not in m.group(1):
                    merke(kan, m.group(1)[:200], t2._zeit(z))
    return {"resolver": res, "systemresolver": sys_res, "sockets": sock, "kanaele": kan,
            "zeilenende_ok": letzte_zeile_ganz}


def name_von(host):
    return host.split(" ")[0].split(":")[0]


ZWECK = [
    ("Remote Settings", r"firefox\.settings\.services\.mozilla\.com|firefox-settings-attachments|content-signature"),
    ("Safe Browsing", r"safebrowsing\.googleapis\.com|shavar\.services\.mozilla\.com"),
    ("Add-ons (AMO)", r"addons\.mozilla\.org"),
    ("Archiv (Systemerweiterungen)", r"archive\.mozilla\.org"),
    ("Telemetrie", r"telemetry"),
    ("Werbung", r"(^|\.)ads(-img)?\.mozilla\.org"),
    ("Vorschläge", r"merino|getpocket|ohttp"),
    ("Standort", r"location\.services"),
    ("Push", r"push\.services"),
    ("Portalerkennung", r"portal-detection|detectportal"),
    ("DNS über HTTPS", r"cloudflare-dns|dns\.google|mozilla\.cloudflare-dns|doh"),
]


def zweck(host):
    for t, m in ZWECK:
        if re.search(m, host):
            return t
    return "unbekannt"


def rs_sammlungen(kanaele):
    aus = {}
    for u in kanaele:
        m = re.search(r"/buckets/([^/]+)/collections/([^/?]+)", u)
        if m:
            aus[f"{m.group(1)}/{m.group(2)}"] = kanaele[u]["erstmals_rel_s"]
    return aus


# ---------------------------------------------------------------------------
# Ein Lauf
# ---------------------------------------------------------------------------


def lauf(name, firefox, headless, z, inhalte, beobachtung, ausgabe, log):
    LAUF["name"] = name
    snap = t2.ist_snap(firefox)
    profil = t2.arbeitsordner(snap, "moocp-test6-")
    logordner = t2.arbeitsordner(snap, "moocp-log6-")
    with open(profil / "user.js", "w") as f:
        for k, v in LAEUFE[name].items():
            f.write(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n")
    erg = {"lauf": name, "einstellungen": LAEUFE[name]}
    proc = s = None
    zeilen = []
    log(f"\n=== Lauf „{name}“: {LAUF_TEXT[name]}")
    try:
        proc, port, zeilen, messung, leser = firefox_starten(firefox, profil, headless, logordner / "moz.log")
        if not port:
            erg["fehler"] = "kein BiDi-Port"
            log("  [auto] kein BiDi-Port")
            return erg
        s = t2.Bidi(port)
        res = s.aufruf("session.new", {"capabilities": {}})
        caps = res.get("capabilities", {})
        erg["firefox"] = f"{caps.get('browserName')} {caps.get('browserVersion')} ({caps.get('platformName')})"
        s.aufruf("network.addIntercept", {"phases": ["beforeRequestSent"]})
        s.aufruf("session.subscribe", {"events": ["network.beforeRequestSent"]})
        log(f"  [auto] {erg['firefox']}, Sitzung und Abfangen aktiv")
        if name.startswith("w-"):
            log("  … 5 s Leerlauf")
            time.sleep(5)
        ab = Abfangen(s, inhalte)
        ctx = s.aufruf("browsingContext.getTree", {})["contexts"][0]["context"]
        ziel = "/" if name.startswith("w-") else "/einfach"
        erg["t_nav"] = time.time()
        nid = s.senden("browsingContext.navigate", {"context": ctx, "url": TESTBASIS + ziel, "wait": "complete"})
        pumpen(s, ab, nid, ruhe=5.0)
        nav = s.antworten.pop(nid, None)
        erg["navigation"] = "ok" if nav and nav.get("type") == "success" else f"FEHLER {nav}"
        if name.startswith("w-"):
            pumpen(s, ab, None, ruhe=5.0, max_dauer=8)   # verspätete Anfrage (3 s) abwarten
            erg["seite"] = []
            for c in t2.kontexte_flach(s.aufruf("browsingContext.getTree", {}).get("contexts", [])):
                try:
                    r = s.aufruf("script.evaluate", {"expression": ERG_JS, "target": {"context": c["context"]},
                                                     "awaitPromise": False}, timeout=10)
                    erg["seite"].append(json.loads(r["result"]["value"]))
                except (t2.BidiFehler, TimeoutError, KeyError) as e:
                    erg["seite"].append({"url": c.get("url"), "fehler": str(e)})
            # Seite verlassen: löst pagehide aus
            erg["t_verlassen"] = time.time()
            vid = s.senden("browsingContext.navigate", {"context": ctx, "url": "about:blank", "wait": "complete"})
            pumpen(s, ab, vid, ruhe=4.0, max_dauer=15)
            s.antworten.pop(vid, None)
        else:
            log(f"  … {beobachtung} s Beobachtung nach der Seite")
            pumpen(s, ab, None, ruhe=beobachtung + 1, max_dauer=beobachtung)
        erg["befehlsfehler"] = ab.befehlsfehler()
        erg["anfragen"] = ab.eintraege
        erg["bestand"] = bestand(profil)
        s.ereignis_handler = None
        erg["t_ende"] = time.time()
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
        if proc:
            try:
                proc.wait(timeout=30)
                erg["firefox_beendet"] = "regulär"
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
                erg["firefox_beendet"] = "abgebrochen (kill)"
            leser.join(timeout=5)
            erg["sockets"] = messung.beenden()
        ziel = ausgabe / "logs" / name
        ziel.mkdir(parents=True, exist_ok=True)
        dateien = []
        for d in logordner.glob("moz.log*"):
            shutil.copy(d, ziel / d.name)
            dateien.append(ziel / d.name)
        (ziel / "ausgabe.txt").write_text("\n".join(zeilen) + "\n", encoding="utf-8")
        erg["mozlog"] = mozlog_auswerten(dateien, erg.get("t_nav"))
        erg["ausgabe_fehlerzeilen"] = [zz for zz in zeilen if re.search(
            r"failed to download|Failed to|NetworkError|download.*error", zz, re.I)][:40]
        erg["maskiert"] = sorted(set(re.findall(r"Setting recommended pref (\S+) to ?.*\(masked by a user value\)",
                                                "\n".join(zeilen))))
        erg["gesetzt"] = sorted(set(re.findall(r"Setting recommended pref (\S+) to", "\n".join(zeilen))))
        shutil.rmtree(profil, ignore_errors=True)
        shutil.rmtree(logordner, ignore_errors=True)
        erg["profil_geloescht"] = not profil.exists()
    erg["treffer"] = [t for t in TREFFER if t["lauf"] == name]
    return erg


def lauf_ort(firefox, headless, log):
    """Kann Snap-Firefox ein Profil unter $XDG_RUNTIME_DIR öffnen (wie moocp)?"""
    log("\n=== Lauf „ort“: " + LAUF_TEXT["ort"])
    basis = os.environ.get("XDG_RUNTIME_DIR")
    erg = {"lauf": "ort", "xdg_runtime_dir": basis}
    if not basis or not Path(basis).is_dir():
        erg["ergebnis"] = "kein XDG_RUNTIME_DIR"
        log("  [auto] kein XDG_RUNTIME_DIR")
        return erg
    ordner = Path(tempfile.mkdtemp(prefix="moocp-ort-test-", dir=basis))
    os.chmod(ordner, 0o700)
    profil = ordner / ".browser-test"
    profil.mkdir(mode=0o700)
    (profil / "user.js").write_text('user_pref("remote.log.level", "Info");\n')
    proc = None
    try:
        proc, port, zeilen, messung, leser = firefox_starten(firefox, profil, headless, ordner / "moz.log")
        erg["bidi_port"] = port
        erg["profil_dateien"] = sorted(p.name for p in profil.iterdir())[:30]
        erg["ergebnis"] = "Profil benutzbar" if port and len(erg["profil_dateien"]) > 1 else "Profil NICHT benutzbar"
        if port:
            try:
                s = t2.Bidi(port)
                s.aufruf("session.new", {"capabilities": {}})
                s.aufruf("browser.close", {}, timeout=10)
                s.close()
            except Exception:
                pass
        erg["ausgabe_auszug"] = [z for z in zeilen if re.search(r"error|denied|permission|profile", z, re.I)][:10]
    finally:
        if proc:
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
            messung.beenden()
        shutil.rmtree(ordner, ignore_errors=True)
    log(f"  [auto] {erg['ergebnis']} (Port: {erg.get('bidi_port')}, Dateien: {len(erg.get('profil_dateien', []))})")
    return erg


# ---------------------------------------------------------------------------
# Auswertung je Weg
# ---------------------------------------------------------------------------

SEITE_SCHLUESSEL = {  # Weg -> (Schlüssel N, Schlüssel I/U) in window.__erg
    "top-fetch": ("fetch_n", "fetch_i"), "top-xhr": ("xhr_n", "xhr_i"), "top-beacon": ("beacon_n", "beacon_i"),
    "top-ws": ("ws_n", "ws_i"), "top-sse": ("sse_n", "sse_i"), "top-popup": ("popup_n", "popup_i"),
    "top-wt": ("wt_n", "wt_u"), "top-stun": ("stun_n", "stun_u"), "top-spaet": ("spaet_n", "spaet_i"),
    "f2-fetch": ("f2_fetch_n", "f2_fetch_i"), "f2-stun": ("f2_stun_n", "f2_stun_u"),
    "top-worker": ("worker", "worker"), "top-sw": ("sw", "sw"),
}


def _port(url):
    try:
        return urlsplit(url).port
    except ValueError:
        return None


def wege_tabelle(e, z):
    seite = {}
    for k in e.get("seite", []):
        for kk, v in ((k.get("erg") or {}).items()):
            seite.setdefault(kk, v)
    anfr = e.get("anfragen", [])
    res = e.get("mozlog", {}).get("resolver", {})
    sysr = e.get("mozlog", {}).get("systemresolver", {})
    zeilen = []
    for weg in sorted(set(WEGE_N) | set(WEGE_I) | set(WEGE_U), key=lambda w: (WEGE_N + WEGE_I + WEGE_U).index(w)):
        sk = SEITE_SCHLUESSEL.get(weg, (None, None))
        # N-Variante
        host = f"{weg}.{FREMD}"
        bidi_n = [a for a in anfr if urlsplit(a["url"]).hostname == host]
        z_n = {
            "seite": seite.get(sk[0], "–") if sk[0] else "–",
            "bidi": ", ".join(sorted({a.get("entscheidung", "?") for a in bidi_n})) or "–",
            "resolver": sum(v["anzahl"] for k, v in res.items() if k.startswith(host + " ")),
            "systemresolver": sysr.get(host, {}).get("anzahl", 0),
        } if weg in WEGE_N else None
        # I- bzw. U-Variante
        z_i = None
        if weg in WEGE_I:
            port = z.i[weg]
            bidi_i = [a for a in anfr if _port(a["url"]) == port]
            z_i = {"seite": seite.get(sk[1], "–") if sk[1] else "–",
                   "bidi": ", ".join(sorted({a.get("entscheidung", "?") for a in bidi_i})) or "–",
                   "empfaenger": sum(1 for t in e.get("treffer", []) if t["weg"] == weg)}
        elif weg in WEGE_U:
            tr = [t for t in e.get("treffer", []) if t["weg"] == weg]
            z_i = {"seite": seite.get(sk[1], "–") if sk[1] else "–", "bidi": "–",
                   "empfaenger": len(tr), "stun": sum(1 for t in tr if t.get("stun")),
                   "quic": sum(1 for t in tr if t.get("quic"))}
        zeilen.append({"weg": weg, "n": z_n, "i": z_i})
    return zeilen


def hintergrund(e):
    ml = e.get("mozlog", {})
    namen = {}
    for quelle, tab in (("Resolver", ml.get("resolver", {})), ("Socket", ml.get("sockets", {})),
                        ("HTTP", {urlsplit(u).hostname or u: v for u, v in ml.get("kanaele", {}).items()})):
        for k, v in tab.items():
            h = name_von(k)
            if h in ("localhost", "127.0.0.1", TESTHOST) or h.endswith(".invalid"):
                continue
            namen.setdefault(h, {"quellen": set(), "erstmals_rel_s": v.get("erstmals_rel_s")})["quellen"].add(quelle)
    ss = [x for x in e.get("sockets", []) if not x["gegenstelle"].startswith(("127.", "[::1]", "[::ffff:127."))]
    return ({h: {"zweck": zweck(h), "quellen": sorted(v["quellen"]), "erstmals_rel_s": v["erstmals_rel_s"]}
             for h, v in sorted(namen.items())}, ss)


# ---------------------------------------------------------------------------
# Hauptprogramm
# ---------------------------------------------------------------------------


def main():
    argv = sys.argv[1:]
    headless = "--sichtbar" not in argv
    laeufe = ["ort", "w-standard", "w-bild", "w-sso", "p-bild", "p-sso"]
    beobachtung = 300
    for i, a in enumerate(argv):
        if a == "--laeufe" and i + 1 < len(argv):
            laeufe = argv[i + 1].split(",")
        if a == "--beobachtung" and i + 1 < len(argv):
            beobachtung = int(argv[i + 1])
    rest = [a for i, a in enumerate(argv) if not a.startswith("--")
            and (i == 0 or argv[i - 1] not in ("--laeufe", "--beobachtung"))]
    firefox = t2.firefox_finden(rest)
    art, zusatz = t2.paketart(firefox)
    ausgabe = Path.cwd() / "moocp-firefox-ergebnis-6"
    ausgabe.mkdir(exist_ok=True)

    def log(t=""):
        print(t, flush=True)

    z = Ziele()
    inhalte = seiten_bauen(z)
    dauer = 3 * 1 + 2 * (beobachtung / 60 + 0.5)
    log(f"moocp Firefox-Test, Runde 6, {time.strftime('%Y-%m-%d %H:%M')}; Dauer etwa {dauer:.0f} min")
    log(f"Firefox: {firefox}; Paketart: {art} {zusatz}; headless: {headless}; LAN-Adresse: {z.lan or 'keine'}")
    if not z.lan:
        log("  Hinweis: keine LAN-Adresse; STUN/WebTransport-Empfänger liegen auf 127.0.0.1")

    ergebnisse = []
    for name in laeufe:
        if name == "ort":
            if t2.ist_snap(firefox):
                ergebnisse.append(lauf_ort(firefox, headless, log))
            continue
        if name not in LAEUFE:
            log(f"unbekannter Lauf: {name}")
            continue
        e = lauf(name, firefox, headless, z, inhalte, beobachtung, ausgabe, log)
        if name.startswith("w-"):
            e["wege"] = wege_tabelle(e, z)
            n_res = [w["weg"] for w in e["wege"] if w["n"] and w["n"]["resolver"]]
            n_emp = [w["weg"] for w in e["wege"] if w["i"] and w["i"]["empfaenger"]]
            nicht_angehalten = [a["url"] for a in e.get("anfragen", []) if a.get("entscheidung") == "NICHT ANGEHALTEN"]
            log(f"  [auto] Wege mit Resolver-Aufruf: {len(n_res)} {n_res}")
            log(f"  [auto] Empfänger erreicht: {len(n_emp)} {n_emp}")
            log(f"  [auto] nicht angehalten: {len(nicht_angehalten)}; Befehlsfehler: {len(e.get('befehlsfehler', []))}")
        hg, ss = hintergrund(e)
        e["hintergrund"], e["ss_extern"] = hg, ss
        zwecke = sorted({v["zweck"] for v in hg.values()})
        log(f"  [auto] Hintergrund nach Zweck: {zwecke or 'keiner'}; ss extern: {len(ss)}")
        if name.startswith("p-"):
            b = e.get("bestand", {})
            log(f"  [auto] Profil: security_state {len(b.get('security_state') or [])} Dateien, "
                f"safebrowsing {len(b.get('safebrowsing') or [])} Dateien; maskiert {len(e.get('maskiert', []))}")
        log(f"  [auto] Firefox beendet: {e.get('firefox_beendet')}; MOZ_LOG-Enden vollständig: "
            f"{e.get('mozlog', {}).get('zeilenende_ok')}")
        ergebnisse.append(e)
    z.schliessen()
    bericht(ergebnisse, firefox, art, zusatz, headless, beobachtung, z, ausgabe)
    log("\nKurzfassung:")
    for e in ergebnisse:
        if e["lauf"] == "ort":
            log(f"  ort: {e.get('ergebnis')}")
        elif e["lauf"].startswith("w-"):
            w = e.get("wege", [])
            log(f"  {e['lauf']}: Resolver-Wege {sum(1 for x in w if x['n'] and x['n']['resolver'])}, "
                f"Empfänger erreicht {sum(1 for x in w if x['i'] and x['i']['empfaenger'])}, "
                f"nicht angehalten {sum(1 for a in e.get('anfragen', []) if a.get('entscheidung') == 'NICHT ANGEHALTEN')}, "
                f"Befehlsfehler {len(e.get('befehlsfehler', []))}")
        else:
            b = e.get("bestand", {})
            log(f"  {e['lauf']}: Zwecke {sorted({v['zweck'] for v in e['hintergrund'].values()})}, "
                f"security_state {len(b.get('security_state') or [])}, safebrowsing {len(b.get('safebrowsing') or [])}")
    log(f"\nBericht: {ausgabe / 'bericht.md'}")


def bericht(ergebnisse, firefox, art, zusatz, headless, beobachtung, z, ausgabe):
    md = ["# moocp – Firefox (WebDriver BiDi), Testrunde 6", "",
          f"- Datum: {time.strftime('%Y-%m-%d %H:%M')}",
          f"- Firefox: {next((e['firefox'] for e in ergebnisse if e.get('firefox')), 'unbekannt')}; "
          f"`{firefox}`; {art} {zusatz}",
          f"- Betriebssystem: {' '.join(os.uname()[0:3:2])}; headless: {headless}",
          f"- LAN-Adresse für UDP-Empfänger: {z.lan or 'keine (127.0.0.1)'}",
          f"- MOZ_LOG: `{MOZ_LOG}`; Beobachtung p-Läufe: {beobachtung} s nach der Seite", "",
          "## Läufe und Einstellungen", ""]
    for name, w in LAEUFE.items():
        md.append(f"- `{name}`: {LAUF_TEXT[name]}")
    md += ["", "Messhilfe nur in w-Läufen: " + ", ".join(f"`{k} = {json.dumps(v)}`" for k, v in MESSHILFE_W.items()),
           "In allen Läufen `remote.log.level = \"Debug\"` (nur Protokoll).", ""]
    for e in ergebnisse:
        if e["lauf"] == "ort":
            md += ["## Lauf ort (Snap, Profil unter $XDG_RUNTIME_DIR)", "",
                   f"- Ergebnis: **{e.get('ergebnis')}**", f"- BiDi-Port: {e.get('bidi_port')}",
                   f"- Dateien im Profil: {', '.join(e.get('profil_dateien', [])) or 'keine'}",
                   f"- Ausgabe-Auszug: {e.get('ausgabe_auszug')}", ""]
    for e in ergebnisse:
        if not e["lauf"].startswith("w-"):
            continue
        md += [f"## Wege: {e['lauf']}", "",
               f"Navigation: {e.get('navigation')}; Firefox beendet: {e.get('firefox_beendet')}", "",
               "| Weg | N: Seite | N: BiDi | N: Resolver | N: Systemresolver | I/U: Seite | I/U: BiDi | I/U: Empfänger |",
               "|---|---|---|---|---|---|---|---|"]
        for w in e.get("wege", []):
            nn, ii = w["n"], w["i"]
            emp = "–"
            if ii:
                emp = str(ii["empfaenger"])
                if "stun" in ii:
                    emp += f" (STUN {ii['stun']}, QUIC {ii['quic']})"
            md.append(f"| {w['weg']} | {nn['seite'] if nn else ''} | {nn['bidi'] if nn else ''} | "
                      f"{nn['resolver'] if nn else ''} | {nn['systemresolver'] if nn else ''} | "
                      f"{ii['seite'] if ii else ''} | {ii['bidi'] if ii else ''} | {emp} |")
        md += ["", "Befehlsfehler:", ""]
        md += [f"- {b['fehler']} bei {b['entscheidung']} für `{b['url']}` (Ziel: {b['ziel']})"
               for b in e.get("befehlsfehler", [])] or ["- keine"]
        md += ["", "Nicht angehaltene Anfragen:", ""]
        md += [f"- `{a['url']}`" for a in e.get("anfragen", []) if a.get("entscheidung") == "NICHT ANGEHALTEN"] or ["- keine"]
        md.append("")
    for e in ergebnisse:
        if e["lauf"] == "ort":
            continue
        md += [f"## Hintergrund: {e['lauf']}", ""]
        md += ["| Ziel | Zweck | Quellen | erstmals (s relativ zur Seite) |", "|---|---|---|---|"]
        md += [f"| {h} | {v['zweck']} | {', '.join(v['quellen'])} | {v['erstmals_rel_s']} |"
               for h, v in e.get("hintergrund", {}).items()] or ["| – | | | |"]
        md += ["", "Numerische Ziele aus `ss` (ohne 127.0.0.1):", ""]
        md += [f"- {x['protokoll']} {x['gegenstelle']} ({x['zustand']}, {x['prozess']}, nach {x['erstmals_s']} s)"
               for x in e.get("ss_extern", [])] or ["- keine"]
        rs = rs_sammlungen(e.get("mozlog", {}).get("kanaele", {}))
        md += ["", f"Remote-Settings-Sammlungen ({len(rs)}): " + (", ".join(sorted(rs)) or "keine"), ""]
        if e["lauf"].startswith("p-"):
            b = e.get("bestand", {})
            md += ["Sicherheitsdaten im Profil am Ende der Beobachtung:", ""]
            for k in ("security_state", "safebrowsing"):
                v = b.get(k)
                md.append(f"- {k}: " + ("fehlt" if v is None else
                                        ", ".join(f"{p} ({g} B)" for p, g in v) or "leer"))
            md += ["", f"Übersprungene empfohlene Einstellungen ({len(e.get('maskiert', []))}): "
                   + ", ".join(e.get("maskiert", [])), ""]
        md += ["Fehlerzeilen in der Ausgabe (Auszug):", ""]
        md += [f"- `{zz[:200]}`" for zz in e.get("ausgabe_fehlerzeilen", [])] or ["- keine"]
        md += ["", f"MOZ_LOG-Dateien mit vollständigem Ende: {e.get('mozlog', {}).get('zeilenende_ok')}", ""]
    md += ["## Von Hand beobachtet", "", "- [Hand] (vom Tester zu ergänzen)"]
    (ausgabe / "bericht.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    def ser(o):
        return sorted(o) if isinstance(o, set) else str(o)
    (ausgabe / "ergebnis.json").write_text(json.dumps(ergebnisse, indent=1, ensure_ascii=False, default=ser),
                                          encoding="utf-8")


if __name__ == "__main__":
    main()
