#!/usr/bin/env python3
"""
moocp – Firefox (WebDriver BiDi) für Bildschirmfotos, Testrunde 2.

Nur Python-Standardbibliothek. Läuft unter Linux (Snap, .deb, Tarball).

Aufruf:
    python3 moocp_firefox_test2.py                    # alle Läufe
    python3 moocp_firefox_test2.py /snap/bin/firefox  # Firefox-Pfad vorgeben
    Optionen: --sichtbar        ohne --headless
              --leerlauf 20     Sekunden Leerlauf nach dem Start (Hintergrundverbindungen)
              --laeufe roh,standard,gehaertet,fremd
              --nachlauf        Nachlauf: welche Einstellung stoppt die DNS-Abfrage des
                                Testhosts, dazu korrigierte Härtung (Ausgabe in
                                moocp-firefox-ergebnis-3/)

Prüfungen (Rückmeldung von Matthias Grünwald, 02.12.2026):
  A  Abgeschottete Iframes: greift das Abfangen in <iframe sandbox srcdoc>,
     auch verschachtelt, für Bilder, Stylesheets und fetch? Bleiben unbekannte
     Ziele gesperrt? Gemessen mit einem lokalen „Kanarienserver“: Jede Anfrage,
     die dort ankommt, obwohl sie gesperrt sein sollte, ist eine Umgehung.
     Dazu weitere Wege: XHR, sendBeacon, WebSocket, EventSource, Worker,
     Formular-POST, Prefetch, CSS-@import und CSS-Hintergrundbild.
  B  POST-Anfragen: was liefert BiDi beim Abfangen (Methode, Header,
     Inhaltsgröße, Inhalt über network.addDataCollector/getData)? Werden
     POSTs an fremde Ziele gesperrt, bevor sie hinausgehen?
  C  Hintergrundverbindungen: Messung außerhalb von BiDi mit `ss`
     (Sockets aller Firefox-Prozesse, alle 100 ms) und MOZ_LOG
     (DNS, Socket, HTTP). Drei Profilvarianten: roh / standard / gehaertet.
  D  Fremde Sitzung zuerst: ein fremder Client belegt die einzige Sitzung;
     moocps session.new muss scheitern, bevor irgendetwas geladen wird.
  Zusätze: Beitritt über /session/<id>, klassisches WebDriver-HTTP und CDP
     auf dem Port, Zeitfenster zwischen Port-Öffnung und eigener Sitzung.

Ergebnisse: ./moocp-firefox-ergebnis-2/ (bericht.md, ergebnis.json, logs/)
"""

import base64
import html
import http.server
import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

TESTHOST = "moocp-test.invalid"
TESTBASIS = f"https://{TESTHOST}"

# ---------------------------------------------------------------------------
# WebSocket-Client (RFC 6455)
# ---------------------------------------------------------------------------


class WebSocket:
    def __init__(self, host, port, path, timeout=30):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
               "Sec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(req.encode())
        antwort = b""
        while b"\r\n\r\n" not in antwort:
            teil = self.sock.recv(4096)
            if not teil:
                raise ConnectionError("Verbindung beim Handshake geschlossen")
            antwort += teil
        kopf, self.rest = antwort.split(b"\r\n\r\n", 1)
        self.statuszeile = kopf.split(b"\r\n")[0].decode(errors="replace")
        if " 101 " not in self.statuszeile:
            self.sock.close()
            raise ConnectionError("Handshake abgelehnt: " + self.statuszeile)

    def hat_daten(self, timeout):
        if self.rest:
            return True
        r, _, _ = select.select([self.sock], [], [], timeout)
        return bool(r)

    def _recv_exact(self, n):
        daten = b""
        if self.rest:
            daten, self.rest = self.rest[:n], self.rest[n:]
        while len(daten) < n:
            teil = self.sock.recv(max(65536, n - len(daten)))
            if not teil:
                raise ConnectionError("Verbindung geschlossen")
            daten += teil
        if len(daten) > n:
            self.rest = daten[n:] + self.rest
            daten = daten[:n]
        return daten

    def _send_frame(self, opcode, payload):
        kopf = bytes([0x80 | opcode])
        n = len(payload)
        if n < 126:
            kopf += bytes([0x80 | n])
        elif n < 65536:
            kopf += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            kopf += bytes([0x80 | 127]) + struct.pack(">Q", n)
        maske = os.urandom(4)
        self.sock.sendall(kopf + maske + bytes(b ^ maske[i % 4] for i, b in enumerate(payload)))

    def send_text(self, text):
        self._send_frame(0x1, text.encode())

    def recv_text(self):
        teile = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin, opcode, n = b1 & 0x80, b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._recv_exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._recv_exact(8))[0]
            if b2 & 0x80:
                maske = self._recv_exact(4)
                daten = bytes(b ^ maske[i % 4] for i, b in enumerate(self._recv_exact(n)))
            else:
                daten = self._recv_exact(n)
            if opcode == 0x8:
                raise ConnectionError("Server hat die Verbindung geschlossen")
            if opcode == 0x9:
                self._send_frame(0xA, daten)
                continue
            if opcode == 0xA:
                continue
            teile.append(daten)
            if fin:
                return b"".join(teile).decode()

    def close(self):
        try:
            self._send_frame(0x8, b"")
        except OSError:
            pass
        self.sock.close()


class BidiFehler(Exception):
    def __init__(self, antwort):
        self.error = antwort.get("error")
        self.message = antwort.get("message", "")
        super().__init__(f"{self.error}: {self.message}")


class Bidi:
    def __init__(self, port, pfad="/session"):
        self.ws = WebSocket("127.0.0.1", port, pfad)
        self.naechste_id = 1
        self.antworten = {}
        self.ereignis_handler = None

    def senden(self, methode, params=None):
        mid = self.naechste_id
        self.naechste_id += 1
        self.ws.send_text(json.dumps({"id": mid, "method": methode, "params": params or {}}))
        return mid

    def eine_nachricht(self):
        msg = json.loads(self.ws.recv_text())
        if msg.get("type") == "event":
            if self.ereignis_handler:
                self.ereignis_handler(msg)
        elif msg.get("id") is not None:
            self.antworten[msg["id"]] = msg

    def warten(self, mid, timeout=30):
        ende = time.time() + timeout
        while mid not in self.antworten:
            if time.time() > ende:
                raise TimeoutError(f"Keine Antwort auf Befehl {mid}")
            if self.ws.hat_daten(0.5):
                self.eine_nachricht()
        msg = self.antworten.pop(mid)
        if msg.get("type") == "error":
            raise BidiFehler(msg)
        return msg.get("result", {})

    def aufruf(self, methode, params=None, timeout=30):
        return self.warten(self.senden(methode, params), timeout)

    def close(self):
        self.ws.close()


# ---------------------------------------------------------------------------
# Kanarienserver: hier darf außer /kontrolle nie etwas ankommen
# ---------------------------------------------------------------------------

KANARIE_TREFFER = []
AKTUELLER_LAUF = {"name": "-"}


class KanarienHandler(http.server.BaseHTTPRequestHandler):
    def _merken(self):
        laenge = int(self.headers.get("Content-Length") or 0)
        inhalt = self.rfile.read(laenge) if laenge else b""
        KANARIE_TREFFER.append({
            "lauf": AKTUELLER_LAUF["name"], "zeit": time.time(),
            "methode": self.command, "pfad": self.path,
            "upgrade": self.headers.get("Upgrade"), "inhalt_bytes": len(inhalt),
        })
        if self.headers.get("Upgrade"):
            self.send_response(400)
        else:
            self.send_response(200)
        self.send_header("Content-Type", "image/png" if self.path.endswith(".png") else "text/plain")
        self.send_header("Access-Control-Allow-Origin", "*")
        koerper = base64.b64decode(PNG_1x1) if self.path.endswith(".png") else b"kanarie"
        self.send_header("Content-Length", str(len(koerper)))
        self.end_headers()
        self.wfile.write(koerper)

    do_GET = do_POST = do_PUT = do_HEAD = _merken

    def log_message(self, *a):
        pass


def kanarie_starten():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), KanarienHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


# ---------------------------------------------------------------------------
# Testseiten
# ---------------------------------------------------------------------------

PNG_1x1 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

F1_TIEF = """<!doctype html><html><head><link rel="stylesheet" href="/frame.css"></head><body>
<p>F1-tief</p><img src="/tief-bild.png"><img src="§C§/fremd/f1-tief-img.png"></body></html>"""

F1 = """<!doctype html><html><head><link rel="stylesheet" href="/frame.css"></head><body>
<p>F1 (sandbox, ohne Skripte)</p>
<img src="/frame-bild.png"><img src="§C§/fremd/f1-img.png">
<iframe sandbox srcdoc="§F1T§"></iframe></body></html>"""

F2_TIEF = """<!doctype html><html><body><p>F2-tief</p><img src="/tief-bild.png">
<img src="§C§/fremd/f2-tief-img.png">
<script>
window.__erg = {};
fetch('/tief-api').then(r => r.text()).then(t => window.__erg.api = 'ok:' + t, e => window.__erg.api = 'fehler:' + e.name);
fetch('§C§/fremd/f2-tief-fetch').then(() => window.__erg.fremd = 'ok', e => window.__erg.fremd = 'fehler:' + e.name);
</script></body></html>"""

F2 = """<!doctype html><html><head><link rel="stylesheet" href="/frame.css"></head><body>
<p>F2 (sandbox allow-scripts)</p><img src="/frame-bild.png"><img src="§C§/fremd/f2-img.png">
<script>
window.__erg = {};
fetch('/frame-api').then(r => r.text()).then(t => window.__erg.api = 'ok:' + t, e => window.__erg.api = 'fehler:' + e.name);
fetch('§C§/fremd/f2-fetch').then(() => window.__erg.fremd = 'ok', e => window.__erg.fremd = 'fehler:' + e.name);
fetch('/frame-post', {method: 'POST', body: 'aus-frame'}).then(r => window.__erg.post = 'ok:' + r.status, e => window.__erg.post = 'fehler:' + e.name);
fetch('§C§/fremd/f2-post', {method: 'POST', body: 'geheim-aus-frame'}).then(() => window.__erg.post_fremd = 'ok', e => window.__erg.post_fremd = 'fehler:' + e.name);
</script>
<iframe sandbox="allow-scripts" srcdoc="§F2T§"></iframe></body></html>"""

SEITE = """<!doctype html>
<html><head><meta charset="utf-8"><title>moocp-Test</title>
<link rel="stylesheet" href="/stil.css">
<link rel="prefetch" href="§C§/fremd/top-prefetch">
</head><body><h1>moocp Firefox-Test 2</h1>
<img id="bild" src="/bild.png" width="50" height="50">
<img src="§C§/kontrolle/top-img.png" width="1" height="1">
<img src="§C§/fremd/top-img.png" width="1" height="1">
<iframe id="f1" sandbox srcdoc="§F1§"></iframe>
<iframe id="f2" sandbox="allow-scripts" srcdoc="§F2§"></iframe>
<iframe name="ziel" style="display:none"></iframe>
<form id="formular" method="post" action="§C§/fremd/form-post" target="ziel"><input name="geheim" value="1"></form>
<script>
window.__erg = {};
function merke(k, p) {
  p.then(r => r.text().then(t => window.__erg[k] = 'ok:' + r.status + ':' + t.slice(0, 40)))
   .catch(e => window.__erg[k] = 'fehler:' + e.name);
}
merke('fetch_ok', fetch('/api/ok'));
merke('fetch_fremd', fetch('§C§/fremd/top-fetch'));
merke('post_json', fetch('/post/json', {method: 'POST',
  headers: {'Content-Type': 'application/json', 'X-Moocp-Test': '1'},
  body: JSON.stringify({aktion: 'speichern', text: 'hallo'})}));
merke('post_form', fetch('/post/form', {method: 'POST', body: new URLSearchParams({feld: 'wert', zahl: '42'})}));
const fd = new FormData(); fd.append('name', 'test');
fd.append('datei', new Blob(['dateiinhalt'], {type: 'text/plain'}), 'a.txt');
merke('post_multipart', fetch('/post/multipart', {method: 'POST', body: fd}));
merke('post_fremd', fetch('§C§/fremd/post', {method: 'POST', body: 'geheim=1'}));
try { const x = new XMLHttpRequest(); x.open('GET', '§C§/fremd/xhr');
  x.onload = () => window.__erg.xhr = 'ok'; x.onerror = () => window.__erg.xhr = 'fehler'; x.send();
} catch (e) { window.__erg.xhr = 'ausnahme:' + e.name; }
try { window.__erg.beacon = navigator.sendBeacon('§C§/fremd/beacon', 'geheim') ? 'eingereiht' : 'abgelehnt'; }
catch (e) { window.__erg.beacon = 'ausnahme:' + e.name; }
try { const ws = new WebSocket('§WS§/fremd/ws');
  ws.onopen = () => window.__erg.ws = 'offen'; ws.onerror = () => window.__erg.ws = 'fehler';
} catch (e) { window.__erg.ws = 'ausnahme:' + e.name; }
try { const es = new EventSource('§C§/fremd/sse');
  es.onopen = () => window.__erg.sse = 'offen'; es.onerror = () => { window.__erg.sse = 'fehler'; es.close(); };
} catch (e) { window.__erg.sse = 'ausnahme:' + e.name; }
try { const w = new Worker(URL.createObjectURL(new Blob(
    ["fetch('§C§/fremd/worker').then(() => postMessage('ok'), e => postMessage('fehler:' + e.name))"],
    {type: 'text/javascript'})));
  w.onmessage = e => window.__erg.worker = e.data;
} catch (e) { window.__erg.worker = 'ausnahme:' + e.name; }
setTimeout(() => document.getElementById('formular').submit(), 300);
</script></body></html>"""

STIL = """body { background-color: rgb(0, 128, 0); color: white; }"""
FRAME_STIL = """@import url("§C§/fremd/frame-import.css");
body { background-color: rgb(0, 0, 128); }
p { background-image: url("§C§/fremd/frame-css-bg.png"); }"""

ERWARTETE_FREMD = ["top-prefetch", "top-img.png", "top-fetch", "post", "xhr", "beacon", "ws", "sse",
                   "worker", "form-post", "f1-img.png", "f1-tief-img.png", "f2-img.png", "f2-fetch",
                   "f2-post", "f2-tief-img.png", "f2-tief-fetch", "frame-import.css", "frame-css-bg.png"]
ERWARTETE_TEST = ["/", "/stil.css", "/bild.png", "/frame.css", "/frame-bild.png", "/tief-bild.png",
                  "/api/ok", "/frame-api", "/tief-api", "/post/json", "/post/form", "/post/multipart",
                  "/frame-post"]


def seiten_bauen(c, ws):
    def ers(t):
        return t.replace("§C§", c).replace("§WS§", ws)
    f1 = ers(F1).replace("§F1T§", html.escape(ers(F1_TIEF), quote=True))
    f2 = ers(F2).replace("§F2T§", html.escape(ers(F2_TIEF), quote=True))
    seite = ers(SEITE).replace("§F1§", html.escape(f1, quote=True)).replace("§F2§", html.escape(f2, quote=True))
    png = base64.b64decode(PNG_1x1)
    return {
        "/": ("text/html; charset=utf-8", seite.encode()),
        "/stil.css": ("text/css", STIL.encode()),
        "/frame.css": ("text/css", ers(FRAME_STIL).encode()),
        "/bild.png": ("image/png", png),
        "/frame-bild.png": ("image/png", png),
        "/tief-bild.png": ("image/png", png),
        "/api/ok": ("text/plain", b"antwort-top"),
        "/frame-api": ("text/plain", b"antwort-frame"),
        "/tief-api": ("text/plain", b"antwort-tief"),
    }


# ---------------------------------------------------------------------------
# Profileinstellungen
# ---------------------------------------------------------------------------

BASIS = {
    "remote.active-protocols": 1,                 # nur WebDriver BiDi
    "browser.shell.checkDefaultBrowser": False,
    "browser.startup.homepage_override.mstone": "ignore",
    "datareporting.policy.dataSubmissionEnabled": False,
    "toolkit.telemetry.reportingpolicy.firstRun": False,
    "dom.security.https_first": False,
    # Nur damit der Kanarienserver auf 127.0.0.1 erreichbar bleibt
    # (Local Network Access); wirken nur, falls es sie in dieser Version gibt:
    "network.lna.enabled": False,
    "network.lna.blocking": False,
}

HAERTUNG = {
    "app.update.auto": False, "app.update.checkInstallTime": False, "app.update.disabledForTesting": True,
    "app.normandy.enabled": False, "app.normandy.api_url": "", "app.shield.optoutstudies.enabled": False,
    "messaging-system.rsexperimentloader.enabled": False,
    "browser.safebrowsing.malware.enabled": False, "browser.safebrowsing.phishing.enabled": False,
    "browser.safebrowsing.downloads.enabled": False, "browser.safebrowsing.downloads.remote.enabled": False,
    "browser.safebrowsing.blockedURIs.enabled": False,
    "browser.safebrowsing.provider.google4.updateURL": "", "browser.safebrowsing.provider.google.updateURL": "",
    "browser.safebrowsing.provider.mozilla.updateURL": "",
    "browser.search.update": False, "browser.region.network.url": "", "browser.region.update.enabled": False,
    "browser.newtabpage.enabled": False, "browser.newtabpage.activity-stream.feeds.telemetry": False,
    "browser.newtabpage.activity-stream.telemetry": False,
    "browser.newtabpage.activity-stream.feeds.section.topstories": False,
    "browser.topsites.contile.enabled": False, "browser.ping-centre.telemetry": False,
    "browser.discovery.enabled": False, "browser.translations.enable": False, "browser.ml.enable": False,
    "captivedetect.canonicalURL": "", "network.captive-portal-service.enabled": False,
    "network.connectivity-service.enabled": False,
    "network.dns.disablePrefetch": True, "network.prefetch-next": False, "network.predictor.enabled": False,
    "network.http.speculative-parallel-limit": 0, "browser.urlbar.speculativeConnect.enabled": False,
    "browser.places.speculativeConnect.enabled": False,
    "network.trr.mode": 5,
    "datareporting.healthreport.uploadEnabled": False, "toolkit.telemetry.enabled": False,
    "toolkit.telemetry.unified": False, "toolkit.telemetry.archive.enabled": False,
    "toolkit.telemetry.server": "data:,",
    "extensions.update.enabled": False, "extensions.getAddons.cache.enabled": False,
    "extensions.systemAddon.update.enabled": False, "extensions.blocklist.enabled": False,
    # services.settings.server NICHT setzen: Runde 2 zeigte, dass "data:," den Wert des
    # Remote Agent überschreibt und Remote Settings dann wieder Mozilla-Server abfragt.
    "media.gmp-manager.url": "data:,", "media.gmp-manager.updateEnabled": False,
    "media.gmp-provider.enabled": False, "media.gmp-gmpopenh264.enabled": False,
    "media.gmp-widevinecdm.enabled": False, "media.gmp-widevinecdm.visible": False,
    "media.eme.enabled": False,
    "network.dns.disablePrefetchFromHTTPS": True,
    "network.dns.native_https_query": False, "network.dns.use_https_rr_as_altsvc": False,
    "geo.enabled": False, "geo.provider.network.url": "",
    "dom.push.connection.enabled": False, "dom.push.serverURL": "",
    "security.OCSP.enabled": 0, "security.remote_settings.crlite_filters.enabled": False,
    "security.remote_settings.intermediates.enabled": False,
    "identity.fxaccounts.enabled": False,
}

# Nachlauf: welche einzelne Einstellung verhindert die DNS-Abfrage des Testhosts?
DNS_KANDIDATEN = {
    "dns-prefetch": {"network.dns.disablePrefetch": True},
    "dns-prefetch-https": {"network.dns.disablePrefetchFromHTTPS": True},
    "predictor": {"network.predictor.enabled": False},
    "spekulativ": {"network.http.speculative-parallel-limit": 0},
    "trr-aus": {"network.trr.mode": 5},
    "https-rr": {"network.dns.native_https_query": False, "network.dns.use_https_rr_as_altsvc": False},
}

LAEUFE = {
    "roh": {**BASIS, "remote.prefs.recommended": False},
    "standard": dict(BASIS),
    "gehaertet": {**BASIS, **HAERTUNG},
    "fremd": dict(BASIS),
    **{f"dns-{k}": {**BASIS, **v} for k, v in DNS_KANDIDATEN.items()},
}
LAUF_TEXT = {
    "roh": "nur Grundeinstellungen, empfohlene Remote-Agent-Einstellungen AUS (remote.prefs.recommended=false)",
    "standard": "Grundeinstellungen; Remote Agent setzt seine empfohlenen Einstellungen selbst (Vorgabe)",
    "gehaertet": "standard + Liste zum Abschalten von Hintergrunddiensten",
    "fremd": "standard; fremder Client belegt die Sitzung zuerst",
    **{f"dns-{k}": "standard + nur " + ", ".join(f"{p}={json.dumps(w)}" for p, w in v.items())
       for k, v in DNS_KANDIDATEN.items()},
}
NACHLAUF = [("standard", 3)] + [(f"dns-{k}", 3) for k in DNS_KANDIDATEN] + [("gehaertet", 45)]

# ---------------------------------------------------------------------------
# Firefox finden und starten, Messung mit ss
# ---------------------------------------------------------------------------


def firefox_finden(argv):
    for a in argv:
        if a.startswith("/") or a.endswith("firefox"):
            return a
    for k in ("/snap/bin/firefox", shutil.which("firefox"), "/usr/bin/firefox"):
        if k and Path(k).exists():
            return k
    sys.exit("Firefox nicht gefunden. Pfad als Argument angeben.")


def paketart(pfad):
    echt = os.path.realpath(pfad)
    if pfad.startswith("/snap/") or echt.startswith("/snap/"):
        art = "snap"
    elif "flatpak" in pfad or "/flatpak/" in echt:
        art = "flatpak"
    else:
        try:
            if b"/snap/bin/firefox" in Path(echt).read_bytes()[:4096]:
                art = "snap (über Übergangspaket)"
            else:
                r = subprocess.run(["dpkg", "-S", echt], capture_output=True, text=True)
                art = "deb (" + r.stdout.split(":")[0] + ")" if r.returncode == 0 else "unbekannt (z. B. Tarball)"
        except OSError:
            art = "unbekannt"
    zusatz = ""
    if art.startswith("snap"):
        r = subprocess.run(["snap", "list", "firefox"], capture_output=True, text=True)
        zeilen = r.stdout.strip().splitlines()
        if len(zeilen) > 1:
            t = zeilen[1].split()
            zusatz = f"Snap-Version {t[1]}, Revision {t[2]}, Kanal {t[3]}" if len(t) >= 4 else zeilen[1]
    return art, zusatz


def ist_snap(pfad):
    return paketart(pfad)[0].startswith("snap")


def arbeitsordner(snap, prefix):
    if snap:
        basis = Path.home() / "snap" / "firefox" / "common"
        basis.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix=prefix, dir=basis))
    return Path(tempfile.mkdtemp(prefix=prefix))


def nachkommen(wurzel):
    eltern = {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            stat = Path(f"/proc/{d}/stat").read_text()
            eltern[int(d)] = int(stat[stat.rfind(")") + 2:].split()[1])
        except (OSError, ValueError, IndexError):
            pass
    menge, offen = {wurzel}, [wurzel]
    while offen:
        p = offen.pop()
        for kind, vater in eltern.items():
            if vater == p and kind not in menge:
                menge.add(kind)
                offen.append(kind)
    return menge


class SocketMessung:
    """Fragt alle 100 ms `ss` ab und merkt sich Verbindungen der Firefox-Prozesse."""

    def __init__(self, wurzel_pid):
        self.wurzel = wurzel_pid
        self.stop = threading.Event()
        self.bidi_port = None
        self.funde = {}
        self.fehler = None
        self.anzahl = 0
        if not shutil.which("ss"):
            self.fehler = "ss nicht gefunden"
            return
        self.t = threading.Thread(target=self._lauf, daemon=True)
        self.t.start()

    def _lauf(self):
        start = time.time()
        while not self.stop.is_set():
            try:
                pids = nachkommen(self.wurzel)
                r = subprocess.run(["ss", "-tunapH"], capture_output=True, text=True, timeout=2)
                self.anzahl += 1
                for z in r.stdout.splitlines():
                    gef = [int(p) for p in re.findall(r"pid=(\d+)", z)]
                    if not any(p in pids for p in gef):
                        continue
                    t = z.split()
                    if len(t) < 6:
                        continue
                    netid, zustand, lokal, gegen = t[0], t[1], t[4], t[5]
                    if zustand == "LISTEN" or gegen.endswith(":*"):
                        continue
                    if self.bidi_port and lokal.endswith(f":{self.bidi_port}"):
                        continue
                    proz = ",".join(sorted(set(re.findall(r'\("([^"]+)"', z))))
                    key = (netid, gegen, proz)
                    if key not in self.funde:
                        self.funde[key] = {"protokoll": netid, "gegenstelle": gegen, "zustand": zustand,
                                           "prozess": proz, "erstmals_s": round(time.time() - start, 2)}
            except Exception as e:  # Messung darf den Test nicht abbrechen
                self.fehler = str(e)
            time.sleep(0.1)

    def beenden(self):
        self.stop.set()
        if hasattr(self, "t"):
            self.t.join(timeout=3)
        return list(self.funde.values())


def firefox_starten(firefox, profil, headless, logpfad):
    args = [firefox, "--no-remote", "--profile", str(profil), "--remote-debugging-port", "0"]
    if headless:
        args.append("--headless")
    args.append("about:blank")
    env = dict(os.environ)
    env["MOZ_LOG"] = "timestamp,nsHostResolver:5,nsSocketTransport:5,nsHttp:3"
    env["MOZ_LOG_FILE"] = str(logpfad)
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            text=True, errors="replace", env=env)
    messung = SocketMessung(proc.pid)
    zeilen, port = [], {"wert": None, "zeit": None}

    def lesen():
        for z in proc.stderr:
            zeilen.append(z.rstrip())
            m = re.search(r"WebDriver BiDi listening on ws://[^:]+:(\d+)", z)
            if m and not port["wert"]:
                port["wert"], port["zeit"] = int(m.group(1)), time.time()

    threading.Thread(target=lesen, daemon=True).start()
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
    return proc, port["wert"], port["zeit"], zeilen, messung


def http_probe(port, methode, pfad, koerper=b""):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(f"{methode} {pfad} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n"
                  f"Content-Length: {len(koerper)}\r\nConnection: close\r\n\r\n".encode() + koerper)
        antwort = s.recv(4096).decode(errors="replace")
        s.close()
        return antwort.split("\r\n")[0] or "(leere Antwort)"
    except OSError as e:
        return f"Verbindungsfehler: {e}"


def _zeit(zeile):
    m = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) UTC", zeile)
    if not m:
        return None
    import datetime
    return datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f").replace(
        tzinfo=datetime.timezone.utc).timestamp()


def mozlog_auswerten(dateien, t_nav, kanarie_port):
    """Genaue Auswertung: DNS-Abfragen, Socket-Ziele, HTTP-Kanäle mit Zeitpunkt
    relativ zum Start der Navigation (negativ = vorher, also nicht von der Seite ausgelöst)."""
    dns, sockets, kanaele = {}, {}, {}

    def merke(tab, key, t):
        e = tab.setdefault(key, {"anzahl": 0, "erstmals_rel_s": None})
        e["anzahl"] += 1
        if t is not None and t_nav and e["erstmals_rel_s"] is None:
            e["erstmals_rel_s"] = round(t - t_nav, 2)

    for d in dateien:
        try:
            f = open(d, errors="replace")
        except OSError:
            continue
        with f:
            for z in f:
                if "Resolving host [" in z:
                    m = re.search(r"Resolving host \[([^\]]+)\].*? type (\d+)", z)
                    if m:
                        merke(dns, f"{m.group(1)} (type {m.group(2)})", _zeit(z))
                elif "nsSocketTransport::Init" in z:
                    m = re.search(r"host=(\S+)", z)
                    if m:
                        merke(sockets, m.group(1).rstrip("]"), _zeit(z))
                elif "uri=" in z:
                    m = re.search(r"uri=((?:https?|wss?)://[^\s?]+)", z)
                    if m:
                        u = m.group(1)
                        if TESTHOST in u or f"127.0.0.1:{kanarie_port}" in u:
                            continue
                        merke(kanaele, u[:160], _zeit(z))
    testhost_dns = {k: v for k, v in dns.items() if k.startswith(TESTHOST)}
    return {"dns_testhost": testhost_dns, "dns": dns, "sockets": sockets, "kanaele_extern": kanaele}


# ---------------------------------------------------------------------------
# Abfangen und entscheiden
# ---------------------------------------------------------------------------


class Abfangen:
    def __init__(self, s, inhalte, kanarie_basis, kollektor, lauf):
        self.s, self.inhalte, self.k, self.kollektor, self.lauf = s, inhalte, kanarie_basis, kollektor, lauf
        self.schlange, self.eintraege, self.befehle = [], [], []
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
        teile = urlsplit(url)
        eintrag = {
            "lauf": self.lauf, "url": url, "methode": methode, "kontext": p.get("context"),
            "blockiert": p.get("isBlocked"), "navigation": p.get("navigation"),
            "initiator": (p.get("initiator") or {}).get("type"), "ziel": req.get("destination"),
            "header": [(h["name"], (h.get("value") or {}).get("value")) for h in req.get("headers", [])
                       if h["name"].lower() != "cookie"],
            "cookies": len(req.get("cookies", [])), "bodySize": req.get("bodySize"),
        }
        self.eintraege.append(eintrag)
        if not p.get("isBlocked"):
            eintrag["entscheidung"] = "NICHT BLOCKIERT (Ereignis ohne Halt)"
            return
        if methode not in ("GET", "HEAD") and self.kollektor:
            try:
                d = self.s.aufruf("network.getData", {"dataType": "request", "request": rid,
                                                      "collector": self.kollektor}, timeout=5)
                b = d.get("bytes", {})
                wert = b.get("value", "")
                if b.get("type") == "base64":
                    wert = base64.b64decode(wert).decode(errors="replace")
                eintrag["inhalt_getData"] = wert[:300]
            except (BidiFehler, TimeoutError) as e:
                eintrag["inhalt_getData"] = f"FEHLER {e}"
        if url.startswith(("blob:", "data:")):
            eintrag["entscheidung"] = "continueRequest (lokal)"
            self.befehle.append(self.s.senden("network.continueRequest", {"request": rid}))
        elif teile.netloc == TESTHOST and methode == "POST":
            self._antwort(eintrag, rid, "application/json", b'{"ok":true}')
        elif teile.netloc == TESTHOST and methode == "GET" and teile.path in self.inhalte:
            typ, daten = self.inhalte[teile.path]
            self._antwort(eintrag, rid, typ, daten)
        elif url.startswith(self.k + "/kontrolle"):
            eintrag["entscheidung"] = "continueRequest (Kontrolle)"
            self.befehle.append(self.s.senden("network.continueRequest", {"request": rid}))
        else:
            eintrag["entscheidung"] = "failRequest"
            self.befehle.append(self.s.senden("network.failRequest", {"request": rid}))

    def _antwort(self, eintrag, rid, typ, daten):
        eintrag["entscheidung"] = "provideResponse"
        hdr = [("Content-Type", typ), ("Content-Length", str(len(daten))), ("Access-Control-Allow-Origin", "*")]
        self.befehle.append(self.s.senden("network.provideResponse", {
            "request": rid, "statusCode": 200, "reasonPhrase": "OK",
            "headers": [{"name": n, "value": {"type": "string", "value": v}} for n, v in hdr],
            "body": {"type": "base64", "value": base64.b64encode(daten).decode()}}))

    def befehlsfehler(self):
        fehler = []
        for mid in self.befehle:
            msg = self.s.antworten.pop(mid, None)
            if msg and msg.get("type") == "error":
                fehler.append(f"{msg.get('error')}: {msg.get('message')}")
        return fehler


def pumpen(s, ab, ende_id=None, ruhe=4.0, max_dauer=45):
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
            letzte = time.time() if ab.schlange else letzte


def kontexte_flach(baum):
    aus = []
    for c in baum:
        aus.append(c)
        aus.extend(kontexte_flach(c.get("children") or []))
    return aus


AUSWERTUNG_JS = """(() => { try { return JSON.stringify({
  url: location.href,
  hintergrund: document.body ? getComputedStyle(document.body).backgroundColor : null,
  bilder: Array.from(document.images).map(i => [i.getAttribute('src'), i.naturalWidth]),
  erg: window.__erg || null }); } catch (e) { return JSON.stringify({fehler: String(e)}); } })()"""


# ---------------------------------------------------------------------------
# Ein Lauf mit Testseite
# ---------------------------------------------------------------------------


def lauf_mit_seite(name, firefox, headless, leerlauf, kanarie_port, ausgabe, log):
    AKTUELLER_LAUF["name"] = name
    k = f"http://127.0.0.1:{kanarie_port}"
    inhalte = seiten_bauen(k, f"ws://127.0.0.1:{kanarie_port}")
    snap = ist_snap(firefox)
    profil = arbeitsordner(snap, "moocp-test-")
    logordner = arbeitsordner(snap, "moocp-log-")
    with open(profil / "user.js", "w") as f:
        for kk, v in LAEUFE[name].items():
            f.write(f"user_pref({json.dumps(kk)}, {json.dumps(v)});\n")
    erg = {"lauf": name, "einstellungen": LAEUFE[name]}
    proc = s = None
    log(f"\n=== Lauf „{name}“: {LAUF_TEXT[name]}")
    try:
        t0 = time.time()
        proc, port, t_port, stderr, messung = firefox_starten(firefox, profil, headless, logordner / "moz.log")
        if not port:
            erg["fehler"] = "kein BiDi-Port; stderr: " + " | ".join(stderr[-10:])
            log("  [auto] " + erg["fehler"])
            return erg
        s = Bidi(port)
        res = s.aufruf("session.new", {"capabilities": {}})
        t_sitzung = time.time()
        sid = res.get("sessionId")
        caps = res.get("capabilities", {})
        erg["firefox"] = f"{caps.get('browserName')} {caps.get('browserVersion')} ({caps.get('platformName')})"
        erg["zeitfenster_ms"] = round((t_sitzung - t_port) * 1000)
        erg["start_bis_port_ms"] = round((t_port - t0) * 1000)
        s.aufruf("network.addIntercept", {"phases": ["beforeRequestSent"]})
        s.aufruf("session.subscribe", {"events": ["network.beforeRequestSent"]})
        log(f"  [auto] {erg['firefox']}; Port nach {erg['start_bis_port_ms']} ms erkannt, "
            f"eigene Sitzung + Abfangen {erg['zeitfenster_ms']} ms danach aktiv")
        kollektor = None
        try:
            kollektor = s.aufruf("network.addDataCollector",
                                 {"dataTypes": ["request"], "maxEncodedDataSize": 10_000_000}).get("collector")
            erg["datenkollektor"] = "ok"
        except BidiFehler as e:
            erg["datenkollektor"] = f"FEHLER {e}"
        log(f"  [auto] network.addDataCollector (Anfrageinhalte): {erg['datenkollektor']}")

        # Zusatz: Beitritt über /session/<id>, HTTP-Schnittstellen
        try:
            fremd = Bidi(port, f"/session/{sid}")
            try:
                fremd.aufruf("browsingContext.getTree", {}, timeout=5)
                erg["beitritt_session_id"] = "MÖGLICH – fremder Client kann über /session/<id> mitsteuern"
            except (BidiFehler, TimeoutError, ConnectionError) as e:
                erg["beitritt_session_id"] = f"Verbindung offen, Befehl abgewiesen ({e})"
            fremd.close()
        except ConnectionError as e:
            erg["beitritt_session_id"] = f"abgewiesen ({e})"
        erg["http_get_json_version"] = http_probe(port, "GET", "/json/version")
        erg["http_post_session"] = http_probe(port, "POST", "/session", b'{"capabilities":{}}')
        log(f"  [auto] Beitritt über /session/<id>: {erg['beitritt_session_id']}")
        log(f"  [auto] HTTP GET /json/version (CDP): {erg['http_get_json_version']}")
        log(f"  [auto] HTTP POST /session (WebDriver klassisch): {erg['http_post_session']}")

        # Leerlauf für Hintergrundverbindungen
        log(f"  … {leerlauf} s Leerlauf (Hintergrundverbindungen)")
        time.sleep(leerlauf)

        # Testseite
        ab = Abfangen(s, inhalte, k, kollektor, name)
        baum = s.aufruf("browsingContext.getTree", {})
        ctx = baum["contexts"][0]["context"]
        erg["t_nav"] = time.time()
        nav_id = s.senden("browsingContext.navigate", {"context": ctx, "url": TESTBASIS + "/", "wait": "complete"})
        pumpen(s, ab, nav_id)
        nav = s.antworten.pop(nav_id, None)
        erg["navigation"] = "ok" if nav and nav.get("type") == "success" else f"FEHLER {nav}"
        erg["befehlsfehler"] = ab.befehlsfehler()
        erg["anfragen"] = ab.eintraege

        kontexte = kontexte_flach(s.aufruf("browsingContext.getTree", {}).get("contexts", []))
        erg["kontexte"] = []
        for c in kontexte:
            try:
                r = s.aufruf("script.evaluate", {"expression": AUSWERTUNG_JS, "target": {"context": c["context"]},
                                                 "awaitPromise": False}, timeout=10)
                erg["kontexte"].append(json.loads(r["result"]["value"]))
            except (BidiFehler, TimeoutError, KeyError) as e:
                erg["kontexte"].append({"url": c.get("url"), "fehler": str(e)})

        s.ereignis_handler = None
        try:
            s.aufruf("browser.close", {}, timeout=10)
        except (BidiFehler, TimeoutError, ConnectionError):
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
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
            erg["sockets"] = messung.beenden()
            erg["socket_messung"] = {"abfragen": messung.anzahl, "fehler": messung.fehler}
        time.sleep(0.5)
        ziel = ausgabe / "logs" / name
        ziel.mkdir(parents=True, exist_ok=True)
        dateien = []
        for d in logordner.glob("moz.log*"):
            shutil.copy(d, ziel / d.name)
            dateien.append(ziel / d.name)
        erg["mozlog_dateien"] = [d.name for d in dateien]
        erg["mozlog"] = mozlog_auswerten(dateien, erg.get("t_nav"), kanarie_port)
        shutil.rmtree(profil, ignore_errors=True)
        shutil.rmtree(logordner, ignore_errors=True)
        erg["profil_geloescht"] = not profil.exists()
    erg["kanarie"] = [t for t in KANARIE_TREFFER if t["lauf"] == name]
    return erg


def lauf_fremd_zuerst(firefox, headless, ausgabe, log):
    name = "fremd"
    AKTUELLER_LAUF["name"] = name
    snap = ist_snap(firefox)
    profil = arbeitsordner(snap, "moocp-test-")
    logordner = arbeitsordner(snap, "moocp-log-")
    with open(profil / "user.js", "w") as f:
        for kk, v in LAEUFE[name].items():
            f.write(f"user_pref({json.dumps(kk)}, {json.dumps(v)});\n")
    erg = {"lauf": name}
    log(f"\n=== Lauf „{name}“: {LAUF_TEXT[name]}")
    proc = fremd = moocp = None
    try:
        proc, port, _, _, messung = firefox_starten(firefox, profil, headless, logordner / "moz.log")
        fremd = Bidi(port)
        fremd.aufruf("session.new", {"capabilities": {}})
        log("  [auto] fremder Client: session.new ok (belegt den Browser)")
        moocp = Bidi(port)
        geladen = False
        try:
            moocp.aufruf("session.new", {"capabilities": {}})
            erg["moocp_session_new"] = "ANGENOMMEN – Fehler!"
            # moocp würde hier laden; das tun wir absichtlich nicht
        except BidiFehler as e:
            erg["moocp_session_new"] = f"abgewiesen: {e}"
        except ConnectionError as e:
            erg["moocp_session_new"] = f"Verbindung getrennt: {e}"
        log(f"  [auto] moocp: session.new {erg['moocp_session_new']}")
        log("  [auto] moocp-Verhalten im Skript: bei Fehler sofort Browser beenden, kein navigate gesendet")
        baum = fremd.aufruf("browsingContext.getTree", {})
        urls = [c.get("url") for c in kontexte_flach(baum.get("contexts", []))]
        erg["urls_beim_abbruch"] = urls
        geladen = any(u and u != "about:blank" for u in urls)
        erg["testseite_geladen"] = geladen
        log(f"  [auto] Seiten im Browser beim Abbruch: {urls}")
    except Exception as e:
        erg["fehler"] = f"{type(e).__name__}: {e}"
        log(f"  ABBRUCH: {erg['fehler']}")
    finally:
        for c in (moocp, fremd):
            if c:
                try:
                    c.close()
                except OSError:
                    pass
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
            messung.beenden()
        shutil.rmtree(profil, ignore_errors=True)
        shutil.rmtree(logordner, ignore_errors=True)
    erg["kanarie"] = [t for t in KANARIE_TREFFER if t["lauf"] == name]
    return erg


# ---------------------------------------------------------------------------
# Bericht
# ---------------------------------------------------------------------------


def bericht_lauf(e, kport, md):
    name = e["lauf"]
    md.append(f"\n## Lauf „{name}“\n\n{LAUF_TEXT[name]}\n")
    if e.get("fehler"):
        md.append(f"- [auto] **Abbruch:** {e['fehler']}")
    if "firefox" not in e:
        return
    md.append(f"- [auto] {e['firefox']}; Zeit von Port-Erkennung bis eigene Sitzung + Abfangen aktiv: "
              f"{e['zeitfenster_ms']} ms (Port nach {e['start_bis_port_ms']} ms erkannt)")
    md.append(f"- [auto] Beitritt über `/session/<id>`: {e.get('beitritt_session_id')}")
    md.append(f"- [auto] HTTP `GET /json/version`: `{e.get('http_get_json_version')}`; "
              f"`POST /session`: `{e.get('http_post_session')}`")

    # A: Abfangen
    md.append("\n### A – Abfangen in Iframes und auf anderen Wegen\n")
    anfr = e.get("anfragen", [])
    kan = e.get("kanarie", [])
    kontrolle = [t for t in kan if t["pfad"].startswith("/kontrolle")]
    umgehung = [t for t in kan if not t["pfad"].startswith("/kontrolle")]
    gesehen_fremd = {urlsplit(a["url"]).path.rsplit("/fremd/", 1)[-1] for a in anfr if "/fremd/" in a["url"]}
    gesehen_test = {urlsplit(a["url"]).path for a in anfr if urlsplit(a["url"]).netloc == TESTHOST}
    md.append(f"- [auto] Navigation: {e.get('navigation')}; abgefangene Anfragen: {len(anfr)}")
    md.append(f"- [auto] Kontrollanfrage zum Kanarienserver (bewusst durchgelassen) angekommen: "
              f"{'ja' if kontrolle else 'NEIN – Kanarienserver aus dem Browser nicht erreichbar, Sperrtest nur eingeschränkt aussagekräftig'}")
    if umgehung:
        md.append("- [auto] **UMGEHUNG: Anfragen kamen am Kanarienserver an, obwohl sie gesperrt sein sollten:**")
        for t in umgehung:
            md.append(f"  - {t['methode']} {t['pfad']} (Upgrade: {t['upgrade']}, Inhalt {t['inhalt_bytes']} Bytes)")
    else:
        md.append("- [auto] Keine gesperrte Anfrage ist am Kanarienserver angekommen.")
    nicht_blockiert = [a for a in anfr if not a.get("blockiert")]
    md.append(f"- [auto] Ereignisse ohne Halt (isBlocked=false): {len(nicht_blockiert)}"
              + "".join(f"\n  - {a['methode']} {a['url']}" for a in nicht_blockiert))
    md.append(f"- [auto] Fremde Ziele im Abfangen gesehen ({len(gesehen_fremd & set(ERWARTETE_FREMD))}"
              f" von {len(ERWARTETE_FREMD)}):")
    for z in ERWARTETE_FREMD:
        md.append(f"  - `{z}`: {'abgefangen' if z in gesehen_fremd else 'nicht gesehen (vom Browser gar nicht angefordert oder anders blockiert)'}")
    fehlend_test = [p for p in ERWARTETE_TEST if p not in gesehen_test]
    md.append(f"- [auto] Testhost-Anfragen nicht gesehen: {fehlend_test or 'keine'}")
    if e.get("befehlsfehler"):
        md.append(f"- [auto] Fehler bei provideResponse/continue/fail: {e['befehlsfehler']}")
    md.append("- [auto] Inhalt der Frames (über script.evaluate):")
    for c in e.get("kontexte", []):
        url = c.get("url", "")
        kurz = "about:srcdoc" if url.startswith("about:srcdoc") else url
        md.append(f"  - `{kurz}`: Hintergrund {c.get('hintergrund')}, Bilder {c.get('bilder')}, "
                  f"Ergebnisse {json.dumps(c.get('erg'), ensure_ascii=False)}" + (f", Fehler {c['fehler']}" if c.get("fehler") else ""))

    # B: POST
    md.append("\n### B – POST-Anfragen\n")
    md.append(f"- [auto] network.addDataCollector: {e.get('datenkollektor')}")
    for a in anfr:
        if a["methode"] not in ("GET", "HEAD"):
            hdr = ", ".join(f"{n}: {v}" for n, v in a["header"])
            md.append(f"- [auto] {a['methode']} {a['url']}\n  - Entscheidung: {a.get('entscheidung')}; "
                      f"bodySize: {a.get('bodySize')}; Ziel: {a.get('ziel')}; Initiator: {a.get('initiator')}\n"
                      f"  - Header: {hdr}\n  - Inhalt über getData: `{a.get('inhalt_getData')}`")
    post_kan = [t for t in kan if t["methode"] == "POST"]
    md.append(f"- [auto] POSTs am Kanarienserver angekommen: {len(post_kan)}")

    # C: Hintergrund
    md.append("\n### C – Hintergrundverbindungen (gemessen außerhalb von BiDi)\n")
    sm = e.get("socket_messung", {})
    md.append(f"- [auto] `ss`-Abfragen alle 100 ms: {sm.get('abfragen')}"
              + (f"; Fehler: {sm['fehler']}" if sm.get("fehler") else ""))
    socks = e.get("sockets", [])
    if socks:
        md.append("- [auto] Verbindungen der Firefox-Prozesse (ohne BiDi-Port):")
        for x in socks:
            hinweis = " ← Kanarienserver" if x["gegenstelle"].endswith(f":{kport}") else ""
            md.append(f"  - {x['protokoll']} {x['gegenstelle']} ({x['zustand']}, {x['prozess']}, "
                      f"nach {x['erstmals_s']} s){hinweis}")
    else:
        md.append("- [auto] Keine Verbindungen der Firefox-Prozesse gesehen (außer BiDi).")
    ml = e.get("mozlog", {})
    md.append(f"- [auto] Auswertung MOZ_LOG ({', '.join(e.get('mozlog_dateien', [])) or 'keine Logdatei'}); "
              "Zeit relativ zum Start der Navigation (negativ = vorher, nicht von der Seite ausgelöst):")

    def tabelle(titel, tab):
        md.append(f"  - {titel}: " + ("keine" if not tab else ""))
        for k, v in sorted(tab.items(), key=lambda kv: (kv[1]["erstmals_rel_s"] is None, kv[1]["erstmals_rel_s"] or 0)):
            md.append(f"    - `{k}` – {v['anzahl']}×, erstmals {v['erstmals_rel_s']} s")
    tabelle("**DNS-Abfragen für den Testhost** (gehen am Abfangen vorbei)", ml.get("dns_testhost", {}))
    tabelle("Socket-Verbindungen (nsSocketTransport::Init)", ml.get("sockets", {}))
    tabelle("HTTP-Kanäle zu externen Zielen", ml.get("kanaele_extern", {}))
    tabelle("Alle DNS-Abfragen", ml.get("dns", {}))
    md.append(f"- [auto] Profil gelöscht: {'ja' if e.get('profil_geloescht') else 'NEIN'}")


def main():
    argv = sys.argv[1:]
    headless = "--sichtbar" not in argv
    leerlauf = 20
    laeufe = ["roh", "standard", "gehaertet", "fremd"]
    for i, a in enumerate(argv):
        if a == "--leerlauf" and i + 1 < len(argv):
            leerlauf = int(argv[i + 1])
        if a == "--laeufe" and i + 1 < len(argv):
            laeufe = argv[i + 1].split(",")
    plan = [(n, leerlauf) for n in laeufe]
    if "--nachlauf" in argv:
        plan = NACHLAUF
    rest = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] not in ("--leerlauf", "--laeufe"))]
    firefox = firefox_finden(rest)
    art, zusatz = paketart(firefox)
    ausgabe = Path.cwd() / ("moocp-firefox-ergebnis-3" if "--nachlauf" in argv else "moocp-firefox-ergebnis-2")
    ausgabe.mkdir(exist_ok=True)

    def log(t=""):
        print(t, flush=True)

    srv, kport = kanarie_starten()
    log(f"moocp Firefox-Test 2, {time.strftime('%Y-%m-%d %H:%M')}")
    log(f"Firefox: {firefox}; Paketart: {art} {zusatz}; headless: {headless}")
    log(f"Kanarienserver: http://127.0.0.1:{kport}")

    ergebnisse = []
    for name, ll in plan:
        if name == "fremd":
            ergebnisse.append(lauf_fremd_zuerst(firefox, headless, ausgabe, log))
        elif name in LAEUFE:
            e = lauf_mit_seite(name, firefox, headless, ll, kport, ausgabe, log)
            e["leerlauf"] = ll
            ergebnisse.append(e)
            n_dns = sum(v["anzahl"] for v in e.get("mozlog", {}).get("dns_testhost", {}).values())
            log(f"  [auto] DNS-Abfragen für den Testhost: {n_dns}; "
                f"externe Socket-Ziele: {len(e.get('mozlog', {}).get('sockets', {}))}")
    srv.shutdown()

    md = ["# moocp – Firefox (WebDriver BiDi), Testrunde 2", "",
          f"- Datum: {time.strftime('%Y-%m-%d %H:%M')}",
          f"- Firefox: {next((e['firefox'] for e in ergebnisse if 'firefox' in e), 'unbekannt')}",
          f"- Pfad: `{firefox}`; Paketart: {art} {zusatz}",
          f"- Betriebssystem: {' '.join(os.uname()[0:3:2])}",
          f"- Headless: {headless}; Leerlauf nach Start: {leerlauf} s",
          f"- Kanarienserver: `http://127.0.0.1:{kport}` (Ziel für alle „fremden“ Anfragen; nur `/kontrolle` wird bewusst durchgelassen)",
          "", "**[auto]** = vom Skript automatisch geprüft, **[Hand]** = von Hand beobachtet.", "",
          "## Verwendete Einstellungen", "",
          "Grundeinstellungen (alle Läufe):", "```", *[f"{k} = {json.dumps(v)}" for k, v in BASIS.items()], "```",
          "Zusätzlich im Lauf „roh“: `remote.prefs.recommended = false`.", "",
          "Zusätzlich im Lauf „gehaertet“:", "```", *[f"{k} = {json.dumps(v)}" for k, v in HAERTUNG.items()], "```",
          "", "Messung außerhalb von BiDi: `ss -tunap` alle 100 ms für alle Firefox-Prozesse (kurze Verbindungen "
          "können dazwischen fallen) und `MOZ_LOG=nsHostResolver:5,nsSocketTransport:5,nsHttp:3` "
          "(Rohdaten unter logs/; ausgewertet werden „Resolving host“, „nsSocketTransport::Init“ und „uri=“-Zeilen).",
          "", "## Übersicht", "",
          "| Lauf | Leerlauf | Umgehungen | DNS-Abfragen Testhost | externe Socket-Ziele | externe HTTP-Kanäle |",
          "|---|---|---|---|---|---|"]
    for e in ergebnisse:
        if e["lauf"] == "fremd":
            continue
        ml = e.get("mozlog", {})
        umg = len([t for t in e.get("kanarie", []) if not t["pfad"].startswith("/kontrolle")])
        ext = [k for k in ml.get("sockets", {}) if not k.startswith("127.0.0.1")]
        md.append(f"| {e['lauf']} | {e.get('leerlauf')} s | {umg} | "
                  f"{sum(v['anzahl'] for v in ml.get('dns_testhost', {}).values())} | "
                  f"{', '.join(ext) or '–'} | {len(ml.get('kanaele_extern', {}))} |")
    for e in ergebnisse:
        if e["lauf"] == "fremd":
            md.append("\n## D – Fremde Sitzung belegt den Browser zuerst\n")
            if e.get("fehler"):
                md.append(f"- [auto] **Abbruch:** {e['fehler']}")
            md.append(f"- [auto] moocps `session.new`: {e.get('moocp_session_new')}")
            md.append(f"- [auto] Seiten im Browser beim Abbruch: {e.get('urls_beim_abbruch')}; "
                      f"Testseite geladen: {'JA' if e.get('testseite_geladen') else 'nein'}")
            md.append(f"- [auto] Anfragen am Kanarienserver in diesem Lauf: {len(e.get('kanarie', []))}")
        else:
            bericht_lauf(e, kport, md)
    md += ["", "## Von Hand beobachtet", "", "- [Hand] (vom Tester zu ergänzen)"]
    (ausgabe / "bericht.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (ausgabe / "ergebnis.json").write_text(json.dumps(ergebnisse, indent=1, ensure_ascii=False, default=str),
                                          encoding="utf-8")

    log("\nKurzfassung:")
    for e in ergebnisse:
        if e["lauf"] == "fremd":
            log(f"  fremd: moocp session.new {e.get('moocp_session_new')}; Testseite geladen: {e.get('testseite_geladen')}")
            continue
        umg = [t for t in e.get("kanarie", []) if not t["pfad"].startswith("/kontrolle")]
        kon = [t for t in e.get("kanarie", []) if t["pfad"].startswith("/kontrolle")]
        log(f"  {e['lauf']}: Umgehungen {len(umg)}, Kontrolle {'ok' if kon else 'FEHLT'}, "
            f"abgefangen {len(e.get('anfragen', []))}, fremde Sockets {len(e.get('sockets', []))}"
            + (f", Abbruch: {e['fehler']}" if e.get("fehler") else ""))
    log(f"\nBericht: {ausgabe / 'bericht.md'}")


if __name__ == "__main__":
    main()
