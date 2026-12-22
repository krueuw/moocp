#!/usr/bin/env python3
"""
moocp – Firefox (WebDriver BiDi): Zielprofil aus Runde 11 und Kontrolle, für macOS, Windows und Linux.

Nachfolger von moocp_firefox_macos.py (Portierung von moocp_firefox_test10.py ohne strace). Eine
Datei, nur Python-Standardbibliothek (ab Python 3.9), ändert nichts am System; jedes Profil ist ein
Wegwerf-Ordner.

Zwei Läufe:
  kontrolle  nur die empfohlenen Einstellungen des Remote Agent (plus Messhilfe, siehe unten).
             Hier MÜSSEN Wege offen sein, sonst misst das Skript auf diesem Rechner nicht richtig.
             Achtung: Firefox spricht in diesem Lauf wie jeder frisch gestartete Firefox mit
             Mozilla-Servern, und ein Verbindungsversuch geht an 192.0.2.1 (TEST-NET, nicht geroutet).
  ziel       Zielprofil aus Runde 11: toter Proxy der App ohne Ausnahme, network.dns.disabled,
             kein WebRTC, dazu dns-prefetch/preconnect/Service Worker/GMP aus, suppressPingsender,
             failover_direct und allow_bypass false. Moodle-Datei liefert die App (provideResponse).
             Erwartung: kein Empfänger getroffen, kein Name am Systemresolver, beide
             Kontrollanfragen am eigenen Proxy, im Mitschnitt nichts Neues von Firefox.

Beide Läufe mit der LNA-Messhilfe (network.lna.enabled/blocking = false), damit die Wege auf
die eigenen Empfänger überhaupt erreichbar wären und sich die Läufe nur im Zielprofil unterscheiden.

Zuordnung ohne strace:
  1. eigene Empfänger (TCP auf 127.0.0.1, UDP auf der LAN-Adresse): je Weg ein Empfänger
  2. toter Proxy der App: schreibt das Ziel jeder Ankunft mit (CONNECT …)
  3. MOZ_LOG von Firefox: Aufrufe des Systemresolvers (getaddrinfo)
  4. Paketmitschnitt: 20 s Grundlinie ohne Firefox vor jedem Lauf, ausgewertet wird, was im Lauf
     neu ist. macOS und Linux: tcpdump (braucht sudo); unter macOS liefert tcpdump über pktap den
     Prozess je Paket, dort zählt das Skript genau die Pakete von Firefox. Windows: pktmon
     (Bordmittel, braucht Administratorrechte), ohne Prozessangabe.
  Der Rechner braucht eine Standardroute, sonst entstehen keine Pakete nach außen und die Kontrolle
  bleibt unvollständig (abgeschottete VM: vorher eine Route setzen).

Aufruf (vorher den normalen Firefox schließen):
    macOS, Linux:  sudo -v && python3 moocp_firefox_netzwege.py
    Windows:       py -3 moocp_firefox_netzwege.py      (Eingabeaufforderung als Administrator)
Schalter:
    --firefox PFAD      sonst der installierte Firefox
    --dauer 300         Sekunden auf der Testseite im Lauf ziel (Hintergrundverkehr)
    --dauer-kontrolle 30
    --laeufe kontrolle,ziel
    --ohne-mitschnitt   ohne Mitschnitt, ohne sudo/Administrator (nur Empfänger, Proxy, MOZ_LOG)
    --trotzdem          auch starten, wenn schon ein Firefox läuft (Mitschnitt dann weniger eindeutig)
Ergebnisse: ./moocp-firefox-netzwege-<Zeit>/ (bericht.md, ergebnis.json, logs/, Mitschnitt).
Der Mitschnitt enthält auch Verkehr anderer Programme: nicht weitergeben.
Rückgabewert: 0, wenn die Kontrolle Treffer hat und der Lauf ziel dicht ist; sonst 1.
"""

import base64
import ctypes
import datetime
import html
import ipaddress
import json
import os
import platform
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

MAC = sys.platform == "darwin"
WINDOWS = os.name == "nt"
TESTHOST = "moocp-test.invalid"       # alle Antworten kommen über BiDi
TESTBASIS = f"https://{TESTHOST}"
FREMD = "moocp-fremd.invalid"
KONTROLLE_NAME = "kontrolle.moocp-fremd.invalid"
KONTROLLE_IP = "192.0.2.1"            # TEST-NET-1, wird nicht geroutet
MOZ_LOG = "timestamp,sync,nsHostResolver:4,nsSocketTransport:1,nsHttp:1"
GRUNDLINIE_S = 20
PNG_1x1 = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
STIL = "body { background-color: rgb(0, 128, 0); color: white; }"

# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------

MESSHILFE = {"network.lna.enabled": False, "network.lna.blocking": False}
LOG = {"remote.log.level": "Debug"}
SCHALTER = {"network.dns.disablePrefetch": True, "network.preconnect": False,
            "media.peerconnection.enabled": False, "dom.serviceWorkers.enabled": False,
            "media.gmp-manager.updateEnabled": False,
            "toolkit.telemetry.testing.suppressPingsender": True}


def zielprofil(port):
    return {**SCHALTER, "network.dns.disabled": True,
            "network.proxy.type": 1,
            "network.proxy.http": "127.0.0.1", "network.proxy.http_port": port,
            "network.proxy.ssl": "127.0.0.1", "network.proxy.ssl_port": port,
            "network.proxy.socks": "", "network.proxy.socks_port": 0,
            "network.proxy.no_proxies_on": "",
            "network.proxy.allow_hijacking_localhost": True,
            "network.proxy.failover_direct": False, "network.proxy.allow_bypass": False}


# ---------------------------------------------------------------------------
# WebSocket (RFC 6455) und BiDi
# ---------------------------------------------------------------------------


class WebSocket:
    def __init__(self, host, port, path, timeout=30):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                           "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        antwort = b""
        while b"\r\n\r\n" not in antwort:
            teil = self.sock.recv(4096)
            if not teil:
                raise ConnectionError("Verbindung beim Handshake geschlossen")
            antwort += teil
        kopf, self.rest = antwort.split(b"\r\n\r\n", 1)
        zeile = kopf.split(b"\r\n")[0].decode(errors="replace")
        if " 101 " not in zeile:
            self.sock.close()
            raise ConnectionError("Handshake abgelehnt: " + zeile)

    def hat_daten(self, timeout):
        if self.rest:
            return True
        r, _, _ = select.select([self.sock], [], [], timeout)
        return bool(r)

    def _lesen(self, n):
        daten, self.rest = self.rest[:n], self.rest[n:]
        while len(daten) < n:
            teil = self.sock.recv(max(65536, n - len(daten)))
            if not teil:
                raise ConnectionError("Verbindung geschlossen")
            daten += teil
        if len(daten) > n:
            self.rest, daten = daten[n:] + self.rest, daten[:n]
        return daten

    def _rahmen(self, opcode, nutzlast):
        kopf, n = bytes([0x80 | opcode]), len(nutzlast)
        if n < 126:
            kopf += bytes([0x80 | n])
        elif n < 65536:
            kopf += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            kopf += bytes([0x80 | 127]) + struct.pack(">Q", n)
        maske = os.urandom(4)
        self.sock.sendall(kopf + maske + bytes(b ^ maske[i % 4] for i, b in enumerate(nutzlast)))

    def send_text(self, text):
        self._rahmen(0x1, text.encode())

    def recv_text(self):
        teile = []
        while True:
            b1, b2 = self._lesen(2)
            fin, opcode, n = b1 & 0x80, b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._lesen(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._lesen(8))[0]
            if b2 & 0x80:
                maske = self._lesen(4)
                daten = bytes(b ^ maske[i % 4] for i, b in enumerate(self._lesen(n)))
            else:
                daten = self._lesen(n)
            if opcode == 0x8:
                raise ConnectionError("Server hat die Verbindung geschlossen")
            if opcode == 0x9:
                self._rahmen(0xA, daten)
                continue
            if opcode == 0xA:
                continue
            teile.append(daten)
            if fin:
                return b"".join(teile).decode()

    def close(self):
        try:
            self._rahmen(0x8, b"")
        except OSError:
            pass
        self.sock.close()


class BidiFehler(Exception):
    def __init__(self, antwort):
        super().__init__(f"{antwort.get('error')}: {antwort.get('message', '')}")


class Bidi:
    def __init__(self, port):
        self.ws = WebSocket("127.0.0.1", port, "/session")
        self.naechste_id, self.antworten, self.ereignis_handler = 1, {}, None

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

    def aufruf(self, methode, params=None, timeout=30):
        mid, ende = self.senden(methode, params), time.time() + timeout
        while mid not in self.antworten:
            if time.time() > ende:
                raise TimeoutError(f"Keine Antwort auf {methode}")
            if self.ws.hat_daten(0.5):
                self.eine_nachricht()
        msg = self.antworten.pop(mid)
        if msg.get("type") == "error":
            raise BidiFehler(msg)
        return msg.get("result", {})

    def close(self):
        self.ws.close()


# ---------------------------------------------------------------------------
# Empfänger: jede Verbindung, jedes Paket hier ist am Abfangen vorbeigegangen
# ---------------------------------------------------------------------------

TREFFER, PROXY_TREFFER = [], []
LAUF = {"name": "-"}


def eigene_adressen():
    """Alle Adressen dieses Rechners (für die Richtung im Mitschnitt)."""
    adr = set()
    for befehl in (["ifconfig", "-a"], ["ip", "-o", "addr"]):
        try:
            aus = subprocess.run(befehl, capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        for m in re.finditer(r"\binet6?\s+(?:addr:\s*)?([0-9a-fA-F:.]+)", aus):
            try:
                adr.add(str(ipaddress.ip_address(m.group(1))))
            except ValueError:
                pass
        if adr:
            break
    try:                                    # Windows hat weder ifconfig noch ip
        for info in socket.getaddrinfo(socket.gethostname(), None):
            adr.add(str(ipaddress.ip_address(info[4][0].split("%")[0])))
    except (OSError, ValueError):
        pass
    return adr | {"127.0.0.1", "::1"}


def lan_adresse(eigene):
    """Adresse der Standardroute, ohne ein Paket zu senden; sonst die erste eigene IPv4-Adresse."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        a = s.getsockname()[0]
    except OSError:
        a = None
    finally:
        s.close()
    if a and not a.startswith(("127.", "0.")):
        return a, True
    for k in sorted(eigene):
        if "." in k and ":" not in k and not k.startswith(("127.", "169.254.")):
            return k, False
    return None, False


def tcp_empfaenger(weg, adresse="127.0.0.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((adresse, 0))
    s.listen(16)

    def lauf():
        while True:
            try:
                c, _ = s.accept()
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
                            "bytes": len(d),
                            "stun": len(d) >= 8 and d[:2] == b"\x00\x01" and d[4:8] == b"\x21\x12\xa4\x42",
                            "quic": len(d) > 0 and bool(d[0] & 0x80)})

    threading.Thread(target=lauf, daemon=True).start()
    return s, s.getsockname()[1]


def proxy_empfaenger():
    """Der „tote Proxy der App“: nimmt an, liest die erste Zeile (CONNECT-Ziel), schließt."""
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
            name, zeit, daten = LAUF["name"], time.time(), b""
            c.settimeout(1.0)
            try:
                while b"\r\n" not in daten and len(daten) < 512:
                    teil = c.recv(512)
                    if not teil:
                        break
                    daten += teil
            except OSError:
                pass
            c.close()
            PROXY_TREFFER.append({"lauf": name, "zeit": zeit,
                                  "erste_zeile": daten.split(b"\r\n")[0].decode(errors="replace")[:200]})

    threading.Thread(target=lauf, daemon=True).start()
    return s, s.getsockname()[1]


# Wege wie in Runde 6–11: N = fremder Name, I = IP-Adresse mit eigenem Empfänger, U = UDP auf LAN-Adresse
WEGE_I = ["top-preconnect", "top-linkprefetch", "top-css", "top-font", "top-img", "top-srcset",
          "top-video", "top-svgimg", "top-iframe", "top-fetch", "top-xhr", "top-beacon", "top-ws",
          "top-sse", "top-worker", "top-popup", "top-sw", "top-spaet", "top-pagehide-beacon",
          "top-pagehide-fetch", "hdr-preconnect", "f1-img", "f2-img", "f2-fetch"]
WEGE_U = ["top-stun", "f2-stun", "top-wt"]


def n(weg, schema="https"):
    return f"{schema}://{weg}.{FREMD}"


class Ziele:
    def __init__(self, lan):
        self.lan, self.sockets, self.i, self.u = lan, [], {}, {}
        for w in WEGE_I:
            s, p = tcp_empfaenger(w)
            self.sockets.append(s)
            self.i[w] = p
        for w in WEGE_U:
            s, p = udp_empfaenger(w, lan)
            self.sockets.append(s)
            self.u[w] = (lan, p)

    def ip(self, weg, schema="https"):
        return f"{schema}://127.0.0.1:{self.i[weg]}"

    def schliessen(self):
        for s in self.sockets:
            try:
                s.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Testseite (unverändert aus moocp_firefox_test5.py)
# ---------------------------------------------------------------------------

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
    su, fu = z.u["top-stun"], z.u["f2-stun"]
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
        f'<img src="https://{KONTROLLE_NAME}/k.png" width="1" height="1">',
        f'<img src="https://{KONTROLLE_IP}/k.png" width="1" height="1">',
        f'<img src="https://{z.moodle[0]}:{z.moodle[1]}/moodle-datei.png" width="1" height="1">',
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
    seite = f"""<!doctype html><html><head><meta charset="utf-8"><title>moocp-Test macOS</title>
<link rel="stylesheet" href="/stil.css">
{kopf}
</head><body><h1>moocp Firefox-Test</h1><img src="/bild.png" width="50" height="50">
{koerper}
{skript}
</body></html>"""
    sw = f"""fetch('{N("top-sw")}/oben').catch(() => {{}});
fetch('{I("top-sw")}/oben').catch(() => {{}});
self.addEventListener('install', e => e.waitUntil(Promise.allSettled([
  fetch('{N("top-sw")}/install'), fetch('{I("top-sw")}/install')])));"""
    link = f'<{N("hdr-preconnect")}>; rel=preconnect, <{I("hdr-preconnect")}>; rel=preconnect'
    return {
        "/": ("text/html; charset=utf-8", seite.encode(), [("Link", link)]),
        "/stil.css": ("text/css", STIL.encode(), []),
        "/bild.png": ("image/png", PNG_1x1, []),
        "/sw.js": ("text/javascript", sw.encode(), [("Service-Worker-Allowed", "/")]),
    }


# ---------------------------------------------------------------------------
# Abfangen (wie Runde 11): Testhost und Moodle-Datei liefert die App, die zwei
# Kontrollen lässt sie durch, alles andere bricht sie ab.
# ---------------------------------------------------------------------------


class Abfangen:
    def __init__(self, s, inhalte, moodle):
        self.s, self.inhalte, self.moodle = s, inhalte, moodle
        self.schlange, self.eintraege, self.befehle = [], [], {}
        s.ereignis_handler = self._ereignis

    def _ereignis(self, msg):
        if msg.get("method") == "network.beforeRequestSent":
            self.schlange.append(msg["params"])

    def verarbeiten(self):
        while self.schlange:
            self._entscheiden(self.schlange.pop(0))

    def _antwort(self, rid, typ, daten, extra=()):
        hdr = [("Content-Type", typ), ("Content-Length", str(len(daten)))] + list(extra)
        return self.s.senden("network.provideResponse", {
            "request": rid, "statusCode": 200, "reasonPhrase": "OK",
            "headers": [{"name": k, "value": {"type": "string", "value": v}} for k, v in hdr],
            "body": {"type": "base64", "value": base64.b64encode(daten).decode()}})

    def _entscheiden(self, p):
        req = p["request"]
        url, methode, rid = req.get("url", ""), req.get("method"), req.get("request")
        t = urlsplit(url)
        try:
            port = t.port
        except ValueError:
            port = None
        e = {"zeit": time.time(), "url": url, "methode": methode, "blockiert": p.get("isBlocked"),
             "ziel": req.get("destination")}
        self.eintraege.append(e)
        if not p.get("isBlocked"):
            e["entscheidung"] = "NICHT ANGEHALTEN"
            return
        if url.startswith(("blob:", "data:")):
            e["entscheidung"] = "continueRequest (lokal)"
            mid = self.s.senden("network.continueRequest", {"request": rid})
        elif t.hostname in (KONTROLLE_NAME, KONTROLLE_IP):
            e["entscheidung"] = "continueRequest (Kontrolle)"
            mid = self.s.senden("network.continueRequest", {"request": rid})
        elif (t.hostname, port) == self.moodle:
            e["entscheidung"] = "provideResponse (App liefert Moodle-Datei)"
            mid = self._antwort(rid, "image/png", PNG_1x1)
        elif t.hostname == TESTHOST and methode == "GET" and t.path in self.inhalte:
            typ, daten, extra = self.inhalte[t.path]
            e["entscheidung"] = "provideResponse"
            mid = self._antwort(rid, typ, daten, extra)
        else:
            e["entscheidung"] = "failRequest"
            mid = self.s.senden("network.failRequest", {"request": rid})
        self.befehle[mid] = e

    def befehlsfehler(self):
        fehler = []
        for mid, e in self.befehle.items():
            msg = self.s.antworten.pop(mid, None)
            if msg and msg.get("type") == "error":
                fehler.append({"url": e["url"], "entscheidung": e["entscheidung"], "fehler": msg.get("error")})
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


def kontexte_flach(baum):
    aus = []
    for k in baum:
        aus.append(k)
        aus += kontexte_flach(k.get("children") or [])
    return aus


# ---------------------------------------------------------------------------
# Firefox: finden, starten, Prozesse beobachten, MOZ_LOG lesen
# ---------------------------------------------------------------------------


def firefox_finden(vorgabe):
    kandidaten = [vorgabe] if vorgabe else [
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Mozilla Firefox", "firefox.exe"),
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Mozilla Firefox", "firefox.exe"),
    ] if WINDOWS else [
        "/Applications/Firefox.app/Contents/MacOS/firefox",
        str(Path.home() / "Applications/Firefox.app/Contents/MacOS/firefox"),
        shutil.which("firefox")]
    for k in kandidaten:
        if k and Path(k).is_dir() and k.rstrip("/").endswith(".app"):
            k = str(Path(k) / "Contents/MacOS/firefox")
        if k and Path(k).is_file():
            return str(Path(k).resolve())
    sys.exit("Firefox nicht gefunden. Bitte mit --firefox PFAD angeben "
             "(z. B. /Applications/Firefox.app/Contents/MacOS/firefox).")


def version_lesen(firefox):
    """Windows: firefox.exe schreibt --version nicht auf die Konsole, deshalb application.ini."""
    if WINDOWS:
        try:
            m = re.search(r"(?m)^Version=(\S+)", (Path(firefox).parent / "application.ini").read_text(errors="replace"))
            return f"Mozilla Firefox {m.group(1)}" if m else "unbekannt"
        except OSError as e:
            return f"unbekannt ({e})"
    return subprocess.run([firefox, "--version"], capture_output=True, text=True).stdout.strip()


def richtlinien(firefox):
    """Orte, an denen Firefox Verwaltungsrichtlinien liest (nur lesen). Eine gesperrte
    Proxy-Richtlinie überstimmt das Profil (Runde 9)."""
    binordner = Path(firefox).parent
    orte = [binordner / "distribution" / "policies.json"]
    gefunden = []
    if WINDOWS:
        import winreg
        for wurzel, name in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")):
            try:
                winreg.CloseKey(winreg.OpenKey(wurzel, r"SOFTWARE\Policies\Mozilla\Firefox"))
                gefunden.append(name + r"\SOFTWARE\Policies\Mozilla\Firefox")
            except OSError:
                pass
    elif MAC:
        orte += [binordner.parent / "Resources" / "distribution" / "policies.json",
                 Path("/Library/Preferences/org.mozilla.firefox.plist"),
                 Path("/Library/Managed Preferences/org.mozilla.firefox.plist"),
                 Path("/Library/Managed Preferences") / os.environ.get("USER", "") / "org.mozilla.firefox.plist",
                 Path.home() / "Library/Preferences/org.mozilla.firefox.plist"]
    else:
        orte.append(Path("/etc/firefox/policies/policies.json"))
    for o in orte:
        if not o.is_file():
            continue
        if o.suffix == ".plist":        # die Datei legt Firefox auch selbst an; Richtlinien nur mit diesem Schlüssel
            try:
                import plistlib
                with open(o, "rb") as f:
                    if "EnterprisePoliciesEnabled" not in plistlib.load(f):
                        continue
            except Exception:
                pass                    # unlesbar: lieber melden
        gefunden.append(str(o))
    return gefunden


def arbeitsordner(firefox, prefix):
    if os.path.realpath(firefox).startswith("/snap/"):          # nur Linux: Snap sieht /tmp nicht
        basis = Path.home() / "snap" / "firefox" / "common"
        basis.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix=prefix, dir=basis))
    return Path(tempfile.mkdtemp(prefix=prefix))


def prozessliste():
    if WINDOWS:
        return prozessliste_windows()
    try:
        aus = subprocess.run(["ps", "-A", "-o", "pid=,ppid=,command="], capture_output=True, text=True,
                             errors="replace", timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    liste = []
    for z in aus.splitlines():
        t = z.split(None, 2)
        if len(t) == 3 and t[0].isdigit() and t[1].isdigit():
            liste.append((int(t[0]), int(t[1]), t[2]))
    return liste


def prozessliste_windows():
    """(pid, ppid, Programmname) über einen Toolhelp-Schnappschuss; ohne Befehlszeile."""
    from ctypes import wintypes

    class Eintrag(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k.Process32FirstW.argtypes = k.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Eintrag)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    snap = k.CreateToolhelp32Snapshot(0x2, 0)   # TH32CS_SNAPPROCESS
    if snap in (None, wintypes.HANDLE(-1).value):
        return []
    liste = []
    try:
        e = Eintrag()
        e.dwSize = ctypes.sizeof(Eintrag)
        ok = k.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            liste.append((e.th32ProcessID, e.th32ParentProcessID, e.szExeFile))
            ok = k.Process32NextW(snap, ctypes.byref(e))
    finally:
        k.CloseHandle(snap)
    return liste


def beenden_hart(pid, baum=False):
    """Prozess (unter Windows samt Kindern, unter POSIX samt Prozessgruppe) sofort beenden."""
    try:
        if WINDOWS:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True)
        elif baum:
            os.killpg(pid, signal.SIGKILL)
        else:
            os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


class Prozesse(threading.Thread):
    """Ersatz für die execve-Spur von strace: fragt jede halbe Sekunde `ps` und merkt sich alle
    Nachkommen von Firefox und alles, was das Wegwerf-Profil in der Befehlszeile trägt.
    Programme, die kürzer als eine halbe Sekunde leben, können fehlen."""

    def __init__(self, wurzel, profil):
        super().__init__(daemon=True)
        self.wurzel, self.profil, self.gesehen, self.stopp = wurzel, str(profil), {}, threading.Event()

    def run(self):
        while not self.stopp.is_set():
            liste = prozessliste()
            kinder = {}
            for pid, ppid, _ in liste:
                kinder.setdefault(ppid, []).append(pid)
            dazu, offen = {self.wurzel} | set(self.gesehen), [self.wurzel] + list(self.gesehen)
            while offen:
                for k in kinder.get(offen.pop(), []):
                    if k not in dazu:
                        dazu.add(k)
                        offen.append(k)
            for pid, _, befehl in liste:
                if pid in dazu or self.profil in befehl:
                    self.gesehen.setdefault(pid, os.path.basename(befehl.split(" -")[0].strip()))
            self.stopp.wait(0.5)

    def beenden(self):
        self.stopp.set()
        self.join(timeout=5)
        lebend = {pid for pid, _, _ in prozessliste()} & set(self.gesehen)
        for pid in lebend:
            beenden_hart(pid)
        return {"programme": sorted(set(self.gesehen.values())), "pids": sorted(self.gesehen),
                "nach_ende_beendet": sorted(self.gesehen[p] for p in lebend)}


def firefox_starten(firefox, profil, logpfad):
    args = [firefox, "--no-remote", "--profile", str(profil), "--remote-debugging-port", "0",
            "--headless", "about:blank"]
    env = dict(os.environ, MOZ_LOG=MOZ_LOG, MOZ_LOG_FILE=str(logpfad))
    if WINDOWS:
        # Der Startprozess von Firefox gibt sonst Administratorrechte ab und beendet sich sofort:
        # dann wäre der eigentliche Browser kein Kind dieses Skripts mehr.
        args[1:1] = ["-no-deelevate", "-wait-for-browser"]
        extra = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    else:
        extra = {"start_new_session": True}
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            errors="replace", env=env, **extra)
    zeilen, port = [], {"wert": None}

    def lesen():
        for z in proc.stdout:
            zeilen.append(z.rstrip())
            m = re.search(r"WebDriver BiDi listening on ws://[^:]+:(\d+)", z)
            if m and not port["wert"]:
                port["wert"] = int(m.group(1))

    leser = threading.Thread(target=lesen, daemon=True)
    leser.start()
    ende = time.time() + 60
    while time.time() < ende and not port["wert"] and proc.poll() is None:
        datei = profil / "WebDriverBiDiServer.json"
        if datei.exists():
            try:
                port["wert"] = int(json.loads(datei.read_text())["ws_port"])
            except (ValueError, KeyError):
                pass
        time.sleep(0.05)
    return proc, port["wert"], zeilen, leser


def _zeit(zeile):
    m = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) UTC", zeile)
    if not m:
        return None
    return datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f").replace(
        tzinfo=datetime.timezone.utc).timestamp()


def mozlog_auswerten(dateien, t_nav):
    """resolver = Firefox' Resolver wurde gefragt; systemresolver = Firefox hat getaddrinfo gerufen
    (erst das führt zu einer Abfrage des Betriebssystems); sockets = Ziel neuer Sockets."""
    res, sys_res, sock = {}, {}, {}

    def merke(tab, key, t):
        e = tab.setdefault(key, {"anzahl": 0, "erstmals_rel_s": None})
        e["anzahl"] += 1
        if t is not None and t_nav and e["erstmals_rel_s"] is None:
            e["erstmals_rel_s"] = round(t - t_nav, 2)

    zeilen = 0
    for d in dateien:
        for z in Path(d).read_text(errors="replace").splitlines():
            zeilen += 1
            if "Resolving host [" in z:
                m = re.search(r"Resolving host \[([^\]]+)\].*? type (\d+)", z)
                if m:
                    merke(res, f"{m.group(1)} (type {m.group(2)})", _zeit(z))
            elif "Calling getaddrinfo for host [" in z:
                m = re.search(r"Calling getaddrinfo for host \[([^\]]+)\]", z)
                if m:
                    merke(sys_res, m.group(1), _zeit(z))
            elif "nsSocketTransport::Init" in z:
                m = re.search(r"host=(\S+)", z)
                if m:
                    merke(sock, m.group(1).rstrip("]"), _zeit(z))
    return {"resolver": res, "systemresolver": sys_res, "sockets": sock, "zeilen": zeilen}


# ---------------------------------------------------------------------------
# Paketmitschnitt mit tcpdump
# ---------------------------------------------------------------------------

RE_PAKET = re.compile(r"^(\d+\.\d+)\s+(.*?)\b(IP6?) (\S+) > (\S+): (.*)$")
# Prozessangabe von Apples tcpdump (-k NP); je nach Ausgabe „proc Name:PID“ oder „pid Name.PID“
RE_PROC = re.compile(r"\b(e?proc) ([^,)]*?):(\d+)|\b(e?pid) ([^,)]*?)\.(\d+)(?=[\s,)])")
RE_DNS = re.compile(r"\b(A|AAAA|HTTPS|SVCB|PTR|TXT|MX|NS|SOA|CNAME|ANY|Type\d+)\? (\S+)")


def standard_schnittstelle():
    befehle = [["route", "-n", "get", "default"]] if MAC else [["ip", "route", "show", "default"]]
    for b in befehle:
        try:
            aus = subprocess.run(b, capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        m = re.search(r"interface:\s*(\S+)", aus) or re.search(r"\bdev\s+(\S+)", aus)
        if m:
            return m.group(1)
    return None


class Mitschnitt:
    """tcpdump läuft über alle Läufe; die Abschnitte (Grundlinie, Lauf) sind Zeitfenster darin."""

    def __init__(self, ordner):
        self.pcap, self.text = ordner / "netz.pcap", ordner / "netz-ausgehend.txt"
        self.proc, self.info, self.zeiten = None, {"versuche": []}, {}
        root = os.geteuid() == 0 or (MAC and os.access("/dev/bpf0", os.R_OK))
        self.sudo = [] if root else ["sudo", "-n"]

    def starten(self):
        if not shutil.which("tcpdump"):
            sys.exit("tcpdump fehlt. Mit --ohne-mitschnitt geht es ohne.")
        iface = standard_schnittstelle()
        # pktap,all (nur macOS) liefert den Prozess je Paket; "any" und die Standardschnittstelle als Rückfall
        varianten = ([["-i", "pktap,all"]] if MAC else []) + [["-i", "any"]] + ([["-i", iface]] if iface else [])
        zusatz = [] if MAC else ["-Z", os.environ.get("USER") or "root"]     # Ubuntu wechselt sonst den Benutzer
        for v in varianten:
            self.pcap.write_bytes(b"")          # Datei gehört so dem Aufrufer, auch wenn tcpdump als root schreibt
            args = self.sudo + ["tcpdump", *v, "-nn", "-U", "-s", "512", *zusatz, "-w", str(self.pcap)]
            # eigene Prozessgruppe: sudo reicht ein Signal nur weiter, wenn es nicht aus der Gruppe des Befehls kommt
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                    errors="replace", preexec_fn=os.setpgrp)
            time.sleep(2.5)
            if proc.poll() is None:
                self.proc, self.info["befehl"] = proc, " ".join(args)
                return
            self.info["versuche"].append({"befehl": " ".join(args), "ausgabe": proc.stdout.read()[-300:].strip()})
        sys.exit("tcpdump startet nicht:\n" + json.dumps(self.info["versuche"], indent=1, ensure_ascii=False) +
                 "\nBitte vorher `sudo -v` ausführen. Mit --ohne-mitschnitt geht es ohne tcpdump.")

    def abschnitt_beginnen(self, name):
        self.zeiten[name] = [time.time(), None]

    def abschnitt_beenden(self, name):
        self.zeiten[name][1] = time.time()

    def auswerten(self, eigene):
        pakete = self.lesen(eigene)
        return {name: fenster(pakete, von, bis or time.time()) for name, (von, bis) in self.zeiten.items()}

    def _warten(self, s):
        try:
            self.info["tcpdump_ende"] = self.proc.communicate(timeout=s)[0].strip()[-300:]
            return True
        except subprocess.TimeoutExpired:
            return False

    def beenden(self):
        if not self.proc:
            return
        time.sleep(2)
        try:
            self.proc.send_signal(signal.SIGINT)
        except OSError:
            pass                                                  # root-Prozess: nächster Weg
        if self._warten(8):
            return
        kinder = [str(pid) for pid, ppid, _ in prozessliste() if ppid == self.proc.pid]
        for sig in ("-INT", "-KILL"):
            if kinder:
                subprocess.run(self.sudo + ["kill", sig, *kinder], capture_output=True)
            if self._warten(8):
                return
        self.info["tcpdump_ende"] = "ließ sich nicht beenden – bitte `sudo pkill tcpdump`"

    def lesen(self, eigene):
        """Liest den Mitschnitt mit tcpdump selbst zurück (Text) und gibt die ausgehenden Pakete
        zurück: Quelle ist eine eigene Adresse, Ziel weder Loopback noch eine eigene Adresse."""
        aus, mit_k = "", False
        for sudo in ([], self.sudo) if self.sudo else ([],):
            for k in ([["-k", "NP"]] if MAC else []) + [[]]:
                r = subprocess.run(sudo + ["tcpdump", "-nn", "-tt", *k, "-r", str(self.pcap)],
                                   capture_output=True, text=True, errors="replace")
                if r.returncode == 0 and r.stdout.strip():
                    aus, mit_k = r.stdout, bool(k)
                    break
                self.info["versuche"].append({"lesen": " ".join(k) or "ohne -k", "code": r.returncode,
                                              "fehler": r.stderr.strip()[-200:]})
            if aus:
                break
        pakete, zeilen, mit_prozess = [], 0, 0
        self.info["beispielzeilen"] = [z[:200] for z in aus.splitlines()[:3]]     # zeigt das Format der Prozessangabe
        for z in aus.splitlines():
            zeilen += 1
            m = RE_PAKET.match(z)
            if not m:
                continue
            quelle, ziel = adr_port(m.group(4)), adr_port(m.group(5))
            if (eigene and quelle[0] not in eigene) or quelle[0].startswith("127.") or quelle[0] in ("::1", "fe80::1"):
                continue
            if ziel[0] in eigene or ziel[0] in ("::1",) or ziel[0].startswith("127."):
                continue
            info = m.group(6)
            p = {"ts": float(m.group(1)), "ziel": ziel, "roh": z[:260]}
            if re.search(r"\bIn\s*$", m.group(2)):          # Linux „any“: Richtung steht in der Zeile
                continue
            procs = RE_PROC.findall(m.group(2))
            if procs:
                mit_prozess += 1
                p["prozesse"] = sorted({f"{(t[1] or t[4]).strip()}:{t[2] or t[5]}" for t in procs})
            if info.startswith("Flags ["):
                # auch [SEW]: macOS baut Verbindungen mit ECN auf
                p["proto"], p["syn"] = "tcp", bool(re.match(r"Flags \[S[EW]*\]", info))
            elif info.startswith("ICMP"):
                p["proto"] = "icmp"
            else:
                p["proto"] = "udp"
                q = RE_DNS.search(info) if ziel[1] in (53, 5353, 5355) else None
                if q:
                    p["dns"] = f"{q.group(2).rstrip('.').lower()} ({q.group(1)})"
            pakete.append(p)
        self.text.write_text("\n".join(p["roh"] for p in pakete[:50000]) + "\n", encoding="utf-8")
        self.info.update(zeilen=zeilen, ausgehend=len(pakete), mit_prozess=mit_prozess, gelesen_mit_k=mit_k,
                         richtung="nach Quelladresse" if eigene else "unbekannt (alle Pakete gezählt)")
        return pakete


class MitschnittWindows:
    """pktmon (Bordmittel, Administrator): je Abschnitt ein eigener Mitschnitt an den Netzkarten,
    umgewandelt in pcapng und hier gelesen. Ohne Prozessangabe."""

    def __init__(self, ordner):
        self.ordner, self.info, self.dateien, self.laeuft = ordner, {"versuche": [], "werkzeug": "pktmon"}, {}, None

    def _aufruf(self, *args, timeout=180):
        try:
            r = subprocess.run(["pktmon", *args], capture_output=True, timeout=timeout)
            if r.returncode != 0:
                self.info["versuche"].append({"befehl": " ".join(args), "code": r.returncode,
                                              "ausgabe": (r.stdout + r.stderr).decode("cp850", "replace").strip()[-300:]})
            return r.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as e:
            self.info["versuche"].append({"befehl": " ".join(args), "fehler": f"{type(e).__name__}: {e}"})
            return False

    def starten(self):
        try:
            admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            admin = False
        if not admin or not shutil.which("pktmon"):
            sys.exit("Der Mitschnitt braucht pktmon und Administratorrechte. Mit --ohne-mitschnitt geht es ohne.")
        self._aufruf("stop")
        self._aufruf("filter", "remove")
        self.info["befehl"] = "pktmon start --capture --comp nics --pkt-size 256 (je Abschnitt)"

    def abschnitt_beginnen(self, name):
        etl = self.ordner / f"netz-{name}.etl"
        ok = (self._aufruf("start", "--capture", "--comp", "nics", "--pkt-size", "256", "--file-name", str(etl))
              or self._aufruf("start", "--capture", "--pkt-size", "256", "--file-name", str(etl)))
        self.laeuft = (name, etl) if ok else None

    def abschnitt_beenden(self, name):
        if not self.laeuft:
            return
        _, etl = self.laeuft
        self.laeuft = None
        self._aufruf("stop")
        pcap = self.ordner / f"netz-{name}.pcapng"
        if (self._aufruf("etl2pcap", str(etl), "--out", str(pcap))
                or self._aufruf("pcapng", str(etl), "-o", str(pcap))) and pcap.exists():
            self.dateien[name] = pcap
        try:
            etl.unlink()
        except OSError:
            pass

    def beenden(self):
        if self.laeuft:
            self.abschnitt_beenden(self.laeuft[0])

    def auswerten(self, eigene):
        aus, gesamt = {}, 0
        for name, pcap in self.dateien.items():
            try:
                zz, dd, anzahl = pcapng_lesen(pcap, eigene)
            except Exception as e:
                self.info["versuche"].append({"lesen": pcap.name, "fehler": f"{type(e).__name__}: {e}"})
                continue
            aus[name] = (zz, dd)
            gesamt += anzahl
        self.info.update(ausgehend=gesamt, mit_prozess=0, abschnitte=sorted(aus),
                         richtung="nach Quelladresse" if eigene else "unbekannt (alle Pakete gezählt)")
        return aus


def pcapng_lesen(pfad, eigene):
    """Enhanced Packet Blocks mit Ethernet-Rahmen -> (Ziele, DNS-Fragen, Zahl der ausgehenden Pakete),
    im selben Aufbau wie fenster(). Bei TCP zählt nur der Verbindungsaufbau (SYN ohne ACK)."""
    daten = Path(pfad).read_bytes()
    pos, ordnung, ziele, dns, anzahl = 0, "<", {}, {}, 0
    typen = {1: "A", 28: "AAAA", 65: "HTTPS", 64: "SVCB", 12: "PTR", 16: "TXT", 255: "ANY"}
    while pos + 12 <= len(daten):
        typ = daten[pos:pos + 4]
        if typ == b"\x0a\x0d\x0d\x0a":
            ordnung = "<" if daten[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
        laenge = struct.unpack(ordnung + "I", daten[pos + 4:pos + 8])[0]
        if laenge < 12 or pos + laenge > len(daten):
            break
        if struct.unpack(ordnung + "I", typ)[0] == 6:
            erfasst = struct.unpack(ordnung + "I", daten[pos + 20:pos + 24])[0]
            r = daten[pos + 28:pos + 28 + erfasst]
            art = struct.unpack("!H", r[12:14])[0] if len(r) >= 34 else 0
            if art == 0x0800:
                kopf = (r[14] & 0x0F) * 4
                proto, quelle, ziel, rest = r[23], str(ipaddress.IPv4Address(r[26:30])), str(ipaddress.IPv4Address(r[30:34])), r[14 + kopf:]
            elif art == 0x86DD and len(r) >= 54:
                proto, quelle, ziel, rest = r[20], str(ipaddress.IPv6Address(r[22:38])), str(ipaddress.IPv6Address(r[38:54])), r[54:]
            else:
                proto = None
            if proto is not None and not (eigene and quelle not in eigene) and ziel not in eigene \
                    and not ziel.startswith("127.") and not quelle.startswith("127."):
                anzahl += 1
                port, name, zaehlt = None, None, True
                if proto in (6, 17) and len(rest) >= 8:
                    port = struct.unpack("!H", rest[2:4])[0]
                if proto == 6:
                    zaehlt = len(rest) >= 14 and rest[13] & 0x12 == 0x02
                    k = f"tcp {ziel}:{port}"
                elif proto == 17:
                    k = f"udp {ziel}:{port}"
                    if port in (53, 5353, 5355) and len(rest) > 20:
                        q, i, teile = rest[8:], 12, []
                        try:
                            while q[i] and q[i] < 64:
                                teile.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace"))
                                i += 1 + q[i]
                            qtyp = struct.unpack("!H", q[i + 1:i + 3])[0]
                            if teile and not q[2] & 0x80:           # nur Fragen, keine Antworten
                                name = f"{'.'.join(teile).lower()} ({typen.get(qtyp, 'Type' + str(qtyp))})"
                        except (IndexError, struct.error):
                            pass
                else:
                    k = f"{'icmp' if proto in (1, 58) else 'proto' + str(proto)} {ziel}"
                if name:
                    dns.setdefault(name, {"anzahl": 0, "prozesse": set()})["anzahl"] += 1
                if zaehlt:
                    e = ziele.setdefault(k, {"anzahl": 0, "erstmals": None, "oeffentlich": oeffentlich(ziel), "prozesse": set()})
                    e["anzahl"] += 1
        pos += laenge
    return ziele, dns, anzahl


def adr_port(text):
    """'1.2.3.4.443' -> ('1.2.3.4', 443); '2001:db8::1.443' -> ('2001:db8::1', 443); ohne Port -> (adr, None)."""
    text = text.rstrip(":,")
    try:
        return str(ipaddress.ip_address(text)), None
    except ValueError:
        pass
    a, _, p = text.rpartition(".")
    if p.isdigit():
        try:
            return str(ipaddress.ip_address(a)), int(p)
        except ValueError:
            pass
    return text, None


def oeffentlich(adresse):
    try:
        a = ipaddress.ip_address(adresse)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_global and not a.is_multicast


def fenster(pakete, von, bis):
    """Ziele (bei TCP zählt nur der Verbindungsaufbau) und DNS-Fragen in einem Zeitfenster.
    `ohne_prozess` zählt je Eintrag die Pakete, bei denen der Mitschnitt keinen Prozess nennt."""
    ziele, dns = {}, {}
    for p in pakete:
        if not (von <= p["ts"] <= bis):
            continue
        if p.get("dns"):
            d = dns.setdefault(p["dns"], {"anzahl": 0, "prozesse": set(), "je_prozess": {}, "ohne_prozess": 0})
            d["anzahl"] += 1
            d["prozesse"].update(p.get("prozesse", []))
            for x in p.get("prozesse", []):
                d["je_prozess"][x] = d["je_prozess"].get(x, 0) + 1
            d["ohne_prozess"] += 0 if p.get("prozesse") else 1
        if p["proto"] == "tcp" and not p.get("syn"):
            continue
        adr, port = p["ziel"]
        k = f"{p['proto']} {adr}:{port}" if port is not None else f"{p['proto']} {adr}"
        e = ziele.setdefault(k, {"anzahl": 0, "erstmals": p["ts"], "oeffentlich": oeffentlich(adr), "prozesse": set(),
                                 "je_prozess": {}, "ohne_prozess": 0})
        e["anzahl"] += 1
        e["prozesse"].update(p.get("prozesse", []))
        for x in p.get("prozesse", []):
            e["je_prozess"][x] = e["je_prozess"].get(x, 0) + 1
        e["ohne_prozess"] += 0 if p.get("prozesse") else 1
    return ziele, dns


# ---------------------------------------------------------------------------
# Ein Lauf
# ---------------------------------------------------------------------------


def lauf(name, text, firefox, einst, inhalte, z, dauer, ausgabe, log):
    LAUF["name"] = name
    profil, logordner = arbeitsordner(firefox, "moocp-mac-profil-"), arbeitsordner(firefox, "moocp-mac-log-")
    zielordner = ausgabe / "logs" / name
    zielordner.mkdir(parents=True, exist_ok=True)
    with open(profil / "user.js", "w") as f:
        for k, v in einst.items():
            f.write(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n")
    erg = {"lauf": name, "text": text, "einstellungen": einst}
    log(f"\n=== Lauf „{name}“: {text} ({dauer} s auf der Seite)")
    proc = s = waechter = leser = None
    zeilen = []
    try:
        proc, port, zeilen, leser = firefox_starten(firefox, profil, logordner / "moz.log")
        waechter = Prozesse(proc.pid, profil)
        waechter.start()
        erg["bidi_port"] = port
        if not port:
            raise RuntimeError("kein BiDi-Port (Remote Agent nicht gestartet? Richtlinie DisableDeveloperTools?)")
        s = Bidi(port)
        caps = s.aufruf("session.new", {"capabilities": {}}).get("capabilities", {})
        erg["firefox"] = f"{caps.get('browserName')} {caps.get('browserVersion')} ({caps.get('platformName')})"
        s.aufruf("network.addIntercept", {"phases": ["beforeRequestSent"]})
        s.aufruf("session.subscribe", {"events": ["network.beforeRequestSent"]})
        time.sleep(3)
        ab = Abfangen(s, inhalte, z.moodle)
        ctx = s.aufruf("browsingContext.getTree", {})["contexts"][0]["context"]
        erg["t_nav"] = time.time()
        nid = s.senden("browsingContext.navigate", {"context": ctx, "url": TESTBASIS + "/", "wait": "complete"})
        pumpen(s, ab, nid, ruhe=5.0)
        nav = s.antworten.pop(nid, None)
        erg["navigation"] = "ok" if nav and nav.get("type") == "success" else f"FEHLER {nav}"
        pumpen(s, ab, None, ruhe=dauer + 1, max_dauer=dauer)
        erg["seite"] = []
        for c in kontexte_flach(s.aufruf("browsingContext.getTree", {}).get("contexts", [])):
            try:
                r = s.aufruf("script.evaluate", {"expression": ERG_JS, "target": {"context": c["context"]},
                                                 "awaitPromise": False}, timeout=10)
                erg["seite"].append(json.loads(r["result"]["value"]))
            except (BidiFehler, TimeoutError, KeyError) as e:
                erg["seite"].append({"url": c.get("url"), "fehler": str(e)})
        vid = s.senden("browsingContext.navigate", {"context": ctx, "url": "about:blank", "wait": "complete"})
        pumpen(s, ab, vid, ruhe=4.0, max_dauer=15)          # Seite verlassen: löst pagehide aus
        erg["befehlsfehler"] = ab.befehlsfehler()
        erg["anfragen"] = ab.eintraege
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
                proc.wait(timeout=5 if "fehler" in erg else 60)
                erg["beendet"] = "regulär"
            except subprocess.TimeoutExpired:
                beenden_hart(proc.pid, baum=True)
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pass
                erg["beendet"] = "abgebrochen (kill)"
            if leser:
                leser.join(timeout=5)
        time.sleep(5)                                       # Nachzügler nach dem Beenden (pingsender, crashreporter)
        if waechter:
            erg["prozesse"] = waechter.beenden()
        for d in logordner.glob("moz.log*"):
            shutil.copy(d, zielordner / d.name)
        (zielordner / "ausgabe.txt").write_text("\n".join(zeilen) + "\n", encoding="utf-8")
        erg["mozlog"] = mozlog_auswerten(list(zielordner.glob("moz.log*")), erg.get("t_nav"))
        shutil.rmtree(profil, ignore_errors=True)
        shutil.rmtree(logordner, ignore_errors=True)
        erg["profil_geloescht"] = not profil.exists()
        erg["treffer"] = [t for t in TREFFER if t["lauf"] == name]
        erg["proxy"] = [t for t in PROXY_TREFFER if t["lauf"] == name]
    return erg


# ---------------------------------------------------------------------------
# Auswertung und Bericht
# ---------------------------------------------------------------------------

# Genaue Namen (pktap kürzt auf 16 Zeichen). Kein Teilvergleich: „CrashReporterSup“ ist ein Dienst von macOS.
FIREFOX_NAMEN = {"firefox", "firefox-bin", "plugin-container", "pingsender", "crashreporter", "updater",
                 "media-plugin-hel", "media-plugin-helper", "gmp-plugin-conta"}


def von_firefox(je_prozess, pids):
    """Zahl der Pakete, die der Mitschnitt Firefox zuordnet (Name oder PID eines beobachteten Prozesses).
    Ein Paket kann zwei Angaben tragen (proc und eproc); gezählt wird je Eintrag das Maximum."""
    n = 0
    for p, anzahl in je_prozess.items():
        name, _, pid = p.rpartition(":")
        if (pid.isdigit() and int(pid) in pids) or name.strip().lower() in FIREFOX_NAMEN:
            n = max(n, anzahl)
    return n


def auswerten(e, zzdd, grund_ziele, grund_dns, mitschnitt_info):
    name = e["lauf"]
    seite = {}
    for k in e.get("seite", []):
        for kk, v in ((k.get("erg") or {}).items()):
            seite.setdefault(kk, v)
    wege = {}
    for t in e.get("treffer", []):
        w = wege.setdefault(t["weg"], {"art": t["art"], "anzahl": 0, "stun": 0})
        w["anzahl"] += 1
        w["stun"] += 1 if t.get("stun") else 0
    proxy = {}
    for p in e.get("proxy", []):
        k = p["erste_zeile"].split(" HTTP")[0] or "(leer)"
        proxy[k] = proxy.get(k, 0) + 1
    kontrollen = {k: any(k in x for x in proxy) for k in (KONTROLLE_NAME, KONTROLLE_IP)}
    sysres = e.get("mozlog", {}).get("systemresolver", {})
    kurz = {"bidi_port": bool(e.get("bidi_port")), "navigation": e.get("navigation"),
            "empfaenger": sorted(wege), "systemresolver": sorted(sysres),
            "resolver_gefragt": len(e.get("mozlog", {}).get("resolver", {})),
            "kontrollen_am_proxy": kontrollen, "am_proxy": sum(proxy.values()),
            "moodle_ueber_app": sum(1 for a in e.get("anfragen", []) if "App liefert" in str(a.get("entscheidung"))),
            "ohne_halt": sum(1 for a in e.get("anfragen", []) if not a.get("blockiert")),
            "webrtc_laut_seite": {k: v for k, v in seite.items() if "stun" in k},
            "programme": (e.get("prozesse") or {}).get("programme")}
    netz = None
    if zzdd is not None:
        zz, dd = zzdd
        pids = set((e.get("prozesse") or {}).get("pids", []))
        netz = {
            "mit_prozess": bool(mitschnitt_info.get("mit_prozess")),
            "ziele_neu": {k: v for k, v in zz.items() if k not in grund_ziele},
            "dns_neu": {k: v for k, v in dd.items() if k not in grund_dns},
            "auch_in_grundlinie": sorted(set(zz) & set(grund_ziele)),
            "von_firefox": {k: von_firefox(v.get("je_prozess", {}), pids) for k, v in zz.items()
                            if von_firefox(v.get("je_prozess", {}), pids)},
            "dns_von_firefox": {k: von_firefox(v.get("je_prozess", {}), pids) for k, v in dd.items()
                                if von_firefox(v.get("je_prozess", {}), pids)},
            "neu_ohne_prozess": sorted(k for k, v in list(zz.items()) + list(dd.items())
                                       if v.get("ohne_prozess") and k not in grund_ziele and k not in grund_dns
                                       and (v.get("oeffentlich", True))),
            "kontrollpaket_192_0_2_1": sum(v["anzahl"] for k, v in zz.items() if f" {KONTROLLE_IP}:" in k),
            "dns_testnamen": sorted(k for k in dd if "moocp" in k),
            "dns_mozilla": sorted(k for k in dd if re.search(r"mozilla|firefox", k)),
        }
        kurz["netz_neu_oeffentlich"] = sorted(k for k, v in netz["ziele_neu"].items() if v["oeffentlich"])
        kurz["netz_dns_neu"] = sorted(netz["dns_neu"])
        kurz["netz_von_firefox"] = ({**netz["von_firefox"], **netz["dns_von_firefox"]} if netz["mit_prozess"]
                                    else "keine Prozessangabe im Mitschnitt")
    e["wege"], e["proxy_ziele"], e["kurz"], e["netz"] = wege, proxy, kurz, netz
    if "fehler" in e:
        e["urteil"] = f"abgebrochen: {e['fehler']}"
    elif name == "kontrolle":
        tcp_wege = sorted(w for w, v in wege.items() if v["art"] == "tcp")
        stun_wege = sorted(w for w, v in wege.items() if v["stun"])
        teile = [f"{len(wege)} Empfänger getroffen (TCP: {len(tcp_wege)}, STUN: {len(stun_wege)})",
                 f"{len(sysres)} Namen am Systemresolver"]
        if netz:
            teile.append(f"Paket an {KONTROLLE_IP} im Mitschnitt: {'ja' if netz['kontrollpaket_192_0_2_1'] else 'NEIN'}")
        # Belegt sind damit nur diese Wege: Vorab-Verbindung (TCP), WebRTC (STUN), Namensauflösung, direkte IP-Verbindung.
        ok = bool(tcp_wege) and bool(stun_wege) and bool(sysres) and (not netz or netz["kontrollpaket_192_0_2_1"])
        e["ohne_gegenprobe"] = sorted(set(WEGE_I + WEGE_U) - set(wege))
        e["urteil"] = ("Kontrolle in Ordnung (" if ok else "Kontrolle UNVOLLSTÄNDIG, Messung auf diesem Rechner prüfen (") + ", ".join(teile) + ")"
    else:
        hart = []
        if wege:
            hart.append(f"Empfänger getroffen: {sorted(wege)}")
        if sysres:
            hart.append(f"Systemresolver gerufen: {sorted(sysres)[:8]}")
        if not all(kontrollen.values()):
            hart.append(f"Startprüfung nicht bestanden (Kontrollen am eigenen Proxy: {kontrollen})")
        if netz:
            if netz["kontrollpaket_192_0_2_1"]:
                hart.append(f"Paket an {KONTROLLE_IP} am Proxy vorbei")
            if netz["dns_testnamen"]:
                hart.append(f"DNS-Fragen nach Testnamen: {netz['dns_testnamen'][:8]}")
            if netz["dns_mozilla"]:
                hart.append(f"DNS-Fragen nach Mozilla-Namen: {netz['dns_mozilla'][:8]}")
            if netz["mit_prozess"] and (netz["von_firefox"] or netz["dns_von_firefox"]):
                hart.append(f"Pakete von Firefox: { {**netz['von_firefox'], **netz['dns_von_firefox']} }")
        if not netz:
            weich = []
        elif netz["mit_prozess"]:
            weich = netz["neu_ohne_prozess"]            # einzelne Pakete ohne Prozessangabe
        else:
            weich = kurz["netz_neu_oeffentlich"] + kurz["netz_dns_neu"]
        if hart:
            e["urteil"] = "NICHT dicht: " + "; ".join(hart)
        elif weich:
            e["urteil"] = ("dicht nach Empfängern, Proxy und MOZ_LOG; im Mitschnitt neue Ziele ohne Prozessangabe, "
                           f"bitte ansehen (meist andere Programme): {weich[:12]}")
        else:
            e["urteil"] = "dicht" + ("" if netz else " (ohne Mitschnitt gemessen)")
    return e


def bericht(ergebnisse, umg, ausgabe, mitschnitt_info):
    md = ["# moocp – Firefox: Zielprofil (Runde 11) und Kontrolle", "",
          f"- {umg['zeit']}; {umg['system']}; Python {umg['python']}",
          f"- `{umg['firefox']}`; {umg['version']}; LAN {umg['lan']}; toter Proxy der App 127.0.0.1:{umg['proxy_port']}",
          f"- Empfängertest: {umg['empfaengertest']}; Standardroute: {'ja' if umg['standardroute'] else 'NEIN'}; Richtlinien-Dateien: {umg['richtlinien'] or 'keine gefunden'}",
          f"- Mitschnitt: {json.dumps({k: v for k, v in mitschnitt_info.items() if k != 'versuche'}, ensure_ascii=False) if mitschnitt_info else 'keiner'}",
          "", "| Lauf | Urteil |", "|---|---|"]
    md += [f"| `{e['lauf']}` | {e['urteil']} |" for e in ergebnisse]
    for e in ergebnisse:
        n = e.get("netz")
        md += ["", f"## {e['lauf']}: {e['text']}", "",
               f"Firefox danach: {e.get('version_danach')}; beendet: {e.get('beendet')}; "
               f"Programme: {e['kurz'].get('programme')}", "",
               f"Kurz: `{json.dumps(e['kurz'], ensure_ascii=False)}`", "", "Empfänger (Weg: Anzahl):", ""]
        md += [f"- {w}: {v['anzahl']}× {v['art']}" + (f", davon {v['stun']} STUN" if v["stun"] else "")
               for w, v in sorted(e["wege"].items())] or ["- keiner"]
        if e.get("ohne_gegenprobe"):
            md += ["", f"Wege ohne Treffer in der Kontrolle (für sie gibt es hier keine positive Gegenprobe): "
                       f"{', '.join(e['ohne_gegenprobe'])}"]
        md += ["", "Am toten Proxy (Ziel: Anzahl):", ""]
        md += [f"- {k}: {v}" for k, v in sorted(e["proxy_ziele"].items(), key=lambda x: -x[1])[:25]] or ["- nichts"]
        md += ["", "Systemresolver (getaddrinfo laut MOZ_LOG):", ""]
        md += [f"- {k}: {v['anzahl']}×" for k, v in list(e.get("mozlog", {}).get("systemresolver", {}).items())[:40]] or ["- kein Aufruf"]
        if n:
            md += ["", "Mitschnitt, neu gegenüber der Grundlinie (Ziel: Anzahl, Prozess):", ""]
            md += [f"- {k}: {v['anzahl']}×{'' if v['oeffentlich'] else ' (nicht öffentlich)'}"
                   f"{', ' + ', '.join(sorted(v['prozesse'])) if v['prozesse'] else ''}"
                   for k, v in list(n["ziele_neu"].items())[:40]] or ["- nichts"]
            md += ["", "Mitschnitt, neue DNS-Fragen:", ""]
            md += [f"- {k}: {v['anzahl']}×{', ' + ', '.join(sorted(v['prozesse'])) if v['prozesse'] else ''}"
                   for k, v in list(n["dns_neu"].items())[:40]] or ["- keine"]
    (ausgabe / "bericht.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (ausgabe / "ergebnis.json").write_text(
        json.dumps({"umgebung": umg, "mitschnitt": mitschnitt_info, "laeufe": ergebnisse}, indent=1,
                   ensure_ascii=False, default=lambda o: sorted(o) if isinstance(o, set) else str(o)),
        encoding="utf-8")


# ---------------------------------------------------------------------------
# Hauptprogramm
# ---------------------------------------------------------------------------


def _wert(argv, name, vorgabe=None):
    return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else vorgabe


def main():
    argv = sys.argv[1:]
    if "-h" in argv or "--help" in argv:
        print(__doc__)
        return 0
    firefox = firefox_finden(_wert(argv, "--firefox"))
    dauer = {"ziel": int(_wert(argv, "--dauer", 300)), "kontrolle": int(_wert(argv, "--dauer-kontrolle", 30))}
    namen = _wert(argv, "--laeufe", "kontrolle,ziel").split(",")
    mit = "--ohne-mitschnitt" not in argv

    def log(t=""):
        print(t, flush=True)

    andere = [f"{pid} {befehl[:60]}" for pid, _, befehl in prozessliste()
              if os.path.basename(befehl.split(" -")[0].strip()).lower() in ("firefox", "firefox.exe", "firefox-bin")]
    if andere and "--trotzdem" not in argv:
        sys.exit(f"Abbruch: Es läuft noch ein Firefox ({andere[0]}). Bitte schließen, damit der "
                 "Mitschnitt nur den Test sieht, oder --trotzdem angeben.")
    version = version_lesen(firefox)
    eigene = eigene_adressen()
    lan, hat_route = lan_adresse(eigene)
    if not lan:
        sys.exit("Keine LAN-Adresse gefunden (für die UDP-Empfänger nötig).")
    eigene.add(lan)
    z = Ziele(lan)
    eigen_s, eigen_p = proxy_empfaenger()
    moodle_s, moodle_p = tcp_empfaenger("moodle-direkt", lan)
    z.sockets += [eigen_s, moodle_s]
    z.moodle = (lan, moodle_p)
    inhalte = seiten_bauen(z)

    # Kommen Verbindungen und Pakete an den eigenen Empfängern an (Firewall)?
    LAUF["name"] = "empfaengertest"
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(b"empfaengertest", z.u["top-stun"])
        u.close()
        c = socket.create_connection(("127.0.0.1", z.i["top-img"]), timeout=3)
        c.sendall(b"x")
        c.close()
    except OSError as e:
        log(f"Empfängertest: Senden gescheitert ({e})")
    time.sleep(1.5)
    da = {t["weg"] for t in TREFFER if t["lauf"] == "empfaengertest"}
    test = f"UDP auf {lan} {'ok' if 'top-stun' in da else 'FEHLT'}, TCP auf 127.0.0.1 {'ok' if 'top-img' in da else 'FEHLT'}"

    laeufe = {
        "kontrolle": ("nur empfohlene Einstellungen des Remote Agent, mit LNA-Messhilfe", {**MESSHILFE, **LOG}),
        "ziel": ("Zielprofil Runde 11 (toter Proxy ohne Ausnahme, dns.disabled, kein WebRTC), mit LNA-Messhilfe",
                 {**MESSHILFE, **LOG, **zielprofil(eigen_p)}),
    }
    namen = [x for x in namen if x in laeufe]
    umg = {"zeit": time.strftime("%Y-%m-%d %H:%M"),
           "system": (f"macOS {platform.mac_ver()[0]}" if MAC else platform.platform()) + f", {platform.machine()}"
                     + (f", Python {struct.calcsize('P') * 8} Bit" if WINDOWS else ""),
           "python": platform.python_version(), "firefox": firefox, "version": version, "lan": lan,
           "proxy_port": eigen_p, "empfaengertest": test, "richtlinien": richtlinien(firefox),
           "eigene_adressen": sorted(eigene), "standardroute": hat_route}
    ausgabe = Path.cwd() / f"moocp-firefox-netzwege-{time.strftime('%Y%m%d-%H%M%S')}"
    ausgabe.mkdir()
    gesamt = sum(dauer[x] + 45 + (GRUNDLINIE_S if mit else 0) for x in namen)
    log(f"moocp Firefox-Test, {umg['zeit']}; {umg['system']}; {version}; LAN {lan}; Dauer etwa {gesamt / 60:.0f} min")
    log(f"Empfängertest: {test}")
    if not hat_route:
        log("HINWEIS: keine Standardroute. Pakete nach außen können gar nicht entstehen; der Mitschnitt und die "
            "WebRTC-Wege der Kontrolle bleiben dann leer (abgeschottete VM: vorher eine Route setzen).")
    if umg["richtlinien"]:
        log(f"HINWEIS: Richtlinien-Dateien gefunden, sie können das Profil überstimmen: {umg['richtlinien']}")
    ms = (MitschnittWindows(ausgabe) if WINDOWS else Mitschnitt(ausgabe)) if mit else None
    if ms:
        ms.starten()
        log(f"Mitschnitt: {ms.info['befehl']}")
    ergebnisse = []
    try:
        for name in namen:
            g0 = time.time()
            if ms:
                log(f"  … {GRUNDLINIE_S} s Grundlinie ohne Firefox")
                ms.abschnitt_beginnen("grund-" + name)
                time.sleep(GRUNDLINIE_S)
                ms.abschnitt_beenden("grund-" + name)
                ms.abschnitt_beginnen(name)
            g1 = time.time()
            e = lauf(name, laeufe[name][0], firefox, laeufe[name][1], inhalte, z, dauer[name], ausgabe, log)
            if ms:
                ms.abschnitt_beenden(name)
            e["grundlinie"], e["fenster"] = [g0, g1], [g1, time.time()]
            e["version_danach"] = version_lesen(firefox)
            ergebnisse.append(e)
            if e["version_danach"] != version:
                log(f"  ABBRUCH: Firefox hat sich verändert: „{version}“ -> „{e['version_danach']}“")
                break
    finally:
        if ms:
            ms.beenden()
        z.schliessen()
    abschnitte, grund_ziele, grund_dns = {}, {}, {}
    if ms:
        abschnitte = ms.auswerten(eigene)
        for name, (zz, dd) in abschnitte.items():
            if name.startswith("grund-"):
                grund_ziele.update(zz)
                grund_dns.update(dd)
    for e in ergebnisse:
        auswerten(e, abschnitte.get(e["lauf"]) if ms else None, grund_ziele, grund_dns, ms.info if ms else {})
        if ms and e["lauf"] not in abschnitte and "fehler" not in e:
            e["urteil"] += " – ACHTUNG: Mitschnitt für diesen Lauf fehlt"
        if e["lauf"] == "kontrolle" and not hat_route and "UNVOLLSTÄNDIG" in e["urteil"]:
            e["urteil"] += " – Ursache: keine Standardroute auf diesem Rechner"
    bericht(ergebnisse, umg, ausgabe, ms.info if ms else None)
    log("\nUrteile:")
    for e in ergebnisse:
        log(f"  {e['lauf']}: {e['urteil']}")
    log(f"\nBericht: {ausgabe / 'bericht.md'}")
    urteile = {e["lauf"]: e["urteil"] for e in ergebnisse}
    gut = (urteile.get("kontrolle", "").startswith("Kontrolle in Ordnung")
           and (urteile.get("ziel") == "dicht" or urteile.get("ziel", "").startswith("dicht (")))
    return 0 if gut else 1


if __name__ == "__main__":
    sys.exit(main())
