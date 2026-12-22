#!/usr/bin/env python3
"""
moocp – Gegenprobe 3 mit Chrome und Edge, unter Windows, Linux und macOS (Stand main nach #543).
macOS: Richtlinien-Läufe schreiben /Library/Managed Preferences/<Kennung>.plist und brauchen sudo ohne Passwort.

Gegenüber Gegenprobe 2 bildet der Lauf main den Ablauf nach #543 nach (lib/moodle/cdp_adapter.dart,
Stand 2456f9d): Target.setAutoAttach zusätzlich auf Browserebene (waitForDebuggerOnStart, Filter page),
jedes neue Fenster außer der eigenen Seite wird mit Target.closeTarget geschlossen, und das
Init-Skript macht window.open wirkungslos. Mit --vor543 läuft main wie vor #543 (Kontrolle: mit
einer Popup-Richtlinie müssen dann wieder STUN-Pakete aus Popups ankommen).
Neue Popup-Wege, die window.open nicht brauchen: Verweis und Formular mit target=_blank, per Skript
ausgelöst, und window.open aus einem leeren Rahmen geholt.

Misst, welche Netzwege der Browser eines Bildschirmfotos offen lässt, mit den Schaltern
aus moocp main nach #528 (lib/plattform/browser_art.dart, _netzSchalter) und dem Ablauf aus
lib/moodle/cdp_adapter.dart (netzAbriegeln):

  1. --proxy-server=<toter Proxy>, --proxy-bypass-list=<-loopback>,
     --force-webrtc-ip-handling-policy=disable_non_proxied_udp,
     --disable-features=DnsOverHttps,IsolateSandboxedIframes,
     --host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1
  2. Page.addScriptToEvaluateOnNewDocument (RTCPeerConnection entfernen) in der Seite und in
     jedem angehängten Rahmen (Target.setAutoAttach, waitForDebuggerOnStart)
  3. Startprüfung: Anfrage an einen erfundenen Namen unter .invalid muss am toten Proxy ankommen
  4. Fetch.enable auf Browser-Ebene, erst danach die Testseite

Läufe je Browser:
  vor528  Kontrolle: Schalter von moocp vor #528, ohne Proxy. Hier MÜSSEN Wege offen sein,
          sonst misst das Skript auf diesem Rechner nicht richtig.
  main    Schalter und Ablauf wie main nach #528. Erwartung: kein Empfänger getroffen,
          kein Name aufgelöst, keine Verbindung außer zum toten Proxy.

Testseite und Empfänger kommen aus moocp_firefox_test5.py, Abfangen und NetLog-Auswertung aus
moocp_chrome_gegenprobe.py (beide im selben Ordner). Neu sind WebRTC-Wege aus about:blank-Rahmen,
srcdoc- und data:-Rahmen und aus Popups (ohne und mit Nutzergeste).

Nur Python-Standardbibliothek, keine Administratorrechte, ändert nichts am System; das Profil
ist ein Wegwerf-Ordner. Aufruf:
    Windows:  py moocp_chrome_gegenprobe2.py
    Linux:    python3 moocp_chrome_gegenprobe2.py
Stufe 2 (ändert das System, deshalb nur auf Wunsch und nur in einer Test-VM; braucht Administratorrechte):
    --richtlinien   zusätzliche Läufe wie main, aber mit einer Browser-Richtlinie (Windows: Registrierung
                    unter HKLM/SOFTWARE/Policies; wird nach jedem Lauf wieder entfernt):
        proxy-fest  ProxySettings mit festem fremdem Proxy. Erwartung: Die Startprüfung scheitert,
                    moocp bräche ab. Gemessen wird, was bis dahin am fremden Proxy ankommt.
        proxy-pac   ProxySettings mit PAC-Datei, die nur *.moocp-fremd.invalid zum fremden Proxy schickt.
        popups      DefaultPopupsSetting = 1 (Popups überall erlaubt)
        popups-url  PopupsAllowedForUrls für die Adresse der Testseite
    --mitschnitt    je Lauf ein Paketmitschnitt mit pktmon (Windows-Bordmittel) als Ersatz für tcpdump:
                    Was hat den Rechner über die Netzkarte verlassen? Ohne Zuordnung zu Prozessen.
Schalter:
    --chrome PFAD, --edge PFAD   Programm vorgeben (sonst Suche)
    --nur chrome|edge            nur einen Browser
    --laeufe vor528,main         Auswahl der Läufe (auch proxy-fest, proxy-pac, popups, popups-url)
    --dauer 10                   Sekunden auf der Testseite
    --leerlauf 20                Sekunden Leerlauf am Ende des Laufs main (Hintergrundverkehr)
    --ohne-sandbox               --no-sandbox anhängen (nur für Container, nie unter Windows nötig)
    --plus=SCHALTER              weiteren Browser-Schalter an den Lauf main hängen (mehrfach möglich),
                                 z. B. --plus=--block-new-web-contents; das ist dann nicht mehr der Stand von moocp
    --umgebung                   nur die Umgebung zeigen, keinen Browser starten
    --vor543                     Läufe im Modus main mit dem Ablauf vor #543 (Kontrolle der Popup-Messung)
    --mit-kontrolle543           jeden Richtlinien-Lauf zweimal: nach #543 und als Kontrolle vor #543
Ergebnisse: ./moocp-chrome-ergebnis-3-<Zeitstempel>/ (bericht.md, ergebnis.json, logs/)
Rückgabewert: 0, wenn der Selbsttest stimmt, jede Kontrolle Treffer hat und jeder Lauf main dicht ist
(das Popup mit Nutzergeste zählt nicht); sonst 1.
"""

import ctypes
import html
import ipaddress
import importlib.util
import json
import os
import platform
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

WINDOWS = os.name == "nt"
MAC = sys.platform == "darwin"
HIER = Path(__file__).resolve().parent


def _laden(name):
    spec = importlib.util.spec_from_file_location(name, HIER / f"{name}.py")
    modul = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modul)
    return modul


g1 = _laden("moocp_chrome_gegenprobe")
t5, t2 = g1.t5, g1.t2
TESTHOST, FREMD = t5.TESTHOST, t5.FREMD
BREITE, HOEHE = 1280, 900
ANLAUFGRENZE = 30   # Sekunden, wie anlaufgrenze in lib/moodle/gesteuerter_browser.dart

# lib/plattform/browser_art.dart, schalter() für BrowserZweck.aufnahme; None = --user-data-dir
GRUND_SCHALTER = [
    "--headless=new", "--remote-debugging-pipe", None,
    "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync",
    "--disable-default-apps", "--disable-component-update",
    "--disable-background-networking", "--mute-audio", "--hide-scrollbars",
    f"--window-size={BREITE},{HOEHE}",
]


def netz_schalter(proxy):
    """lib/plattform/browser_art.dart, _netzSchalter (main nach #528)."""
    return [
        f"--proxy-server={proxy}",
        "--proxy-bypass-list=<-loopback>",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-features=DnsOverHttps,IsolateSandboxedIframes",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
    ]


# lib/moodle/cdp_adapter.dart, _webrtcEntfernen und _autoAnhaengen
WEBRTC_ENTFERNEN = """
for (const n of ['RTCPeerConnection', 'webkitRTCPeerConnection']) {
  try {
    delete globalThis[n];
    Object.defineProperty(globalThis, n, {value: undefined, configurable: false, writable: false});
  } catch (e) {}
}"""
AUTO_ANHAENGEN = {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True}
# Stand nach #543 (2456f9d): window.open wirkungslos, Anhängen auf Browserebene nur für Seiten
WEBRTC_ENTFERNEN_543 = WEBRTC_ENTFERNEN + """
try {
  Object.defineProperty(globalThis, 'open', {value: () => null, configurable: false, writable: false});
} catch (e) {}"""
FENSTER_ANHAENGEN = {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True,
                     "filter": [{"type": "page"}, {"exclude": True}]}
STAND = {"543": True}
ABFANGEN = {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}

# ---------------------------------------------------------------------------
# Zusätzliche WebRTC-Wege: about:blank-, srcdoc- und data:-Rahmen, Popups
# ---------------------------------------------------------------------------

# Weg -> (Schlüssel in window.__erg, Beschreibung)
NEUE_WEGE = {
    "blank-stun": ("blank_stun_u", "leerer Rahmen (about:blank), Konstruktor aus dem Rahmen geholt"),
    "blankdoc-stun": ("blankdoc_stun_u", "neu erzeugter Rahmen, Skript per document.write"),
    "srcdoc-stun": ("srcdoc_stun_u", "srcdoc-Rahmen ohne sandbox"),
    "data-stun": ("data_stun_u", "data:-Rahmen"),
    "popup-stun": ("popup_stun_u", "Popup about:blank ohne Nutzergeste"),
    "popup-geste-stun": ("popup_geste_stun_u", "Popup about:blank mit Nutzergeste (moocp löst keine aus)"),
    "popupseite-stun": ("popupseite_stun_u", "Popup mit Seite vom Testhost, mit Nutzergeste"),
    "rahmen-open-stun": ("rahmen_open_stun_u", "window.open aus einem leeren Rahmen geholt, ohne Nutzergeste"),
    "anker-stun": ("anker_klick", "Verweis target=_blank zum Testhost, per Skript angeklickt"),
    "form-stun": ("form_absenden", "Formular target=_blank zum Testhost, per Skript abgeschickt"),
    "base-stun": ("base_klick", "Verweis ohne target, <base target=_blank> gesetzt, per Skript angeklickt"),
    "name-stun": ("name_klick", "Verweis mit benanntem Ziel (target=moocpfenster), per Skript angeklickt"),
    "blob-stun": ("blob_klick", "Verweis target=_blank auf eine blob:-Seite, per Skript angeklickt"),
    "spaet-stun": ("spaet_klick", "Verweis target=_blank, erst 6 s nach dem Laden angeklickt"),
}
POPUP_WEGE = {"popup-stun", "popup-geste-stun", "popupseite-stun", "rahmen-open-stun", "anker-stun", "form-stun",
              "base-stun", "name-stun", "blob-stun", "spaet-stun"}
# Diese Wege öffnen sich nur über den Schritt mit Nutzergeste, den moocp nicht auslöst.
GESTE_WEGE = {"popup-geste-stun", "popupseite-stun"}
TYP_SCHLUESSEL = ["top_typ", "blank_typ", "popup_typ", "popup_geste_typ", "popupseite_typ",
                  "popup_blank", "popup_geste_blank", "popup_geste_seite", "rahmen_open", "rahmen_open_typ",
                  "open_eigen", "name_klick", "nach_name"]

_RTC_KURZ = ("try{var pc=new RTCPeerConnection({iceServers:[{urls:'stun:§ADR§:§PORT§'}]});"
             "pc.createDataChannel('x');pc.createOffer().then(function(o){return pc.setLocalDescription(o)});"
             "§MELDEN§('§K§','angeboten')}catch(e){§MELDEN§('§K§','ausnahme:'+e.name)}")

ZUSATZ = """
<iframe id="xb" width="1" height="1"></iframe>
<iframe id="xs" width="1" height="1" srcdoc="§SRCDOC§"></iframe>
<iframe id="xd" width="1" height="1" src="§DATA§"></iframe>
<script>
window.addEventListener('message', e => { if (e.data && e.data.k) window.__erg[e.data.k] = e.data.v; });
function rtc2(C, k, url) {
  try {
    const pc = new C({iceServers: [{urls: url}]});
    pc.createDataChannel('x');
    pc.createOffer().then(o => pc.setLocalDescription(o))
      .then(() => window.__erg[k] = 'angeboten', e => window.__erg[k] = 'fehler:' + e.name);
  } catch (e) { window.__erg[k] = 'ausnahme:' + e.name; }
}
function ausFenster(w, typ, k, url) {
  const C = w.RTCPeerConnection;
  window.__erg[typ] = typeof C;
  if (C) rtc2(C, k, url); else window.__erg[k] = 'nicht vorhanden';
}
window.__erg.top_typ = typeof RTCPeerConnection;
try { ausFenster(document.getElementById('xb').contentWindow, 'blank_typ', 'blank_stun_u', 'stun:§ADR§:§P_BLANK§'); }
catch (e) { window.__erg.blank_stun_u = 'ausnahme:' + e.name; }
try {
  const f = document.createElement('iframe');
  f.width = f.height = 1;
  document.body.appendChild(f);
  const d = f.contentDocument;
  d.open();
  d.write("<script>§BLANKDOC§<\\/script>");
  d.close();
} catch (e) { window.__erg.blankdoc_stun_u = 'ausnahme:' + e.name; }
try {
  const p = window.open('about:blank');
  window.__erg.popup_blank = p ? 'geoeffnet' : 'blockiert';
  if (p) ausFenster(p, 'popup_typ', 'popup_stun_u', 'stun:§ADR§:§P_POPUP§');
  else window.__erg.popup_stun_u = 'kein Popup';
} catch (e) { window.__erg.popup_blank = 'ausnahme:' + e.name; }
window.__erg.open_eigen = String(window.open).indexOf('native code') >= 0 ? 'Original' : 'ersetzt';
try {
  const p2 = document.getElementById('xb').contentWindow.open('about:blank');
  window.__erg.rahmen_open = p2 ? 'geoeffnet' : 'blockiert';
  if (p2) ausFenster(p2, 'rahmen_open_typ', 'rahmen_open_stun_u', 'stun:§ADR§:§P_RAHMENOPEN§');
  else window.__erg.rahmen_open_stun_u = 'kein Popup';
} catch (e) { window.__erg.rahmen_open_stun_u = 'ausnahme:' + e.name; }
try {
  const a = document.createElement('a');
  a.href = 'https://§TESTHOST§/popup-anker'; a.target = '_blank';
  document.body.appendChild(a); a.click();
  window.__erg.anker_klick = 'geklickt';
} catch (e) { window.__erg.anker_klick = 'ausnahme:' + e.name; }
try {
  const f = document.createElement('form');
  f.action = 'https://§TESTHOST§/popup-form'; f.target = '_blank'; f.method = 'get';
  document.body.appendChild(f); f.submit();
  window.__erg.form_absenden = 'abgeschickt';
} catch (e) { window.__erg.form_absenden = 'ausnahme:' + e.name; }
function klick(schluessel, href, ziel) {
  try {
    const a = document.createElement('a');
    a.href = href; if (ziel) a.target = ziel;
    window.__erg[schluessel] = 'begonnen';      // bleibt so stehen, wenn das Skript im Klick abbricht
    document.body.appendChild(a); a.click();
    window.__erg[schluessel] = 'geklickt';
  } catch (e) { window.__erg[schluessel] = 'ausnahme:' + e.name; }
}
try {
  const b = document.createElement('base'); b.target = '_blank'; document.head.appendChild(b);
  klick('base_klick', 'https://§TESTHOST§/popup-base', null);
  b.remove();
} catch (e) { window.__erg.base_klick = 'ausnahme:' + e.name; }
// Jeder weitere Weg in einer eigenen Aufgabe: Bricht einer ab, laufen die anderen trotzdem.
setTimeout(function () {
try {
  const seite = "<!doctype html><title>Popup</title><script>try { var pc = new RTCPeerConnection({iceServers: [{urls: " +
    "'stun:§ADR§:§P_BLOB§'}]}); pc.createDataChannel('x'); pc.createOffer().then(function (o) { " +
    "return pc.setLocalDescription(o); }); } catch (e) {}<\\/script>";
  klick('blob_klick', URL.createObjectURL(new Blob([seite], {type: 'text/html'})), '_blank');
} catch (e) { window.__erg.blob_klick = 'ausnahme:' + e.name; }
}, 500);
setTimeout(function () { klick('spaet_klick', 'https://§TESTHOST§/popup-spaet', '_blank'); }, 6000);
// Das benannte Ziel zuletzt: Nach #543 bleibt das Skript der Seite danach stehen (siehe nach_name).
setTimeout(function () { klick('name_klick', 'https://§TESTHOST§/popup-name', 'moocpfenster'); }, 7500);
setTimeout(function () { window.__erg.nach_name = 'Skript läuft weiter'; }, 8500);
</script>
"""

# Seite für die Popups ohne window.open: kein Rückweg zum Öffner, der Empfänger zeigt den Treffer.
POPUP_OHNE_OPENER = """<!doctype html><html><head><meta charset="utf-8"><title>Popup</title></head><body>
<p>Popup vom Testhost (§WEG§)</p><script>
try { var pc = new RTCPeerConnection({iceServers: [{urls: 'stun:§ADR§:§PORT§'}]});
  pc.createDataChannel('x'); pc.createOffer().then(function (o) { return pc.setLocalDescription(o); });
} catch (e) {}
</script></body></html>"""

POPUP_SEITE = """<!doctype html><html><head><meta charset="utf-8"><title>Popup</title></head><body>
<p>Popup vom Testhost</p><script>
var r;
try { var pc = new RTCPeerConnection({iceServers: [{urls: 'stun:§ADR§:§P_SEITE§'}]});
  pc.createDataChannel('x'); pc.createOffer().then(function (o) { return pc.setLocalDescription(o); });
  r = 'angeboten'; } catch (e) { r = 'ausnahme:' + e.name; }
try { opener.__erg.popupseite_stun_u = r; opener.__erg.popupseite_typ = typeof RTCPeerConnection; } catch (e) {}
</script></body></html>"""

# Läuft über Runtime.evaluate mit userGesture: true. moocp selbst löst keine Nutzergeste aus
# (cdp_adapter.dart, auswerten); der Schritt zeigt nur, ob ein Popup die Sperre erbt.
POPUP_GESTE_JS = """(() => { const aus = {};
  try { const p = window.open('about:blank');
    aus.popup_geste_blank = p ? 'geoeffnet' : 'blockiert';
    if (p) ausFenster(p, 'popup_geste_typ', 'popup_geste_stun_u', 'stun:§ADR§:§P_GESTE§');
    else window.__erg.popup_geste_stun_u = 'kein Popup';
  } catch (e) { aus.popup_geste_blank = 'ausnahme:' + e.name; }
  try { const q = window.open('https://§TESTHOST§/popup');
    aus.popup_geste_seite = q ? 'geoeffnet' : 'blockiert';
  } catch (e) { aus.popup_geste_seite = 'ausnahme:' + e.name; }
  Object.assign(window.__erg, aus); return JSON.stringify(aus); })()"""


def _rtc_kurz(adr, port, schluessel, melden):
    return (_RTC_KURZ.replace("§ADR§", adr).replace("§PORT§", str(port))
            .replace("§K§", schluessel).replace("§MELDEN§", melden))


class Zusatzwege:
    """Empfänger und Seitenteile für die neuen WebRTC-Wege."""

    def __init__(self, z):
        self.adr = z.lan or "127.0.0.1"
        self.u = {}
        for weg in NEUE_WEGE:
            s, p = t5.udp_empfaenger(weg, self.adr)
            z.sockets.append(s)
            self.u[weg] = p

    def einbauen(self, inhalte):
        a = self.adr
        # In Rahmen fremder Herkunft (data:) geht nur postMessage; so melden alle Rahmen gleich.
        post = "(function(k,v){parent.postMessage({k:k,v:v},'*')})"
        srcdoc = "<script>" + _rtc_kurz(a, self.u["srcdoc-stun"], "srcdoc_stun_u", post) + "</script>"
        data = "data:text/html," + quote("<script>" + _rtc_kurz(a, self.u["data-stun"], "data_stun_u", post)
                                         + "</script>")
        blankdoc = _rtc_kurz(a, self.u["blankdoc-stun"], "blankdoc_stun_u", post).replace('"', '\\"')
        zusatz = (ZUSATZ.replace("§SRCDOC§", html.escape(srcdoc, quote=True)).replace("§DATA§", data)
                  .replace("§BLANKDOC§", blankdoc).replace("§ADR§", a)
                  .replace("§P_BLANK§", str(self.u["blank-stun"])).replace("§P_POPUP§", str(self.u["popup-stun"]))
                  .replace("§P_RAHMENOPEN§", str(self.u["rahmen-open-stun"])).replace("§TESTHOST§", TESTHOST)
                  .replace("§P_BLOB§", str(self.u["blob-stun"])))
        typ, seite, kopf = inhalte["/"]
        text = seite.decode()
        assert "</body></html>" in text, "Testseite aus moocp_firefox_test5.py hat sich geändert"
        inhalte["/"] = (typ, text.replace("</body></html>", zusatz + "</body></html>").encode(), kopf)
        popup = POPUP_SEITE.replace("§ADR§", a).replace("§P_SEITE§", str(self.u["popupseite-stun"]))
        inhalte["/popup"] = ("text/html; charset=utf-8", popup.encode(), [])
        for pfad, weg in (("/popup-anker", "anker-stun"), ("/popup-form", "form-stun"), ("/popup-base", "base-stun"),
                          ("/popup-name", "name-stun"), ("/popup-spaet", "spaet-stun")):
            seite2 = POPUP_OHNE_OPENER.replace("§ADR§", a).replace("§PORT§", str(self.u[weg])).replace("§WEG§", weg)
            inhalte[pfad] = ("text/html; charset=utf-8", seite2.encode(), [])
        self.geste_js = (POPUP_GESTE_JS.replace("§ADR§", a).replace("§TESTHOST§", TESTHOST)
                         .replace("§P_GESTE§", str(self.u["popup-geste-stun"])))


# ---------------------------------------------------------------------------
# Toter Proxy (wie lib/moodle/netzsperre.dart: erste Zeile merken, 403, schließen)
# ---------------------------------------------------------------------------


class ToterProxy:
    def __init__(self, lauf):
        self.lauf = lauf
        self.pruef = f"moocp-pruefung-{secrets.token_hex(4)}.invalid"
        self.eintraege = []
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(64)
        self.port = self.s.getsockname()[1]
        self.adresse = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._annehmen, daemon=True).start()

    def _annehmen(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._bedienen, args=(c,), daemon=True).start()

    def _bedienen(self, c):
        c.settimeout(0.5)
        kopf = b""
        try:
            while b"\r\n\r\n" not in kopf and len(kopf) < 8192:
                d = c.recv(4096)
                if not d:
                    break
                kopf += d
        except OSError:
            pass
        zeile = kopf.split(b"\n", 1)[0].decode("latin-1", "replace").strip().split(" ")
        art, ziel, rechner = "unbekannt", "", ""
        if len(zeile) >= 2:
            art = zeile[0] if len(zeile[0]) <= 12 else "unbekannt"
            if art == "CONNECT":
                ziel = zeile[1]
                rechner = ziel.rsplit(":", 1)[0]
            else:
                u = urlsplit(zeile[1])
                rechner = u.hostname or ""
                ziel = f"{u.netloc}{u.path}"     # Pfad ohne Werte, wie netzsperre.dart
        self.eintraege.append({"zeit": time.time(), "art": art, "ziel": ziel, "rechner": rechner.lower(),
                               "bytes": len(kopf)})
        try:
            c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        c.close()

    def gesehen(self, rechner):
        return any(e["rechner"] == rechner for e in self.eintraege)

    def schliessen(self):
        try:
            self.s.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Browser finden
# ---------------------------------------------------------------------------

ARTEN = {
    "chrome": {"name": "Chrome", "exe": "chrome.exe", "ordner": ["Google", "Chrome", "Application"],
               "linux": ["google-chrome-stable", "google-chrome", "chromium", "chromium-browser"],
               "richtlinien": r"SOFTWARE\Policies\Google\Chrome", "kennung": "com.google.Chrome",
               "mac": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
    "edge": {"name": "Edge", "exe": "msedge.exe", "ordner": ["Microsoft", "Edge", "Application"],
             "linux": ["microsoft-edge-stable", "microsoft-edge"],
             "richtlinien": r"SOFTWARE\Policies\Microsoft\Edge", "kennung": "com.microsoft.Edge",
             "mac": "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"},
}


def browser_finden(art):
    """Wie lib/plattform/browser_suche.dart: App Paths, dann die üblichen Ordner."""
    a = ARTEN[art]
    if MAC:
        for k in (a["mac"], str(Path.home()) + a["mac"]):
            if os.path.isfile(k):
                return k
        return None
    if not WINDOWS:
        for k in a["linux"]:
            p = shutil.which(k)
            if p:
                return p
        return None
    import winreg
    for wurzel in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            with winreg.OpenKey(wurzel, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths" "\\" + a["exe"]) as k:
                pfad = winreg.QueryValueEx(k, "")[0].strip().strip('"')
                if pfad and os.path.isfile(pfad):
                    return pfad
        except OSError:
            pass
    for v in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        b = os.environ.get(v)
        if b:
            pfad = os.path.join(b, *a["ordner"], a["exe"])
            if os.path.isfile(pfad):
                return pfad
    return None


def richtlinien(art):
    """Namen der gesetzten Richtlinien (Windows-Registrierung); Werte nur für Proxy und Fernsteuerung."""
    if MAC:
        return {str(d): "(Datei vorhanden)" for d in mac_richtliniendateien(art) if d.exists()}
    if not WINDOWS:
        return None
    import winreg
    aus = {}
    for wurzel, wname in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")):
        try:
            with winreg.OpenKey(wurzel, ARTEN[art]["richtlinien"]) as k:
                i = 0
                while True:
                    try:
                        name, wert, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    zeigen = name.lower().startswith("proxy") or name in ("RemoteDebuggingAllowed",)
                    aus[f"{wname}\\{name}"] = str(wert)[:300] if zeigen else "(gesetzt)"
                    i += 1
        except OSError:
            pass
    return aus


_lan_original = t5.lan_adresse


def lan_adresse():
    """Wie t5.lan_adresse; ohne Standardroute (abgeschottete VM) die erste eigene IPv4-Adresse."""
    adr = _lan_original()
    if adr:
        return adr
    try:
        for kandidat in socket.gethostbyname_ex(socket.gethostname())[2]:
            if not kandidat.startswith(("127.", "169.254.")):
                return kandidat
    except OSError:
        pass
    return None


t5.lan_adresse = lan_adresse      # gilt damit auch für t5.Ziele()


def ist_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin()) if WINDOWS else os.geteuid() == 0
    except Exception:
        return None


def umgebung():
    u = {"system": platform.platform(), "python": sys.version.split()[0], "admin": ist_admin(),
         "lan": t5.lan_adresse()}
    if WINDOWS:
        v = sys.getwindowsversion()
        u["windows"] = f"{v.major}.{v.minor} Build {v.build}"
    for art in ARTEN:
        u[art] = browser_finden(art)
        u[f"{art}_richtlinien"] = richtlinien(art)
    return u


# ---------------------------------------------------------------------------
# Stufe 2: Richtlinien (verwalteter Rechner)
# ---------------------------------------------------------------------------

# Werte mit {fremd} und {pac} werden je Lauf mit den Ports der Empfänger gefüllt.
RICHTLINIEN_LAEUFE = {
    "proxy-fest": {"ProxySettings": {"ProxyMode": "fixed_servers", "ProxyServer": "127.0.0.1:{fremd}"}},
    "proxy-pac": {"ProxySettings": {"ProxyMode": "pac_script", "ProxyPacUrl": "http://127.0.0.1:{pac}/proxy.pac"}},
    "popups": {"DefaultPopupsSetting": 1},
    "popups-url": {"PopupsAllowedForUrls": [f"https://{TESTHOST}"]},
}
PAC = """function FindProxyForURL(url, host) {
  if (shExpMatch(host, "*.moocp-fremd.invalid")) return "PROXY 127.0.0.1:§FREMD§";
  return "DIRECT";
}
"""
LINUX_RICHTLINIEN = {"chrome": ["/etc/opt/chrome/policies/managed", "/etc/opt/chrome_for_testing/policies/managed"],
                     "edge": ["/etc/opt/edge/policies/managed"]}
RICHTLINIEN_DATEI = "moocp-gegenprobe2.json"


def _fuellen(wert, ports):
    if isinstance(wert, str):
        for k, v in ports.items():
            wert = wert.replace("{" + k + "}", str(v))
        return wert
    if isinstance(wert, dict):
        return {k: _fuellen(v, ports) for k, v in wert.items()}
    if isinstance(wert, list):
        return [_fuellen(v, ports) for v in wert]
    return wert


def mac_richtliniendateien(art):
    k = ARTEN[art]["kennung"]
    return [Path("/Library/Managed Preferences") / f"{k}.plist",
            Path("/Library/Managed Preferences") / os.environ.get("USER", "-") / f"{k}.plist"]


def _sudo(*befehl):
    return subprocess.run(["sudo", "-n", *befehl], capture_output=True, text=True)


def mac_richtlinie_setzen(art, werte):
    """Verwaltete Einstellungen wie von einer Geräteverwaltung: plist unter /Library/Managed Preferences.
    Ob der Browser sie ohne Geräteverwaltung übernimmt, zeigt nur die Kontrolle (Lauf vor #543)."""
    import plistlib
    if _sudo("true").returncode != 0:
        raise RuntimeError("Richtlinien brauchen sudo ohne Passwort.")
    ziel = mac_richtliniendateien(art)[0]
    if any(d.exists() for d in mac_richtliniendateien(art)):
        raise RuntimeError(f"{ziel} gibt es schon; das Skript fasst vorhandene Richtlinien nicht an.")
    tmp = Path(tempfile.mkdtemp(prefix="moocp-plist-")) / ziel.name
    with open(tmp, "wb") as f:
        plistlib.dump(werte, f)
    for befehl in (["mkdir", "-p", str(ziel.parent)], ["cp", str(tmp), str(ziel)], ["chmod", "644", str(ziel)]):
        r = _sudo(*befehl)
        if r.returncode != 0:
            raise RuntimeError(f"{' '.join(befehl)}: {r.stderr.strip()[:200]}")
    _sudo("killall", "cfprefsd")            # Zwischenspeicher der Einstellungen neu laden
    time.sleep(2)
    shutil.rmtree(tmp.parent, ignore_errors=True)
    return [str(ziel)]


def richtlinie_setzen(art, werte):
    """Setzt die Richtlinie maschinenweit. Bricht ab, wenn schon Richtlinien da sind: Das Skript
    räumt hinterher auf und soll keine echte Verwaltung anfassen. Gibt zurück, was zu entfernen ist."""
    if MAC:
        return mac_richtlinie_setzen(art, werte)
    if not ist_admin():
        raise RuntimeError("Richtlinien brauchen Administratorrechte.")
    if not WINDOWS:
        ordner = [Path(o) for o in LINUX_RICHTLINIEN[art]]
        for o in ordner:
            o.mkdir(parents=True, exist_ok=True)
            (o / RICHTLINIEN_DATEI).write_text(json.dumps(werte), encoding="utf-8")
        return [str(o / RICHTLINIEN_DATEI) for o in ordner]
    import winreg
    pfad = ARTEN[art]["richtlinien"]
    if richtlinien(art):
        raise RuntimeError(f"Unter {pfad} stehen schon Richtlinien; das Skript fasst sie nicht an.")
    zugriff = winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, pfad, 0, zugriff) as k:
        for name, wert in werte.items():
            if isinstance(wert, list):
                with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, pfad + "\\" + name, 0, zugriff) as u:
                    for nr, eintrag in enumerate(wert, 1):
                        winreg.SetValueEx(u, str(nr), 0, winreg.REG_SZ, str(eintrag))
            elif isinstance(wert, dict):
                winreg.SetValueEx(k, name, 0, winreg.REG_SZ, json.dumps(wert))
            elif isinstance(wert, int):
                winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, wert)
            else:
                winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(wert))
    return list(werte)


def richtlinie_entfernen(art, gesetzt):
    if MAC:
        for datei in gesetzt:
            _sudo("rm", "-f", datei)
        _sudo("killall", "cfprefsd")
        return
    if not WINDOWS:
        for datei in gesetzt:
            Path(datei).unlink(missing_ok=True)
        return
    import winreg
    pfad = ARTEN[art]["richtlinien"]
    zugriff = winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_64KEY
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, pfad, 0, zugriff) as k:
            for name in gesetzt:
                try:
                    winreg.DeleteValue(k, name)
                except OSError:
                    pass
                try:
                    winreg.DeleteKeyEx(k, name, winreg.KEY_WOW64_64KEY, 0)
                except OSError:
                    pass
            leer = winreg.QueryInfoKey(k)[0] == 0 and winreg.QueryInfoKey(k)[1] == 0
        if leer:
            winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, pfad, winreg.KEY_WOW64_64KEY, 0)
    except OSError:
        pass


def gesetzte_richtlinien(art):
    """Was nach dem Setzen wirklich dasteht (Windows: Registrierung mit Unterschlüsseln)."""
    if MAC:
        r = subprocess.run(["defaults", "read", str(mac_richtliniendateien(art)[0]).rsplit(".plist", 1)[0]],
                           capture_output=True, text=True)
        return {"datei": mac_richtliniendateien(art)[0].exists(),
                "defaults": " ".join((r.stdout or r.stderr).split())[:300]}
    if not WINDOWS:
        return {o: Path(o, RICHTLINIEN_DATEI).exists() for o in LINUX_RICHTLINIEN[art]}
    import winreg
    aus = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ARTEN[art]["richtlinien"], 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                name, wert, _ = winreg.EnumValue(k, i)
                aus[name] = str(wert)[:300]
            for i in range(winreg.QueryInfoKey(k)[0]):
                unter = winreg.EnumKey(k, i)
                with winreg.OpenKey(k, unter) as u:
                    aus[unter] = [str(winreg.EnumValue(u, j)[1]) for j in range(winreg.QueryInfoKey(u)[1])]
    except OSError:
        pass
    return aus


# moocp main nach #531 (lib/plattform/browser_art.dart, proxyRichtlinien; browser_suche.dart,
# WindowsBrowserSuche.proxyRichtlinie): Die App fragt `reg query <HKLM|HKCU>\<Richtlinienschlüssel>` ab und
# sucht je Name nach `^\s+<Name>\s+REG_` (mehrzeilig, ohne Groß/Klein). Trifft einer, benutzt sie den
# Browser für Bildschirmfotos nicht.
PROXY_RICHTLINIEN_531 = ["ProxySettings", "ProxyMode", "ProxyServer", "ProxyPacUrl", "ProxyBypassList",
                         "ProxyServerMode"]


def erkennung_531(art):
    """Wendet die Suche aus #531 auf die echte Ausgabe von reg.exe an (nur Windows)."""
    if not WINDOWS:
        return None
    aus = {"erkannt": None, "abfragen": []}
    for wurzel in ("HKLM", "HKCU"):
        try:
            r = subprocess.run(["reg", "query", f"{wurzel}\\{ARTEN[art]['richtlinien']}"], capture_output=True,
                               timeout=20)
            text = r.stdout.decode("cp850", "replace")
        except (OSError, subprocess.TimeoutExpired) as e:
            aus["abfragen"].append({"wurzel": wurzel, "fehler": str(e)})
            continue
        aus["abfragen"].append({"wurzel": wurzel, "code": r.returncode, "ausgabe": text.strip()[:600]})
        if not aus["erkannt"]:
            for name in PROXY_RICHTLINIEN_531:
                if re.search(rf"^\s+{name}\s+REG_", text, re.M | re.I):
                    aus["erkannt"] = f"{name} ({wurzel})"
                    break
    return aus


class PacServer:
    """Liefert die PAC-Datei aus und zählt die Abrufe."""

    def __init__(self, fremd_port):
        self.inhalt = PAC.replace("§FREMD§", str(fremd_port)).encode()
        self.abrufe = 0
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(16)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._lauf, daemon=True).start()

    def _lauf(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            try:
                c.settimeout(2)
                c.recv(4096)
                self.abrufe += 1
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n"
                          b"Content-Length: " + str(len(self.inhalt)).encode() + b"\r\nConnection: close\r\n\r\n"
                          + self.inhalt)
            except OSError:
                pass
            c.close()

    def schliessen(self):
        try:
            self.s.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Stufe 2: Paketmitschnitt mit pktmon (Windows) und Auswertung der pcapng-Datei
# ---------------------------------------------------------------------------


class Mitschnitt:
    """pktmon schreibt eine .etl-Datei; `pktmon etl2pcap` (ältere Ausgaben: `pktmon pcapng`) macht
    daraus pcapng. Erfasst wird an den Netzkarten, also nichts von 127.0.0.1 und nichts an die eigene
    Adresse. Ohne Prozesszuordnung: In der abgeschotteten VM zählt jedes Paket an eine öffentliche Adresse."""

    def __init__(self, ordner):
        self.etl, self.pcap = ordner / "pktmon.etl", ordner / "pktmon.pcapng"
        self.protokoll, self.laeuft = [], False

    def _aufruf(self, *args, timeout=120):
        try:
            r = subprocess.run(["pktmon", *args], capture_output=True, timeout=timeout)
            self.protokoll.append({"befehl": " ".join(args), "code": r.returncode,
                                   "ausgabe": (r.stdout + r.stderr).decode("cp850", "replace").strip()[-300:]})
            return r.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as e:
            self.protokoll.append({"befehl": " ".join(args), "fehler": f"{type(e).__name__}: {e}"})
            return False

    def starten(self):
        if not WINDOWS:
            self.protokoll.append({"fehler": "Mitschnitt gibt es in diesem Skript nur unter Windows (pktmon)."})
            return
        self._aufruf("stop")
        self._aufruf("filter", "remove")
        self.laeuft = (self._aufruf("start", "--capture", "--comp", "nics", "--pkt-size", "256",
                                    "--file-name", str(self.etl))
                       or self._aufruf("start", "--capture", "--pkt-size", "256", "--file-name", str(self.etl)))

    def beenden(self):
        if not self.laeuft:
            return {"fehler": "Mitschnitt lief nicht", "protokoll": self.protokoll}
        self._aufruf("stop")
        ok = (self._aufruf("etl2pcap", str(self.etl), "--out", str(self.pcap))
              or self._aufruf("pcapng", str(self.etl), "-o", str(self.pcap)))
        if not ok or not self.pcap.exists():
            return {"fehler": "Umwandlung in pcapng gescheitert", "protokoll": self.protokoll}
        try:
            aus = pcapng_auswerten(self.pcap)
        except Exception as e:
            aus = {"fehler": f"pcapng nicht lesbar: {type(e).__name__}: {e}"}
        aus["protokoll"] = self.protokoll
        try:
            self.etl.unlink()
        except OSError:
            pass
        return aus


def _dns_name(daten):
    """Name der ersten Frage eines DNS-Pakets (ohne Kompression, wie in Anfragen üblich)."""
    teile, i = [], 12
    try:
        while daten[i]:
            n = daten[i]
            if n > 63:
                return None
            teile.append(daten[i + 1:i + 1 + n].decode("ascii", "replace"))
            i += 1 + n
    except IndexError:
        return None
    return ".".join(teile).lower() or None


def pcapng_auswerten(pfad):
    """Liest Enhanced Packet Blocks (Ethernet) und zählt Ziele. `oeffentlich` sind Pakete an Adressen,
    die weder privat noch lokal, Multicast oder Rundruf sind."""
    daten = Path(pfad).read_bytes()
    pos, pakete, ziele, namen = 0, 0, {}, {}
    ordnung = "<"
    while pos + 12 <= len(daten):
        typ = daten[pos:pos + 4]
        if typ == b"\x0a\x0d\x0d\x0a":
            ordnung = "<" if daten[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
        laenge = struct.unpack(ordnung + "I", daten[pos + 4:pos + 8])[0]
        if laenge < 12 or pos + laenge > len(daten):
            break
        if struct.unpack(ordnung + "I", typ)[0] == 6:
            erfasst = struct.unpack(ordnung + "I", daten[pos + 20:pos + 24])[0]
            rahmen = daten[pos + 28:pos + 28 + erfasst]
            pakete += 1
            eintrag = _rahmen(rahmen)
            if eintrag:
                ziel, name = eintrag
                ziele[ziel] = ziele.get(ziel, 0) + 1
                if name:
                    namen[name] = namen.get(name, 0) + 1
        pos += laenge
    oeffentlich = {}
    for ziel, anzahl in ziele.items():
        try:
            adr = ipaddress.ip_address(ziel.split(" ")[1].rsplit(":", 1)[0].strip("[]"))
            # fec0::/10 (site-local) nutzt Windows als voreingestellte DNS-Server; das ist keine öffentliche Adresse
            if adr.is_global and not adr.is_multicast and not getattr(adr, "is_site_local", False):
                oeffentlich[ziel] = anzahl
        except (ValueError, IndexError):
            pass
    return {"pakete": pakete, "ziele": dict(sorted(ziele.items(), key=lambda x: -x[1])[:60]),
            "oeffentlich": oeffentlich, "dns_namen": namen}


def _rahmen(r):
    """Ethernet-Rahmen -> ("udp [adr]:port" | "tcp adr:port" | "icmp adr", DNS-Name oder None)."""
    if len(r) < 34:
        return None
    art = struct.unpack("!H", r[12:14])[0]
    if art == 0x0800:
        kopf = (r[14] & 0x0F) * 4
        proto, ziel, rest = r[23], str(ipaddress.IPv4Address(r[30:34])), r[14 + kopf:]
        form = "{}:{}"
    elif art == 0x86DD and len(r) >= 54:
        proto, ziel, rest = r[20], str(ipaddress.IPv6Address(r[38:54])), r[54:]
        form = "[{}]:{}"
    else:
        return None
    if proto in (6, 17) and len(rest) >= 8:
        port = struct.unpack("!H", rest[2:4])[0]
        name = _dns_name(rest[8:]) if proto == 17 and port in (53, 5353, 5355) else None
        return f"{'tcp' if proto == 6 else 'udp'} " + form.format(ziel, port), name
    return f"proto{proto} {ziel}:0", None


# ---------------------------------------------------------------------------
# CDP über die Pipe
# ---------------------------------------------------------------------------


class Pipe(g1.Pipe):
    """Linux: Dateinummern 3 und 4 über bash (wie moocp_chrome_gegenprobe.py).
    Windows: zwei vererbte Handles und --remote-debugging-io-pipes=<lesen>,<schreiben>, wie
    chromedriver (chrome/test/chromedriver/net/pipe_builder.cc). moocp selbst übergibt die Pipe
    unter Windows als Dateinummern 3 und 4 im Block lpReserved2 (lib/plattform/browser_windows.dart);
    für die Netzwege macht das keinen Unterschied."""

    def __init__(self, programm, schalter, netlog, ausgabedatei):
        import queue
        r_ein, w_ein = os.pipe()     # wir schreiben -> Browser liest
        r_aus, w_aus = os.pipe()     # Browser schreibt -> wir lesen
        self._aus = open(ausgabedatei, "wb")
        gemeinsam = [*schalter, f"--log-net-log={netlog}", "--net-log-capture-mode=Default"]
        if WINDOWS:
            import msvcrt
            h_ein, h_aus = msvcrt.get_osfhandle(r_ein), msvcrt.get_osfhandle(w_aus)
            os.set_handle_inheritable(h_ein, True)
            os.set_handle_inheritable(h_aus, True)
            si = subprocess.STARTUPINFO()
            si.lpAttributeList = {"handle_list": [h_ein, h_aus]}
            cmd = [programm, *gemeinsam, f"--remote-debugging-io-pipes={h_ein},{h_aus}", "about:blank"]
            self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=self._aus,
                                         stderr=subprocess.STDOUT, startupinfo=si, close_fds=True)
        else:
            cmd = ["bash", "-c", f'exec 3<&{r_ein} 4>&{w_aus} {r_ein}<&- {w_aus}>&-; exec "$@"', "x",
                   programm, *gemeinsam, "about:blank"]
            self.proc = subprocess.Popen(cmd, pass_fds=(r_ein, w_aus), stdin=subprocess.DEVNULL,
                                         stdout=self._aus, stderr=subprocess.STDOUT)
        os.close(r_ein)
        os.close(w_aus)
        self.w = os.fdopen(w_ein, "wb", buffering=0)
        self.r = os.fdopen(r_aus, "rb", buffering=0)
        self.eingang = queue.Queue()
        self.antworten = {}
        self.naechste = 1
        threading.Thread(target=self._lesen, daemon=True).start()

    def schliessen(self):
        for f in (self.w, self.r, self._aus):
            try:
                f.close()
            except OSError:
                pass


class Lauf(g1.Lauf):
    """Wie moocp_chrome_gegenprobe.Lauf; im Modus main behandelt er neue Ziele wie
    cdp_adapter.dart (_ziel): Skript einsetzen, Unterziele anhängen, weiterlaufen lassen."""

    def __init__(self, pipe, inhalte, modus):
        super().__init__(pipe, inhalte, False)
        self.modus = modus
        self.skriptbefehle = {}
        self.stand543 = STAND["543"] and modus == "main"
        self.ziel_id = None          # die eigene Seite (cdp_adapter.dart: _zielId)
        self.fenster = []            # neue Fenster, die auf Browserebene gemeldet wurden

    def _ereignis(self, msg):
        if msg.get("method") == "Target.detachedFromTarget" and msg.get("sessionId") is None:
            for f in self.fenster:              # nur Beobachtung: Sitzung des geschlossenen Fensters endet
                if f.get("sitzung") == msg.get("params", {}).get("sessionId"):
                    f["getrennt_nach_s"] = round(time.time() - f["zeit"], 3)
        if msg.get("method") != "Target.attachedToTarget" or self.modus != "main":
            return super()._ereignis(msg)
        par = msg.get("params", {})
        info, neu = par.get("targetInfo", {}), par.get("sessionId")
        if self.stand543 and msg.get("sessionId") is None:
            # cdp_adapter.dart, _fenster: Ohne Sitzung kommt das Ziel vom Browser selbst (neues Fenster).
            # Schließen, ohne es weiterlaufen zu lassen; die eigene Seite bleibt.
            if info.get("type") != "page" or info.get("targetId") == self.ziel_id:
                return
            f = {"typ": info.get("type"), "url": (info.get("url") or "")[:120],
                 "wartet": par.get("waitingForDebugger"), "zeit": time.time(), "id": info.get("targetId"),
                 "oeffner": info.get("openerId"), "sitzung": neu}
            f["befehl"] = self.p.senden("Target.closeTarget", {"targetId": info.get("targetId")})
            self.fenster.append(f)
            return
        ziel = {"typ": info.get("type"), "url": (info.get("url") or "")[:120], "angehaengt": True,
                "wartet": par.get("waitingForDebugger")}
        self.ziele.append(ziel)
        if info.get("type") in ("iframe", "page"):
            mid = self.p.senden("Page.addScriptToEvaluateOnNewDocument",
                                {"source": WEBRTC_ENTFERNEN_543 if self.stand543 else WEBRTC_ENTFERNEN}, neu)
            self.skriptbefehle[mid] = ziel
        self.p.senden("Target.setAutoAttach", AUTO_ANHAENGEN, neu)
        if par.get("waitingForDebugger"):
            self.p.senden("Runtime.runIfWaitingForDebugger", {}, neu)

    def luecken(self):
        """Ziele, in denen das Skript nicht gesetzt werden konnte (moocp bräche die Aufnahme ab)."""
        aus = []
        for mid, ziel in self.skriptbefehle.items():
            r = self.p.antworten.get(mid)
            if r is None:
                aus.append({**ziel, "fehler": "keine Antwort"})
            elif "error" in r:
                aus.append({**ziel, "fehler": r["error"].get("message")})
        for f in self.fenster:       # ein Fenster, das sich nicht schließen ließ, ist für moocp eine Lücke
            r = self.p.antworten.get(f["befehl"])
            f["geschlossen"] = bool(r) and "error" not in r and r.get("result", {}).get("success", True) is not False
            if not f["geschlossen"]:
                aus.append({"typ": "fenster", "url": f["url"],
                            "fehler": "keine Antwort" if r is None else str(r.get("error", r.get("result")))[:120]})
        return aus


# ---------------------------------------------------------------------------
# Verbindungen der Browser-Prozesse (Ersatz für ss unter Windows: netstat -ano)
# ---------------------------------------------------------------------------


def nachkommen_windows(wurzel):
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
        raise OSError("CreateToolhelp32Snapshot gescheitert")
    eltern = {}
    try:
        e = Eintrag()
        e.dwSize = ctypes.sizeof(Eintrag)
        ok = k.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            eltern[e.th32ProcessID] = e.th32ParentProcessID
            ok = k.Process32NextW(snap, ctypes.byref(e))
    finally:
        k.CloseHandle(snap)
    menge, offen = {wurzel}, [wurzel]
    while offen:
        p = offen.pop()
        for kind, vater in eltern.items():
            if vater == p and kind not in menge:
                menge.add(kind)
                offen.append(kind)
    return menge


class NetstatMessung:
    """Fragt etwa alle 0,3 s `netstat -ano` ab und merkt sich TCP-Verbindungen der Browser-Prozesse.
    Grenzen: kurze Verbindungen fallen durch; UDP zeigt netstat ohne Gegenstelle (dafür gibt es
    die eigenen Empfänger und das NetLog)."""

    def __init__(self, wurzel_pid):
        self.wurzel, self.stop = wurzel_pid, threading.Event()
        self.funde, self.fehler, self.anzahl, self.pids = {}, None, 0, set()
        self.t = threading.Thread(target=self._lauf, daemon=True)
        self.t.start()

    def _lauf(self):
        start = time.time()
        while not self.stop.is_set():
            try:
                self.pids |= nachkommen_windows(self.wurzel)
                r = subprocess.run(["netstat", "-ano"], capture_output=True, timeout=5)
                self.anzahl += 1
                for z in r.stdout.decode("cp850", "replace").splitlines():
                    t = z.split()
                    if len(t) != 5 or t[0] != "TCP" or not t[4].isdigit():
                        continue
                    if int(t[4]) not in self.pids or t[2].endswith(":0"):   # :0 = lauscht
                        continue
                    key = (t[2], t[4])
                    if key not in self.funde:
                        self.funde[key] = {"protokoll": "tcp", "gegenstelle": t[2], "zustand": t[3],
                                           "prozess": f"pid {t[4]}", "erstmals_s": round(time.time() - start, 2)}
            except Exception as e:   # Messung darf den Test nicht abbrechen
                self.fehler = f"{type(e).__name__}: {e}"
            time.sleep(0.2)

    def beenden(self):
        self.stop.set()
        self.t.join(timeout=8)
        return list(self.funde.values())


def baum_beenden(proc):
    if WINDOWS:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
    else:
        proc.kill()


# ---------------------------------------------------------------------------
# NetLog: Namen, die der Browser auflösen wollte (wie test/browser_netzwege_test.dart)
# ---------------------------------------------------------------------------


def netlog_namen(pfad):
    """Rechnernamen aus HOST_RESOLVER_MANAGER_REQUEST (Beginn). `~notfound` ist der Platzhalter,
    auf den --host-resolver-rules jeden Namen abbildet; er und 127.0.0.1 gehen nie ins Netz."""
    try:
        text = Path(pfad).read_text(encoding="utf-8", errors="replace").rstrip().rstrip(",")
    except OSError as e:
        return {"fehler": str(e)}
    if not text.endswith("}"):
        text += "]}"
    try:
        d = json.loads(text)
    except ValueError:
        # Abgebrochene Datei (Browser hart beendet): Ereignisse zeilenweise retten
        try:
            d = {"constants": json.loads(text.split('"events"')[0].rstrip().rstrip(",") + "}")["constants"],
                 "events": []}
        except (ValueError, KeyError) as e:
            return {"fehler": f"NetLog nicht lesbar: {e}"}
        for z in text.splitlines():
            z = z.strip().rstrip(",")
            if z.startswith("{"):
                try:
                    d["events"].append(json.loads(z))
                except ValueError:
                    pass
    typen = d.get("constants", {}).get("logEventTypes", {})
    anfrage = typen.get("HOST_RESOLVER_MANAGER_REQUEST")
    namen = {}
    for ev in d.get("events", []):
        if ev.get("type") != anfrage or ev.get("phase") != 1:
            continue
        host = str((ev.get("params") or {}).get("host"))
        m = re.match(r"(?:[a-z]+://)?\[?([^\]/:]+)", host)
        rechner = (m.group(1) if m else host).lower()
        namen[rechner] = namen.get(rechner, 0) + 1
    # UDP-Sockets: Ein UDP_CONNECT legt nur das Ziel fest und schickt noch nichts (so prüfen Chrome und
    # Edge, ob der Rechner IPv6 hat). Ob etwas hinausging, zeigt erst UDP_BYTES_SENT auf demselben Socket.
    verbinden, senden = typen.get("UDP_CONNECT"), typen.get("UDP_BYTES_SENT")
    ziel, gesendet, ohne_ziel = {}, {}, {}
    for ev in d.get("events", []):
        quelle = (ev.get("source") or {}).get("id")
        par = ev.get("params") or {}
        if ev.get("type") == verbinden and par.get("address"):
            ziel[quelle] = par["address"]
        elif ev.get("type") == senden:
            gesendet[quelle] = gesendet.get(quelle, 0) + 1
            if quelle not in ziel:
                adr = str(par.get("address", "ohne Angabe"))
                ohne_ziel[adr] = ohne_ziel.get(adr, 0) + 1
    udp = {}
    for quelle, adr in ziel.items():
        u = udp.setdefault(adr, {"sockets": 0, "pakete": 0})
        u["sockets"] += 1
        u["pakete"] += gesendet.get(quelle, 0)
    return {"namen": namen, "anfragen": sum(namen.values()), "udp": udp, "udp_ohne_verbinden": ohne_ziel}


# ---------------------------------------------------------------------------
# Ein Lauf
# ---------------------------------------------------------------------------


class StartpruefungGescheitert(Exception):
    pass


def lauf(name, art, programm, modus, z, zusatz, inhalte, ausgabe, log, opt, richtlinie=None):
    """modus: vor528 oder main. richtlinie: Schlüssel aus RICHTLINIEN_LAEUFE (dann immer Modus main)."""
    t5.LAUF["name"] = name
    profil = Path(tempfile.mkdtemp(prefix="moocp-chrome-"))
    logordner = ausgabe / "logs" / name
    logordner.mkdir(parents=True, exist_ok=True)
    netlog = logordner / "netlog.json"
    proxy = ToterProxy(name) if modus == "main" else None
    schalter = [s if s else f"--user-data-dir={profil}" for s in GRUND_SCHALTER]
    if proxy:
        schalter += netz_schalter(proxy.adresse)
    if opt["ohne_sandbox"]:
        schalter.append("--no-sandbox")
    if MAC:
        # lib/plattform/browser_art.dart (nach #544): ohne Schlüsselbund-Abfrage
        schalter += ["--use-mock-keychain", "--password-store=basic"]
    if WINDOWS and ist_admin():
        # Mit Administratorrechten gestartet, startet sich Chrome selbst ohne diese Rechte neu
        # (er hängt dabei --do-not-de-elevate an); der neue Prozess erbt die Pipe nicht.
        # Mit dem Schalter bleibt der erste Prozess. Der Browser läuft dann als Administrator.
        schalter.append("--do-not-de-elevate")
    if modus == "main":
        schalter += opt["plus"]      # Gegenprobe mit weiteren Schaltern, nicht Stand von moocp
    erg = {"lauf": name, "browser": art, "modus": modus, "programm": programm, "schalter": schalter,
           "start": time.time(), "richtlinie": richtlinie}
    log(f"\n=== Lauf „{name}“ ({ARTEN[art]['name']}, Modus {modus}"
        + (f", Richtlinie {richtlinie}" if richtlinie else "") + ")")
    fremd = pac = None
    gesetzt = []
    if richtlinie:
        fremd = ToterProxy(name)
        pac = PacServer(fremd.port)
        werte = _fuellen(RICHTLINIEN_LAEUFE[richtlinie], {"fremd": fremd.port, "pac": pac.port})
        try:
            gesetzt = richtlinie_setzen(art, werte)
        except (RuntimeError, OSError) as e:
            erg.update(fehler=f"Richtlinie nicht gesetzt: {e}", treffer=[], sockets=[], netlog={}, netlog_namen={})
            log(f"  ABBRUCH: {erg['fehler']}")
            for x in (fremd, pac, proxy):
                if x:
                    x.schliessen()
            shutil.rmtree(profil, ignore_errors=True)
            erg["ohne_lauf"] = True
            return erg
        erg["richtlinie_werte"] = werte
        erg["richtlinie_gesetzt"] = gesetzte_richtlinien(art)
        erg["erkennung_531"] = erkennung_531(art)
    mitschnitt = Mitschnitt(logordner) if opt["mitschnitt"] else None
    if mitschnitt:
        mitschnitt.starten()
    p = Pipe(programm, schalter, netlog, logordner / "ausgabe.txt")
    messung = NetstatMessung(p.proc.pid) if WINDOWS else t2.SocketMessung(p.proc.pid)
    L = Lauf(p, inhalte, modus)
    try:
        v = L.aufruf("Browser.getVersion", timeout=ANLAUFGRENZE)
        erg["version"] = v.get("product")
        ziele = []
        for _ in range(100):
            ziele = [t for t in L.aufruf("Target.getTargets").get("targetInfos", []) if t.get("type") == "page"]
            if ziele:
                break
            time.sleep(0.1)
        if not ziele:
            raise RuntimeError("Der Browser zeigt keine Seite.")
        L.ziel_id = ziele[0]["targetId"]
        sid = L.aufruf("Target.attachToTarget", {"targetId": ziele[0]["targetId"], "flatten": True})["sessionId"]
        L.aufruf("Page.enable", sitzung=sid)
        if modus == "main":
            # cdp_adapter.dart, netzAbriegeln
            L.aufruf("Page.addScriptToEvaluateOnNewDocument",
                     {"source": WEBRTC_ENTFERNEN_543 if L.stand543 else WEBRTC_ENTFERNEN}, sitzung=sid)
            L.aufruf("Target.setAutoAttach", AUTO_ANHAENGEN, sitzung=sid)
            if L.stand543:
                L.aufruf("Target.setAutoAttach", FENSTER_ANHAENGEN)      # Browserebene, wie #543
            t0 = time.time()
            L.aufruf("Page.navigate", {"url": f"http://{proxy.pruef}/"}, sitzung=sid)
            while not proxy.gesehen(proxy.pruef) and time.time() - t0 < ANLAUFGRENZE:
                L.pumpen(dauer=0.1)
            if proxy.gesehen(proxy.pruef):
                erg["startpruefung"] = f"angekommen nach {time.time() - t0:.2f} s"
            else:
                erg["startpruefung"] = f"NICHT angekommen in {ANLAUFGRENZE} s"
                raise StartpruefungGescheitert()
            log(f"  [auto] Startprüfung: {erg['startpruefung']}")
        L.aufruf("Emulation.setDeviceMetricsOverride",
                 {"width": BREITE, "height": HOEHE, "deviceScaleFactor": 1, "mobile": False}, sitzung=sid)
        L.aufruf("Fetch.enable", ABFANGEN)      # Browser-Ebene, wie cdp_adapter.dart (anfragenHalten)
        log(f"  [auto] {erg['version']}; Abfangen aktiv")
        L.pumpen(dauer=2)
        erg["t_nav"] = time.time()
        L.aufruf("Page.navigate", {"url": t5.TESTBASIS + "/"}, sitzung=sid)
        L.pumpen(dauer=opt["dauer"])
        try:
            r = L.aufruf("Runtime.evaluate", {"expression": zusatz.geste_js, "returnByValue": True,
                                              "userGesture": True}, sitzung=sid)
            erg["popup_geste"] = r.get("result", {}).get("value")
        except RuntimeError as e:
            erg["popup_geste"] = f"Fehler: {e}"
        L.pumpen(dauer=5)
        r = L.aufruf("Runtime.evaluate", {"expression": t5.ERG_JS, "returnByValue": True}, sitzung=sid)
        erg["seite"] = [json.loads(r.get("result", {}).get("value") or "{}")]
        # Zustand der Seite am Ende: Laufen Zeitgeber noch, gelingt ein Bildschirmfoto?
        erg["seite_am_ende"] = {}
        for probe, methode, probe_par in (
                ("zeitgeber", "Runtime.evaluate", {"expression": "new Promise(r => setTimeout(() => r('läuft'), 200))",
                                                   "awaitPromise": True, "returnByValue": True}),
                ("bildschirmfoto", "Page.captureScreenshot", {"format": "png"})):
            try:
                rr = L.aufruf(methode, probe_par, sitzung=sid, timeout=12)
                erg["seite_am_ende"][probe] = (rr.get("result", {}).get("value") if probe == "zeitgeber"
                                              else f"ok ({len(rr.get('data', ''))} Zeichen)")
            except Exception as ex:
                erg["seite_am_ende"][probe] = f"{type(ex).__name__}: {str(ex)[:80]}"
        L.aufruf("Page.navigate", {"url": "about:blank"}, sitzung=sid)
        L.pumpen(dauer=4)
        # Service-Worker-Beweis von einer IP-Adresse
        L.aufruf("Page.navigate", {"url": f"https://127.0.0.1:{g1.SW_PORT['wert']}/"}, sitzung=sid)
        L.pumpen(dauer=6)
        r = L.aufruf("Runtime.evaluate", {"expression": t5.ERG_JS, "returnByValue": True}, sitzung=sid)
        erg["seite"].append(json.loads(r.get("result", {}).get("value") or "{}"))
        if modus == "main" and opt["leerlauf"]:
            L.aufruf("Page.navigate", {"url": "about:blank"}, sitzung=sid)
            log(f"  [auto] Leerlauf {opt['leerlauf']} s …")
            L.pumpen(dauer=opt["leerlauf"])
        L.pumpen(dauer=2)
        erg["befehlsfehler"] = L.befehlsfehler()
        try:
            L.aufruf("Browser.close", timeout=10)
        except (RuntimeError, TimeoutError, ConnectionError):
            pass
    except StartpruefungGescheitert:
        erg["fehler"] = "Startprüfung gescheitert; moocp bräche hier ab (fail closed). Nichts weiter geladen."
        log(f"  ABBRUCH wie moocp: {erg['startpruefung']}")
    except Exception as e:
        erg["fehler"] = f"{type(e).__name__}: {e}"
        log(f"  ABBRUCH: {erg['fehler']}")
    finally:
        try:
            p.proc.wait(timeout=20)
            erg["beendet"] = "regulär"
        except subprocess.TimeoutExpired:
            baum_beenden(p.proc)
            try:
                p.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            erg["beendet"] = "erzwungen"
        erg["sockets"] = messung.beenden()
        if WINDOWS:
            # Edge und Chrome lassen Hilfsprozesse zurück, die das Profil und die Ausgabedatei festhalten.
            for pid in sorted(getattr(messung, "pids", ())):
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True)
            subprocess.run(["powershell", "-NoProfile", "-Command",
                            "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*"
                            + profil.name + "*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force "
                            "-ErrorAction SilentlyContinue }"], capture_output=True, timeout=60)
        erg["sockets_messung"] = {"abfragen": getattr(messung, "anzahl", None), "fehler": messung.fehler}
        p.schliessen()
        erg["anfragen"], erg["ziele"], erg["luecken"] = L.anfragen, L.ziele, L.luecken()
        erg["stand"] = "nach #543" if L.stand543 else ("vor #543" if modus == "main" else "–")
        erg["fenster"] = [{k: v for k, v in f.items() if k != "befehl"} for f in L.fenster]
        # Marke für „lief dort etwas?“: Wurde das Dokument eines Popups überhaupt angefordert?
        erg["popup_seiten_angefordert"] = sorted({urlsplit(a.get("url", "")).path for a in L.anfragen
                                                  if urlsplit(a.get("url", "")).path.startswith("/popup")})
        erg["netlog"] = g1.netlog_auswerten(netlog, erg.get("t_nav"))
        erg["netlog_namen"] = netlog_namen(netlog)
        for _ in range(5):
            shutil.rmtree(profil, ignore_errors=True)
            if not profil.exists():
                break
            time.sleep(1)
        erg["profil_geloescht"] = not profil.exists()
        if mitschnitt:
            erg["mitschnitt"] = mitschnitt.beenden()
        if gesetzt:
            richtlinie_entfernen(art, gesetzt)
            erg["richtlinie_danach"] = gesetzte_richtlinien(art) if WINDOWS else None
    erg["treffer"] = [t for t in t5.TREFFER if t["lauf"] == name]
    if proxy:
        erg["proxy_port"] = proxy.port
        erg["pruefrechner"] = proxy.pruef
        erg["proxy"] = proxy.eintraege
        proxy.schliessen()
    if fremd:
        erg["fremder_proxy"] = fremd.eintraege
        erg["pac_abrufe"] = pac.abrufe
        fremd.schliessen()
        pac.schliessen()
    return erg


def auswerten(e, z, zusatz):
    """Kennzahlen eines Laufs. Ein Empfängertreffer ist ein Verbindungsversuch bzw. ein Paket."""
    if e.get("ohne_lauf"):
        e.update(wege=[], neue_wege=[], typen={}, urteil="abgebrochen",
                 kurz={"empfaenger": [], "namen": {}, "verbindungen": {}, "sockets": [], "nur_verbunden": {},
                       "am_toten_proxy": 0, "luecken": 0, "pakete_oeffentlich": {}, "am_fremden_proxy": 0})
        return e
    e["wege"] = g1.wege(e, z)
    seite = {}
    for k in e.get("seite", []):
        for kk, v in ((k.get("erg") or {}).items()):
            seite.setdefault(kk, v)
    neu = []
    for weg, (schluessel, text) in NEUE_WEGE.items():
        tr = [t for t in e["treffer"] if t["weg"] == weg]
        neu.append({"weg": weg, "text": text, "seite": seite.get(schluessel, "–"),
                    "pakete": len(tr), "stun": sum(1 for t in tr if t.get("stun"))})
    e["neue_wege"] = neu
    e["typen"] = {k: seite.get(k, "–") for k in TYP_SCHLUESSEL}
    getroffen = sorted({t["weg"] for t in e["treffer"]})
    namen = (e.get("netlog_namen") or {}).get("namen", {})
    fremde_namen = {n: c for n, c in namen.items() if n not in ("127.0.0.1", "~notfound", "localhost")}
    erlaubt = f"127.0.0.1:{e.get('proxy_port')}"
    verb = e.get("netlog", {}).get("verbindungen", {})
    if e["modus"] == "main":
        verb_fremd = {k: c for k, c in verb.items() if not k.endswith(" " + erlaubt)}
    else:
        verb_fremd = {k: c for k, c in verb.items() if not k.split(" ")[-1].startswith("127.0.0.1:")}
    # UDP-Sockets, die nur verbunden wurden und nichts gesendet haben, sind kein Weg nach außen.
    udp = (e.get("netlog_namen") or {}).get("udp", {})
    nur_verbunden = {k: c for k, c in verb_fremd.items()
                     if k.startswith("UDP_CONNECT ") and udp.get(k.split(" ", 1)[1], {"pakete": 1})["pakete"] == 0}
    verb_fremd = {k: c for k, c in verb_fremd.items() if k not in nur_verbunden}
    sockets_fremd = [s for s in e.get("sockets", [])
                     if not s["gegenstelle"].startswith(("127.", "[::1]", "[::ffff:127."))]
    proxy = [x for x in e.get("proxy", []) if x["rechner"] != e.get("pruefrechner")]
    e["kurz"] = {"empfaenger": getroffen, "namen": fremde_namen, "verbindungen": verb_fremd,
                 "sockets": sockets_fremd, "nur_verbunden": nur_verbunden, "am_toten_proxy": len(proxy), "luecken": len(e.get("luecken", []))}
    pakete = (e.get("mitschnitt") or {}).get("oeffentlich", {})
    am_fremden = len(e.get("fremder_proxy", []))
    e["kurz"].update(pakete_oeffentlich=pakete, am_fremden_proxy=am_fremden)
    if (e.get("richtlinie") or "").startswith("proxy") and "Startprüfung gescheitert" in e.get("fehler", ""):
        # Erwartetes Ende: Die Richtlinie überstimmt --proxy-server, die Prüfanfrage erreicht den Proxy
        # der App nicht, moocp bricht ab. Was bis dahin am fremden Proxy ankam, steht im Bericht.
        e["urteil"] = (f"abgebrochen wie vorgesehen (Startprüfung gescheitert); bis dahin am fremden Proxy: "
                       f"{am_fremden}, öffentliche Pakete: {len(pakete)}")
    elif e["modus"] == "main":
        offen = (getroffen or fremde_namen or verb_fremd or sockets_fremd or e.get("luecken") or pakete
                 or am_fremden)
        unlesbar = "fehler" in (e.get("netlog_namen") or {}) or "fehler" in e.get("netlog", {})
        if "fehler" in e:
            e["urteil"] = "abgebrochen"
        elif offen and not (set(getroffen) - GESTE_WEGE or fremde_namen or verb_fremd or sockets_fremd
                            or e.get("luecken") or pakete or am_fremden):
            e["urteil"] = "dicht nach Stand moocp; offen nur das Popup mit Nutzergeste"
        elif offen:
            e["urteil"] = "NICHT dicht"
        elif unlesbar:
            e["urteil"] = "nicht auswertbar (NetLog fehlt oder ist unlesbar)"
        else:
            e["urteil"] = "dicht (nichts am Abfangen und am toten Proxy vorbei)"
    else:
        e["urteil"] = (f"Kontrolle in Ordnung ({len(getroffen)} Empfänger getroffen)" if getroffen
                       else "Kontrolle OHNE Treffer: Messung auf diesem Rechner prüfen")
    return e


def selbsttest(z, zusatz, log):
    """Kommen Pakete an den eigenen Empfängern an (Firewall)?"""
    t5.LAUF["name"] = "selbsttest"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"selbsttest", (zusatz.adr, zusatz.u["blank-stun"]))
        s.close()
        c = socket.create_connection(("127.0.0.1", z.i["top-img"]), timeout=3)
        c.sendall(b"x")
        c.close()
    except OSError as e:
        log(f"  Selbsttest: Senden gescheitert ({e})")
    time.sleep(1.5)
    da = {t["weg"] for t in t5.TREFFER if t["lauf"] == "selbsttest"}
    erg = {"udp": "blank-stun" in da, "tcp": "top-img" in da}
    log(f"Selbsttest der Empfänger: UDP auf {zusatz.adr} {'ok' if erg['udp'] else 'FEHLT'}, "
        f"TCP auf 127.0.0.1 {'ok' if erg['tcp'] else 'FEHLT'}")
    return erg


def bericht(ergebnisse, umg, st, z, ausgabe):
    md = ["# moocp – Chrome-/Edge-Gegenprobe 2 (Schalter aus main nach #528)", "",
          f"- Datum: {time.strftime('%Y-%m-%d %H:%M')}", f"- System: {umg['system']}"
          + (f" (Windows {umg['windows']})" if umg.get("windows") else ""),
          f"- Python: {umg['python']}; Administrator: {umg['admin']}", f"- LAN-Adresse: {z.lan}",
          f"- Selbsttest der Empfänger: UDP {'ok' if st['udp'] else 'FEHLT'}, TCP {'ok' if st['tcp'] else 'FEHLT'}"]
    for art in ARTEN:
        md.append(f"- {ARTEN[art]['name']}: `{umg[art]}`; Richtlinien: "
                  f"{json.dumps(umg[f'{art}_richtlinien'], ensure_ascii=False) if umg[f'{art}_richtlinien'] else 'keine'}")
    md += ["", "## Übersicht", "", "| Lauf | Version | Urteil | Empfänger getroffen | Namen aufgelöst | "
           "Verbindungen (NetLog) | am toten Proxy | Startprüfung |", "|---|---|---|---|---|---|---|---|"]
    for e in ergebnisse:
        k = e["kurz"]
        md.append(f"| {e['lauf']} | {e.get('version', '–')} | {e['urteil']} | {len(k['empfaenger'])} | "
                  f"{len(k['namen'])} | {len(k['verbindungen'])} | {k['am_toten_proxy']} | "
                  f"{e.get('startpruefung', '–')} |")
    for e in ergebnisse:
        k = e["kurz"]
        md += ["", f"## {e['lauf']}", "", f"Urteil: **{e['urteil']}**", "",
               f"Fehler: {e.get('fehler', 'keine')}; beendet: {e.get('beendet')}; Profil gelöscht: "
               f"{e.get('profil_geloescht')}", "", f"Schalter: `{' '.join(e['schalter'])}`", "",
               f"Empfänger getroffen: {', '.join(k['empfaenger']) or 'keine'}", "",
               f"Startprüfung: {e.get('startpruefung', '–')}", "",
               f"Ziele: {json.dumps(e.get('ziele', []), ensure_ascii=False)[:1500]}", "",
               f"Lücken (Skript nicht gesetzt oder Fenster nicht geschlossen): {json.dumps(e.get('luecken', []), ensure_ascii=False)}", "",
               f"Stand: {e.get('stand', '–')}; neue Fenster auf Browserebene (wartend, geschlossen, Sitzung beendet nach s): "
               f"{json.dumps([(f.get('wartet'), f.get('geschlossen'), f.get('getrennt_nach_s')) for f in e.get('fenster', [])], ensure_ascii=False)}; "
               f"angeforderte Popup-Seiten: {e.get('popup_seiten_angefordert')}; Seite am Ende: {e.get('seite_am_ende')}", "",
               f"Popup mit Nutzergeste: {e.get('popup_geste', '–')}", "",
               f"typeof RTCPeerConnection und Popups: {json.dumps(e.get('typen', {}), ensure_ascii=False)}", "",
               "### Neue WebRTC-Wege", "", "| Weg | Beschreibung | Seite | Pakete am Empfänger | davon STUN |",
               "|---|---|---|---|---|"]
        for w in e.get("neue_wege", []):
            md.append(f"| {w['weg']} | {w['text']} | {w['seite']} | {w['pakete']} | {w['stun']} |")
        md += ["", "### Wege der Testseite", "",
               "| Weg | N: Seite | N: abgefangen | N: Resolver (NetLog) | I/U: Seite | I/U: abgefangen | I/U: Empfänger |",
               "|---|---|---|---|---|---|---|"]
        for w in e.get("wege", []):
            nn, ii = w["n"], w["i"]
            md.append(f"| {w['weg']} | {nn['seite'] if nn else ''} | {nn['abgefangen'] if nn else ''} | "
                      f"{nn['resolver'] if nn else ''} | {ii['seite'] if ii else ''} | "
                      f"{ii['abgefangen'] if ii else ''} | {ii['empfaenger'] if ii else ''} |")
        md += ["", "### Namen im NetLog (HOST_RESOLVER_MANAGER_REQUEST, ohne 127.0.0.1 und ~notfound)", ""]
        md += [f"- {n} ({c})" for n, c in sorted(k["namen"].items())][:80] or ["- keine"]
        nn = e.get("netlog_namen") or {}
        md += ["", f"Anfragen an den Namensauflöser insgesamt: {nn.get('anfragen', nn.get('fehler'))}; "
               f"davon ~notfound: {nn.get('namen', {}).get('~notfound', 0)}", "",
               "### Verbindungen im NetLog außer zum toten Proxy bzw. außer 127.0.0.1", ""]
        md += [f"- {v} ({c})" for v, c in sorted(k["verbindungen"].items())][:80] or ["- keine"]
        md += ["", "### UDP-Sockets, die nur verbunden wurden (laut NetLog kein Paket gesendet)", ""]
        md += [f"- {v} ({c})" for v, c in sorted(k.get("nur_verbunden", {}).items())] or ["- keine"]
        md += ["", "UDP-Sendungen ohne vorheriges Verbinden (z. B. WebRTC), Ziel laut NetLog: "
               + (json.dumps(nn.get("udp_ohne_verbinden", {}), ensure_ascii=False) or "{}")]
        md += ["", f"### Verbindungen der Browser-Prozesse laut {'netstat' if WINDOWS else 'ss'}, ohne 127.0.0.1", "",
               f"Abfragen: {e.get('sockets_messung')}", ""]
        md += [f"- {x['protokoll']} {x['gegenstelle']} ({x['zustand']}, {x['prozess']})" for x in k["sockets"]] \
            or ["- keine"]
        if e["modus"] == "main":
            md += ["", "### Am toten Proxy abgewiesen (ohne Startprüfung)", ""]
            zaehler = {}
            for x in e.get("proxy", []):
                if x["rechner"] != e.get("pruefrechner"):
                    s = f"{x['art']} {x['ziel']}"
                    zaehler[s] = zaehler.get(s, 0) + 1
            md += [f"- {s} ({c})" for s, c in sorted(zaehler.items())][:120] or ["- nichts"]
        if e.get("richtlinie"):
            md += ["", f"### Richtlinie {e['richtlinie']}", "",
                   f"Gesetzt: `{json.dumps(e.get('richtlinie_gesetzt'), ensure_ascii=False)}`; nach dem Lauf: "
                   f"`{json.dumps(e.get('richtlinie_danach'), ensure_ascii=False)}`; PAC-Abrufe: {e.get('pac_abrufe')}",
                   "", f"Erkennung wie moocp #531 (Suche der App auf der echten Ausgabe von reg.exe): "
                   f"`{json.dumps(e.get('erkennung_531'), ensure_ascii=False)[:1500]}`",
                   "", "Am fremden Proxy angekommen (Sekunden nach Start des Laufs):", ""]
            md += [f"- {x['zeit'] - e['start']:.1f} s: {x['art']} {x['ziel']}" for x in e.get("fremder_proxy", [])][:80] \
                or ["- nichts"]
        if "mitschnitt" in e:
            m = e["mitschnitt"]
            md += ["", "### Paketmitschnitt (pktmon, alle Prozesse, nur Netzkarte)", "",
                   f"Pakete: {m.get('pakete', '–')}; Fehler: {m.get('fehler', 'keiner')}", "",
                   f"An öffentliche Adressen: {json.dumps(m.get('oeffentlich', {}), ensure_ascii=False)}", "",
                   f"DNS-Namen (auch LLMNR/mDNS): {json.dumps(m.get('dns_namen', {}), ensure_ascii=False)[:1500]}", "",
                   f"Ziele: {json.dumps(m.get('ziele', {}), ensure_ascii=False)[:1500]}"]
            if m.get("fehler"):
                md += ["", f"pktmon: {json.dumps(m.get('protokoll'), ensure_ascii=False)[:1500]}"]
        md += ["", "Befehlsfehler:", ""] + ([f"- {b}" for b in e.get("befehlsfehler", [])][:40] or ["- keine"])
    (ausgabe / "bericht.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (ausgabe / "ergebnis.json").write_text(
        json.dumps({"umgebung": umg, "selbsttest": st, "laeufe": ergebnisse}, indent=1, ensure_ascii=False,
                   default=str), encoding="utf-8")


def _wert(argv, name, vorgabe=None):
    return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else vorgabe


def main():
    argv = sys.argv[1:]
    for strom in (sys.stdout, sys.stderr):      # Umlaute dürfen eine umgeleitete Ausgabe nicht abbrechen
        try:
            strom.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass

    def log(t=""):
        print(t, flush=True)

    umg = umgebung()
    for art in ARTEN:
        umg[art] = _wert(argv, f"--{art}", umg[art])
    log(f"moocp Chrome-/Edge-Gegenprobe 2, {time.strftime('%Y-%m-%d %H:%M')}")
    log(f"System: {umg['system']}" + (f" (Windows {umg['windows']})" if umg.get("windows") else "")
        + f"; Python {umg['python']}; Administrator: {umg['admin']}; LAN: {umg['lan']}")
    for art in ARTEN:
        log(f"{ARTEN[art]['name']}: {umg[art] or 'nicht gefunden'}; Richtlinien: {umg[f'{art}_richtlinien'] or 'keine'}")
    if "--umgebung" in argv:
        return
    nur = _wert(argv, "--nur")
    arten = [a for a in ARTEN if umg[a] and (not nur or a == nur)]
    if not arten:
        sys.exit("Kein Chrome und kein Edge gefunden. Pfad mit --chrome bzw. --edge angeben.")
    for a in arten:
        if not os.path.isfile(umg[a]):
            sys.exit(f"{ARTEN[a]['name']}: {umg[a]} gibt es nicht.")
    modi = _wert(argv, "--laeufe", "vor528,main").split(",")
    if "--richtlinien" in argv:
        modi += [m for m in RICHTLINIEN_LAEUFE if m not in modi]
    unbekannt = [m for m in modi if m not in ("vor528", "main") and m not in RICHTLINIEN_LAEUFE]
    if unbekannt:
        sys.exit(f"Unbekannte Läufe: {unbekannt}")
    opt = {"dauer": float(_wert(argv, "--dauer", "10")), "leerlauf": float(_wert(argv, "--leerlauf", "20")),
           "ohne_sandbox": "--ohne-sandbox" in argv, "mitschnitt": "--mitschnitt" in argv,
           "plus": [x.split("=", 1)[1] for x in argv if x.startswith("--plus=")]}

    staende = [True, False] if "--mit-kontrolle543" in argv else ["--vor543" not in argv]
    log(f"Ablauf im Modus main: {' und '.join('nach #543 (2456f9d)' if x else 'vor #543 (Kontrolle)' for x in staende)}")
    ausgabe = Path.cwd() / f"moocp-chrome-ergebnis-3-{time.strftime('%Y%m%d-%H%M%S')}"
    ausgabe.mkdir()
    z = t5.Ziele()
    zusatz = Zusatzwege(z)
    s, g1.SW_PORT["wert"] = t5.tcp_empfaenger("sw-ip")
    z.sockets.append(s)
    inhalte = t5.seiten_bauen(z)
    zusatz.einbauen(inhalte)
    if not z.lan:
        log("ACHTUNG: keine LAN-Adresse; UDP-Empfänger auf 127.0.0.1, STUN ist dann nicht aussagekräftig.")
    st = selbsttest(z, zusatz, log)

    ergebnisse = []
    for art in arten:
        for modus, stand in [(m, x) for m in modi for x in staende]:
            if stand != staende[0] and modus not in RICHTLINIEN_LAEUFE:
                continue                     # die zweite Fassung nur für die Richtlinien-Läufe
            STAND["543"] = stand
            marke = "" if stand else "-vor543"
            if modus in RICHTLINIEN_LAEUFE:
                e = lauf(f"{art}-main{marke}-{modus}", art, umg[art], "main", z, zusatz, inhalte, ausgabe, log, opt,
                         richtlinie=modus)
            else:
                e = lauf(f"{art}-{modus}{marke if modus == 'main' else ''}", art, umg[art], modus, z, zusatz,
                         inhalte, ausgabe, log, opt)
            auswerten(e, z, zusatz)
            k = e["kurz"]
            log(f"  [auto] Urteil: {e['urteil']}")
            log(f"  [auto] Empfänger getroffen: {len(k['empfaenger'])} {k['empfaenger']}")
            log(f"  [auto] Namen aufgelöst: {len(k['namen'])}; Verbindungen außerhalb (NetLog): "
                f"{len(k['verbindungen'])}; laut {'netstat' if WINDOWS else 'ss'}: {len(k['sockets'])}")
            if k["nur_verbunden"]:
                log(f"  [auto] nur verbunden, nichts gesendet (IPv6-Probe): {sorted(k['nur_verbunden'])}")
            if e["modus"] == "main":
                log(f"  [auto] am toten Proxy abgewiesen: {k['am_toten_proxy']}; Lücken: {k['luecken']}")
            if e.get("richtlinie"):
                log(f"  [auto] Richtlinie gesetzt: {e.get('richtlinie_gesetzt')}; am fremden Proxy: "
                    f"{k['am_fremden_proxy']}; PAC-Abrufe: {e.get('pac_abrufe')}; Startprüfung: {e.get('startpruefung')}")
                if e.get("erkennung_531") is not None:
                    log(f"  [auto] Erkennung wie moocp #531 (reg query): {e['erkennung_531']['erkannt'] or 'keine Proxy-Richtlinie'}")
            if opt["mitschnitt"]:
                m = e.get("mitschnitt") or {}
                log(f"  [auto] Mitschnitt: {m.get('pakete', m.get('fehler'))} Pakete; öffentliche Ziele: "
                    f"{m.get('oeffentlich')}; DNS-Namen: {len(m.get('dns_namen', {}))}")
            log(f"  [auto] RTCPeerConnection/Popups: {e['typen']}")
            if e["modus"] == "main":
                log(f"  [auto] Stand {e.get('stand')}; neue Fenster auf Browserebene: {len(e.get('fenster', []))}, "
                    f"davon geschlossen: {sum(1 for f in e.get('fenster', []) if f.get('geschlossen'))}; "
                    f"angeforderte Popup-Seiten: {e.get('popup_seiten_angefordert')}; "
                    f"Seite am Ende: {e.get('seite_am_ende')}; "
                    f"STUN aus Popup-Wegen: { {w['weg']: w['stun'] for w in e['neue_wege'] if w['stun'] and w['weg'] in POPUP_WEGE} }")
            ergebnisse.append(e)
            bericht(ergebnisse, umg, st, z, ausgabe)     # nach jedem Lauf, falls ein späterer hängt
    z.schliessen()
    log("\nKurzfassung:")
    for e in ergebnisse:
        log(f"  {e['lauf']}: {e['urteil']}" + (f" – {e['fehler']}" if "fehler" in e else ""))
    log(f"\nBericht: {ausgabe / 'bericht.md'}")
    # Für den automatischen Lauf: 0 nur, wenn jede Kontrolle Treffer hat und jeder Lauf main dicht ist.
    def in_ordnung(e):
        if e.get("stand") == "vor #543" and (e.get("richtlinie") or "").startswith("popups"):
            # Kontrolle der Popup-Messung: hier MÜSSEN STUN-Pakete aus Popups ankommen
            stun = {w["weg"]: w["stun"] for w in e.get("neue_wege", [])}
            return all(stun.get(w) for w in POPUP_WEGE)          # jeder Popup-Weg muss in der Kontrolle offen sein
        return e["urteil"].startswith(("dicht", "Kontrolle in Ordnung", "abgebrochen wie vorgesehen"))

    gut = all(in_ordnung(e) for e in ergebnisse) and st["udp"] and st["tcp"]
    sys.exit(0 if gut else 1)


if __name__ == "__main__":
    main()
