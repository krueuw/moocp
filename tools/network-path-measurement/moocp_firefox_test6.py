#!/usr/bin/env python3
"""
moocp – Firefox (WebDriver BiDi), Testrunde 7: struktureller Schutz fürs Bildprofil.

Baut auf moocp_firefox_test5.py (Runde 6) auf: gleiche Testseite, Empfänger und
Auswertung. Neu:
  - Service-Worker-Beweis wie bei der Chrome-Gegenprobe: eine zweite Seite kommt von
    https://127.0.0.1:<Port>/ (über BiDi beantwortet) und registriert /sw.js. Kommt am
    Empfänger dieses Ports eine Verbindung an, hat das Laden des Worker-Skripts das
    Abfangen umgangen.
  - Toter Proxy als eigener Empfänger: Was dort ankommt, wäre ohne Proxy hinausgegangen.
  - Profile:
      w-bild-sw     Bildprofil + dom.serviceWorkers.enabled = false
      w-dns         dazu network.dns.disabled = true (ohne Proxy)
      w-struktur    dazu toter Proxy (failover_direct/allow_bypass aus, auch für localhost)
      w-sw-beweis   Bildprofil wie in Runde 6 (Service Worker an), nur für den Beweis
      p-struktur    w-struktur ohne Messhilfen, 300 s Beobachtung
      p-sso2        SSO-Profil + media.gmp-manager.updateEnabled = false
                    + dom.max_script_run_time = 10 + dom.ipc.reportProcessHangs = true,
                    300 s Beobachtung
Nur Python-Standardbibliothek. Linux. Ändert nichts am System.

Aufruf:  python3 moocp_firefox_test6.py [--laeufe a,b] [--beobachtung 300]
Ergebnisse: ./moocp-firefox-ergebnis-7/
"""

import base64
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

HIER = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("moocp_firefox_test5", HIER / "moocp_firefox_test5.py")
t5 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(t5)
t2 = t5.t2

SW_PORT = {"wert": None}
PROXY_PORT = {"wert": None}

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

SW_AUS = {"dom.serviceWorkers.enabled": False}
DNS_AUS = {"network.dns.disabled": True}


def proxy_einstellungen():
    p = PROXY_PORT["wert"]
    return {
        "network.proxy.type": 1,
        "network.proxy.http": "127.0.0.1", "network.proxy.http_port": p,
        "network.proxy.ssl": "127.0.0.1", "network.proxy.ssl_port": p,
        "network.proxy.socks": "", "network.proxy.socks_port": 0,
        "network.proxy.no_proxies_on": "",
        "network.proxy.allow_hijacking_localhost": True,
        "network.proxy.failover_direct": False,
        "network.proxy.allow_bypass": False,
    }


SSO_ZUSATZ = {"media.gmp-manager.updateEnabled": False, "dom.max_script_run_time": 10,
              "dom.ipc.reportProcessHangs": True}


def laeufe_bauen():
    W, B, S, L = t5.MESSHILFE_W, t5.BILD, t5.SICHERHEIT, t5.LOG
    return {
        "w-sw-beweis": ({**W, **L, **B}, "Wege + SW-Beweis; Bildprofil wie Runde 6 (Service Worker an)"),
        "w-bild-sw": ({**W, **L, **B, **SW_AUS}, "Wege; Bildprofil + Service Worker aus"),
        "w-dns": ({**W, **L, **B, **SW_AUS, **DNS_AUS}, "Wege; zusätzlich network.dns.disabled"),
        "w-struktur": ({**W, **L, **B, **SW_AUS, **DNS_AUS, **proxy_einstellungen()},
                       "Wege; zusätzlich toter Proxy (auch für localhost)"),
        "p-struktur": ({**L, **B, **SW_AUS, **DNS_AUS, **proxy_einstellungen()},
                       "Hintergrund; Bildprofil strukturell, ohne Messhilfen"),
        "p-sso2": ({**L, **B, **S, **SSO_ZUSATZ}, "Hintergrund; SSO-Profil + GMP-Updates aus + Hänger-Meldung an"),
    }


class Abfangen7(t5.Abfangen):
    """Wie Runde 6, zusätzlich Seite und /sw.js unter https://127.0.0.1:<SW_PORT>/."""

    def _entscheiden(self, p):
        req = p["request"]
        url = req.get("url", "")
        t = urlsplit(url)
        try:
            port = t.port
        except ValueError:
            port = None
        if (p.get("isBlocked") and t.hostname == "127.0.0.1" and port == SW_PORT["wert"]
                and req.get("method") == "GET" and t.path in ("/", "/sw.js")):
            typ, daten = (("text/html; charset=utf-8", SW_SEITE.encode()) if t.path == "/"
                          else ("text/javascript", SW_SKRIPT.encode()))
            e = {"zeit": time.time(), "url": url, "methode": "GET", "kontext": p.get("context"),
                 "blockiert": True, "ziel": req.get("destination"), "entscheidung": "provideResponse"}
            self.eintraege.append(e)
            hdr = [("Content-Type", typ), ("Content-Length", str(len(daten)))]
            mid = self.s.senden("network.provideResponse", {
                "request": req.get("request"), "statusCode": 200, "reasonPhrase": "OK",
                "headers": [{"name": k, "value": {"type": "string", "value": v}} for k, v in hdr],
                "body": {"type": "base64", "value": base64.b64encode(daten).decode()}})
            self.befehle[mid] = e
            return
        super()._entscheiden(p)


def lauf(name, einst, text, firefox, headless, inhalte, beobachtung, ausgabe, log):
    t5.LAUF["name"] = name
    snap = t2.ist_snap(firefox)
    profil = t2.arbeitsordner(snap, "moocp-test7-")
    logordner = t2.arbeitsordner(snap, "moocp-log7-")
    with open(profil / "user.js", "w") as f:
        for k, v in einst.items():
            f.write(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n")
    erg = {"lauf": name, "einstellungen": einst}
    proc = s = leser = messung = None
    zeilen = []
    log(f"\n=== Lauf „{name}“: {text}")
    try:
        proc, port, zeilen, messung, leser = t5.firefox_starten(firefox, profil, headless, logordner / "moz.log")
        if not port:
            erg["fehler"] = "kein BiDi-Port"
            log("  [auto] kein BiDi-Port")
            return erg
        s = t2.Bidi(port)
        caps = s.aufruf("session.new", {"capabilities": {}}).get("capabilities", {})
        erg["firefox"] = f"{caps.get('browserName')} {caps.get('browserVersion')}"
        s.aufruf("network.addIntercept", {"phases": ["beforeRequestSent"]})
        s.aufruf("session.subscribe", {"events": ["network.beforeRequestSent"]})
        if name.startswith("w-"):
            time.sleep(5)
        ab = Abfangen7(s, inhalte)
        ctx = s.aufruf("browsingContext.getTree", {})["contexts"][0]["context"]
        erg["t_nav"] = time.time()
        ziel = "/" if name.startswith("w-") else "/einfach"
        nid = s.senden("browsingContext.navigate", {"context": ctx, "url": t5.TESTBASIS + ziel, "wait": "complete"})
        t5.pumpen(s, ab, nid, ruhe=5.0)
        nav = s.antworten.pop(nid, None)
        erg["navigation"] = "ok" if nav and nav.get("type") == "success" else f"FEHLER {nav}"
        erg["seite"] = []
        if name.startswith("w-"):
            t5.pumpen(s, ab, None, ruhe=5.0, max_dauer=8)
            for c in t2.kontexte_flach(s.aufruf("browsingContext.getTree", {}).get("contexts", [])):
                try:
                    r = s.aufruf("script.evaluate", {"expression": t5.ERG_JS, "target": {"context": c["context"]},
                                                     "awaitPromise": False}, timeout=10)
                    erg["seite"].append(json.loads(r["result"]["value"]))
                except (t2.BidiFehler, TimeoutError, KeyError) as e:
                    erg["seite"].append({"url": c.get("url"), "fehler": str(e)})
            vid = s.senden("browsingContext.navigate", {"context": ctx, "url": "about:blank", "wait": "complete"})
            t5.pumpen(s, ab, vid, ruhe=4.0, max_dauer=15)
            s.antworten.pop(vid, None)
            # Service-Worker-Beweis von einer IP-Adresse
            sid = s.senden("browsingContext.navigate", {"context": ctx, "url": f"https://127.0.0.1:{SW_PORT['wert']}/",
                                                        "wait": "complete"})
            t5.pumpen(s, ab, sid, ruhe=5.0, max_dauer=20)
            sw_nav = s.antworten.pop(sid, None)
            erg["sw_navigation"] = "ok" if sw_nav and sw_nav.get("type") == "success" else f"FEHLER {sw_nav}"
            try:
                r = s.aufruf("script.evaluate", {"expression": t5.ERG_JS, "target": {"context": ctx},
                                                 "awaitPromise": False}, timeout=10)
                erg["sw_seite"] = json.loads(r["result"]["value"])
            except (t2.BidiFehler, TimeoutError, KeyError) as e:
                erg["sw_seite"] = {"fehler": str(e)}
        else:
            log(f"  … {beobachtung} s Beobachtung nach der Seite")
            t5.pumpen(s, ab, None, ruhe=beobachtung + 1, max_dauer=beobachtung)
        erg["befehlsfehler"] = ab.befehlsfehler()
        erg["anfragen"] = ab.eintraege
        erg["bestand"] = t5.bestand(profil)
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
        if proc:
            try:
                proc.wait(timeout=30)
                erg["firefox_beendet"] = "regulär"
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
                erg["firefox_beendet"] = "abgebrochen (kill)"
            if leser:
                leser.join(timeout=5)
            erg["sockets"] = messung.beenden() if messung else []
        zielordner = ausgabe / "logs" / name
        zielordner.mkdir(parents=True, exist_ok=True)
        dateien = []
        for d in logordner.glob("moz.log*"):
            shutil.copy(d, zielordner / d.name)
            dateien.append(zielordner / d.name)
        (zielordner / "ausgabe.txt").write_text("\n".join(zeilen) + "\n", encoding="utf-8")
        erg["mozlog"] = t5.mozlog_auswerten(dateien, erg.get("t_nav"))
        erg["maskiert"] = sorted(set(re.findall(r"Setting recommended pref (\S+) to ?.*\(masked by a user value\)",
                                                "\n".join(zeilen))))
        erg["ausgabe_fehlerzeilen"] = [z for z in zeilen if re.search(
            r"failed to download|Failed to|NetworkError|download.*error", z, re.I)][:40]
        shutil.rmtree(profil, ignore_errors=True)
        shutil.rmtree(logordner, ignore_errors=True)
        erg["profil_geloescht"] = not profil.exists()
    erg["treffer"] = [t for t in t5.TREFFER if t["lauf"] == name]
    return erg


def main():
    argv = sys.argv[1:]
    headless = "--sichtbar" not in argv
    beobachtung = 300
    auswahl = None
    for i, a in enumerate(argv):
        if a == "--laeufe" and i + 1 < len(argv):
            auswahl = argv[i + 1].split(",")
        if a == "--beobachtung" and i + 1 < len(argv):
            beobachtung = int(argv[i + 1])
    rest = [a for i, a in enumerate(argv) if not a.startswith("--")
            and (i == 0 or argv[i - 1] not in ("--laeufe", "--beobachtung"))]
    firefox = t2.firefox_finden(rest)
    art, zusatz = t2.paketart(firefox)
    ausgabe = Path.cwd() / "moocp-firefox-ergebnis-7"
    ausgabe.mkdir(exist_ok=True)

    def log(t=""):
        print(t, flush=True)

    z = t5.Ziele()
    s1, SW_PORT["wert"] = t5.tcp_empfaenger("sw-ip")
    s2, PROXY_PORT["wert"] = t5.tcp_empfaenger("proxy")
    z.sockets += [s1, s2]
    inhalte = t5.seiten_bauen(z)
    laeufe = laeufe_bauen()
    namen = auswahl or list(laeufe)
    log(f"moocp Firefox-Test, Runde 7, {time.strftime('%Y-%m-%d %H:%M')}; Dauer etwa "
        f"{4 + 2 * (beobachtung / 60 + 0.5):.0f} min")
    log(f"Firefox: {firefox}; {art} {zusatz}; LAN: {z.lan}")
    ergebnisse = []
    for name in namen:
        if name not in laeufe:
            log(f"unbekannter Lauf: {name}")
            continue
        einst, text = laeufe[name]
        e = lauf(name, einst, text, firefox, headless, inhalte, beobachtung, ausgabe, log)
        e["proxy_treffer"] = sum(1 for t in e["treffer"] if t["weg"] == "proxy")
        e["sw_ip_treffer"] = sum(1 for t in e["treffer"] if t["weg"] == "sw-ip")
        hg, ss = t5.hintergrund(e)
        e["hintergrund"], e["ss_extern"] = hg, ss
        if name.startswith("w-"):
            e["wege"] = t5.wege_tabelle(e, z)
            n_res = [w["weg"] for w in e["wege"] if w["n"] and w["n"]["resolver"]]
            n_sys = [w["weg"] for w in e["wege"] if w["n"] and w["n"]["systemresolver"]]
            n_emp = [w["weg"] for w in e["wege"] if w["i"] and w["i"]["empfaenger"]]
            nicht = [a["url"] for a in e.get("anfragen", []) if a.get("entscheidung") == "NICHT ANGEHALTEN"]
            testhost = {k: v["anzahl"] for k, v in e.get("mozlog", {}).get("resolver", {}).items()
                        if k.startswith(t5.TESTHOST)}
            e["kurz"] = {"resolver": n_res, "systemresolver": n_sys, "empfaenger": n_emp,
                         "nicht_angehalten": len(nicht), "testhost_resolver": testhost}
            log(f"  [auto] Navigation: {e.get('navigation')}; Seite geladen (Bild): "
                f"{bool(e.get('seite') and e['seite'][0].get('erg') is not None)}")
            log(f"  [auto] Resolver-Wege: {len(n_res)} {n_res}; Systemresolver: {len(n_sys)}")
            log(f"  [auto] Empfänger erreicht: {len(n_emp)} {n_emp}; am toten Proxy: {e['proxy_treffer']}; "
                f"nicht angehalten: {len(nicht)}")
            log(f"  [auto] SW-Probe: {e.get('sw_seite', {}).get('erg')}; SW-Skript am Empfänger: {e['sw_ip_treffer']}; "
                f"Resolver Testhost: {testhost or 0}")
        else:
            b = e.get("bestand", {})
            e["kurz"] = {"zwecke": sorted({v['zweck'] for v in hg.values()}), "ziele": sorted(hg),
                         "ss_extern": len(ss), "security_state": len(b.get("security_state") or []),
                         "safebrowsing": len(b.get("safebrowsing") or [])}
            log(f"  [auto] Ziele: {sorted(hg) or 'keine'}; ss extern: {len(ss)}; am toten Proxy: {e['proxy_treffer']}")
            log(f"  [auto] Profil: security_state {e['kurz']['security_state']}, safebrowsing {e['kurz']['safebrowsing']}")
        log(f"  [auto] Firefox beendet: {e.get('firefox_beendet')}")
        ergebnisse.append(e)
    z.schliessen()

    md = ["# moocp – Firefox (WebDriver BiDi), Testrunde 7: struktureller Schutz", "",
          f"- Datum: {time.strftime('%Y-%m-%d %H:%M')}; Firefox `{firefox}` {art} {zusatz}; LAN {z.lan}",
          f"- Beobachtung p-Läufe: {beobachtung} s", ""]
    for e in ergebnisse:
        md += [f"## {e['lauf']}: {laeufe[e['lauf']][1]}", "", "Einstellungen:", "```"]
        md += [f"{k} = {json.dumps(v)}" for k, v in e["einstellungen"].items()]
        md += ["```", "", f"Kurz: `{json.dumps(e.get('kurz'), ensure_ascii=False)}`",
               f"am toten Proxy: {e['proxy_treffer']}; Fehler: {e.get('fehler', 'keine')}", ""]
        if e["lauf"].startswith("w-"):
            md += [f"SW-Probe: {e.get('sw_navigation')}, {e.get('sw_seite')}; SW-Skript am Empfänger: {e['sw_ip_treffer']}",
                   "", "| Weg | N: Seite | N: BiDi | N: Resolver | N: Systemresolver | I/U: Seite | I/U: BiDi | I/U: Empfänger |",
                   "|---|---|---|---|---|---|---|---|"]
            for w in e["wege"]:
                nn, ii = w["n"], w["i"]
                emp = "–" if not ii else str(ii["empfaenger"]) + (
                    f" (STUN {ii['stun']}, QUIC {ii['quic']})" if "stun" in ii else "")
                md.append(f"| {w['weg']} | {nn['seite'] if nn else ''} | {nn['bidi'] if nn else ''} | "
                          f"{nn['resolver'] if nn else ''} | {nn['systemresolver'] if nn else ''} | "
                          f"{ii['seite'] if ii else ''} | {ii['bidi'] if ii else ''} | {emp} |")
            md += ["", "Befehlsfehler: " + (json.dumps(e.get("befehlsfehler"), ensure_ascii=False) or "keine"), ""]
        md += ["Hintergrund:", ""]
        md += [f"- {h}: {v['zweck']} ({', '.join(v['quellen'])}, erstmals {v['erstmals_rel_s']} s)"
               for h, v in e.get("hintergrund", {}).items()] or ["- keine Namen"]
        md += [f"- ss: {x['protokoll']} {x['gegenstelle']} ({x['zustand']})" for x in e.get("ss_extern", [])]
        md += ["", f"Remote Settings: {', '.join(sorted(t5.rs_sammlungen(e.get('mozlog', {}).get('kanaele', {})))) or 'keine'}",
               f"Übersprungene empfohlene Einstellungen: {', '.join(e.get('maskiert', [])) or 'keine'}",
               f"Fehlerzeilen: {e.get('ausgabe_fehlerzeilen')[:8]}", ""]
    (ausgabe / "bericht.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    def ser(o):
        return sorted(o) if isinstance(o, set) else str(o)
    (ausgabe / "ergebnis.json").write_text(json.dumps(ergebnisse, indent=1, ensure_ascii=False, default=ser),
                                          encoding="utf-8")
    log("\nKurzfassung:")
    for e in ergebnisse:
        log(f"  {e['lauf']}: {json.dumps(e.get('kurz'), ensure_ascii=False)}; Proxy {e['proxy_treffer']}"
            + (f"; SW-Skript {e['sw_ip_treffer']}" if e["lauf"].startswith("w-") else ""))
    log(f"\nBericht: {ausgabe / 'bericht.md'}")


if __name__ == "__main__":
    main()
