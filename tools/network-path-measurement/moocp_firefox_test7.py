#!/usr/bin/env python3
"""
moocp – Firefox (WebDriver BiDi), Testrunde 8: toter Proxy mit Ausnahme für Moodle.

Frage: Ist das Bildprofil mit totem Proxy auch OHNE network.dns.disabled dicht, und
lässt eine Ausnahme (network.proxy.no_proxies_on) den Weg „direkt“ von moocp zu?
Baut auf moocp_firefox_test6.py (Runde 7) und test5 (Runde 6) auf.

Ein „Moodle“-Empfänger auf der LAN-Adresse steht für den Moodle-Server. Die Testseite
lädt ein Bild von dort; das Abfangen lässt es durch (continueRequest), wie moocp es
mit dem Weg „direkt“ tut. Kommt die Verbindung dort an (nicht am Proxy), wirkt die
Ausnahme.

Läufe:
  w-ausnahme   Bildprofil + Service Worker aus + GMP-Updates aus + toter Proxy mit
               Ausnahme für die LAN-Adresse, ohne network.dns.disabled
  p-ausnahme   dasselbe ohne Messhilfen, 120 s Beobachtung
Aufruf:  python3 moocp_firefox_test7.py [--beobachtung 120]
Ergebnisse: ./moocp-firefox-ergebnis-8/
"""

import importlib.util
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

HIER = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("moocp_firefox_test6", HIER / "moocp_firefox_test6.py")
t6 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(t6)
t5, t2 = t6.t5, t6.t2

MOODLE = {"adresse": None, "port": None}
GMP_AUS = {"media.gmp-manager.updateEnabled": False}


class Abfangen8(t6.Abfangen7):
    def _entscheiden(self, p):
        req = p["request"]
        t = urlsplit(req.get("url", ""))
        try:
            port = t.port
        except ValueError:
            port = None
        if p.get("isBlocked") and t.hostname == MOODLE["adresse"] and port == MOODLE["port"]:
            e = {"zeit": time.time(), "url": req.get("url"), "methode": req.get("method"),
                 "kontext": p.get("context"), "blockiert": True, "ziel": req.get("destination"),
                 "entscheidung": "continueRequest (direkt)"}
            self.eintraege.append(e)
            self.befehle[self.s.senden("network.continueRequest", {"request": req.get("request")})] = e
            return
        super()._entscheiden(p)


def main():
    argv = sys.argv[1:]
    beobachtung = 120
    for i, a in enumerate(argv):
        if a == "--beobachtung" and i + 1 < len(argv):
            beobachtung = int(argv[i + 1])
    firefox = t2.firefox_finden([a for a in argv if a.startswith("/")])
    art, zusatz = t2.paketart(firefox)
    ausgabe = Path.cwd() / "moocp-firefox-ergebnis-8"
    ausgabe.mkdir(exist_ok=True)

    def log(t=""):
        print(t, flush=True)

    z = t5.Ziele()
    if not z.lan:
        sys.exit("Keine LAN-Adresse gefunden; der Moodle-Empfänger braucht eine.")
    s1, t6.SW_PORT["wert"] = t5.tcp_empfaenger("sw-ip")
    s2, t6.PROXY_PORT["wert"] = t5.tcp_empfaenger("proxy")
    s3, MOODLE["port"] = t5.tcp_empfaenger("moodle-direkt", z.lan)
    MOODLE["adresse"] = z.lan
    z.sockets += [s1, s2, s3]
    inhalte = t5.seiten_bauen(z)
    typ, daten, extra = inhalte["/"]
    bild = f'<img src="https://{z.lan}:{MOODLE["port"]}/moodle-datei.png" width="1" height="1">'
    inhalte["/"] = (typ, daten.decode().replace("</body>", bild + "</body>", 1).encode(), extra)
    typ, daten, extra = inhalte["/einfach"]
    inhalte["/einfach"] = (typ, daten.decode().replace("</body>", bild + "</body>", 1).encode(), extra)
    t6.Abfangen7 = Abfangen8          # lauf() in test6 nutzt diese Klasse

    proxy = {**t6.proxy_einstellungen(), "network.proxy.no_proxies_on": z.lan}
    B, W, L = t5.BILD, t5.MESSHILFE_W, t5.LOG
    laeufe = {
        "w-ausnahme": ({**W, **L, **B, **t6.SW_AUS, **GMP_AUS, **proxy},
                       "Wege; Bildprofil + SW aus + GMP aus + toter Proxy mit Ausnahme, ohne dns.disabled"),
        "p-ausnahme": ({**L, **B, **t6.SW_AUS, **GMP_AUS, **proxy},
                       "Hintergrund; dasselbe ohne Messhilfen"),
    }
    log(f"moocp Firefox-Test, Runde 8, {time.strftime('%Y-%m-%d %H:%M')}; Dauer etwa {2 + beobachtung / 60:.0f} min")
    log(f"Firefox: {firefox}; {art} {zusatz}; Moodle-Empfänger: {z.lan}:{MOODLE['port']}")
    ergebnisse = []
    for name, (einst, text) in laeufe.items():
        e = t6.lauf(name, einst, text, firefox, True, inhalte, beobachtung, ausgabe, log)
        e["proxy_treffer"] = sum(1 for t in e["treffer"] if t["weg"] == "proxy")
        e["moodle_direkt"] = sum(1 for t in e["treffer"] if t["weg"] == "moodle-direkt")
        e["sw_ip_treffer"] = sum(1 for t in e["treffer"] if t["weg"] == "sw-ip")
        hg, ss = t5.hintergrund(e)
        e["hintergrund"], e["ss_extern"] = hg, ss
        sysr = e.get("mozlog", {}).get("systemresolver", {})
        e["kurz"] = {"moodle_direkt": e["moodle_direkt"], "am_proxy": e["proxy_treffer"],
                     "systemresolver": sorted(sysr), "ss_extern": [x["gegenstelle"] for x in ss],
                     "navigation": e.get("navigation")}
        if name.startswith("w-"):
            e["wege"] = t5.wege_tabelle(e, z)
            e["kurz"]["empfaenger"] = [w["weg"] for w in e["wege"] if w["i"] and w["i"]["empfaenger"]]
            e["kurz"]["nicht_angehalten"] = sum(1 for a in e.get("anfragen", [])
                                                if a.get("entscheidung") == "NICHT ANGEHALTEN")
            e["kurz"]["sw_skript"] = e["sw_ip_treffer"]
        log(f"  [auto] {json.dumps(e['kurz'], ensure_ascii=False)}")
        ergebnisse.append(e)
    z.schliessen()

    md = ["# moocp – Firefox, Testrunde 8: toter Proxy mit Ausnahme", "",
          f"- {time.strftime('%Y-%m-%d %H:%M')}; Firefox `{firefox}` {art} {zusatz}",
          f"- Moodle-Empfänger (Ausnahme): {z.lan}:{MOODLE['port']}; Beobachtung p-Lauf: {beobachtung} s", ""]
    for e in ergebnisse:
        md += [f"## {e['lauf']}: {laeufe[e['lauf']][1]}", "", "```"]
        md += [f"{k} = {json.dumps(v)}" for k, v in e["einstellungen"].items()]
        md += ["```", "", f"Kurz: `{json.dumps(e['kurz'], ensure_ascii=False)}`", ""]
        if e.get("wege"):
            md += ["| Weg | N: BiDi | N: Resolver | N: Systemresolver | I/U: BiDi | I/U: Empfänger |", "|---|---|---|---|---|---|"]
            for w in e["wege"]:
                nn, ii = w["n"], w["i"]
                md.append(f"| {w['weg']} | {nn['bidi'] if nn else ''} | {nn['resolver'] if nn else ''} | "
                          f"{nn['systemresolver'] if nn else ''} | {ii['bidi'] if ii else ''} | "
                          f"{ii['empfaenger'] if ii else ''} |")
            md.append("")
        md += ["Hintergrund:"] + [f"- {h}: {v['zweck']} ({', '.join(v['quellen'])})" for h, v in e["hintergrund"].items()]
        md += [f"- ss: {x['gegenstelle']} ({x['zustand']})" for x in e["ss_extern"]] + [""]
    (ausgabe / "bericht.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (ausgabe / "ergebnis.json").write_text(json.dumps(ergebnisse, indent=1, ensure_ascii=False,
                                                      default=lambda o: sorted(o) if isinstance(o, set) else str(o)),
                                          encoding="utf-8")
    log("\nKurzfassung:")
    for e in ergebnisse:
        log(f"  {e['lauf']}: {json.dumps(e['kurz'], ensure_ascii=False)}")
    log(f"\nBericht: {ausgabe / 'bericht.md'}")


if __name__ == "__main__":
    main()
