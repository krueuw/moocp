#!/usr/bin/env python3
"""
moocp – Firefox (WebDriver BiDi), Testrunde 10: unabhängiger Paketmitschnitt, genaues Profil,
selektiver Proxy (PAC), Rückfall-Schalter einzeln. Für den Tarball-Firefox 161.0.

Baut auf moocp_firefox_test8.py (Runde 9) auf und übernimmt dessen Läufe (Firefox unter strace,
Proxy-Empfänger, Kontrollen). Neu:
  - tcpdump an allen Netzanschlüssen außer Loopback (braucht sudo; vorher `sudo -v`), eine
    Aufnahme für die ganze Runde. Vor jedem Lauf 20 s Grundlinie ohne Firefox. Ausgewertet werden
    nur ausgehende Pakete: TCP-Verbindungsaufbau (SYN), UDP und alles andere, je Ziel; DNS-Fragen
    mit Namen. Was auch in einer Grundlinie vorkommt, wird als „auch ohne Firefox“ markiert.
  - strace-Auswertung korrigiert (Codex D5–D8): IPv6-Sockets, alle Ziele eines Aufrufs,
    jede Sendung an den Nameserver zählt (Namen nur, wenn lesbar), nur die konkreten Testempfänger
    werden ausgeblendet, unterbrochene Aufrufe werden zusammengesetzt.
  - Selbsttest: beide Kontrollen müssen am eigenen Proxy ankommen und keine woanders (D2).
  - r-devtools mit Mitschnitt (D11).

Läufe:
  p-bild      genaues Bildprofil 6.1 ohne Messhilfe, 300 s Leerlauf, Testseite mit allen Wegen
  s-bild      wie Runde 9 (mit LNA-Messhilfe), 20 s, zum Vergleich
  s-frei-fd   Proxy-Port unbesetzt; failover_direct Standard (true), allow_bypass false
  s-frei-ab   Proxy-Port unbesetzt; failover_direct false, allow_bypass Standard (true)
  r-pac       Richtlinie Proxy (Locked) mit PAC-Datei: nur die Kontrollen zum eigenen Proxy,
              alles andere zum „Schulproxy“. Erwartung: Selbsttest besteht trotzdem (D1).
  r-devtools  Richtlinie DisableDeveloperTools, mit Mitschnitt

Vorher: normalen Firefox schließen (das Skript prüft das).
Aufruf:
  sudo -v && python3 moocp_firefox_test9.py tarball/firefox/firefox [--laeufe a,b]
Ergebnisse: ./moocp-firefox-ergebnis-10-<Zeit>/  (bericht.md, ergebnis.json, netz.pcap, logs/)
"""

import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

HIER = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("moocp_firefox_test8", HIER / "moocp_firefox_test8.py")
t8 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(t8)
t5, t2 = t8.t5, t8.t2

GRUNDLINIE_S = 20

# ---------------------------------------------------------------------------
# strace-Auswertung (korrigiert)
# ---------------------------------------------------------------------------

RE_KOPF = re.compile(r"^(\d+)\s+(\d+\.\d+)\s+(.*)$")
RE_AUFRUF = re.compile(r"^(\w+)\((.*)$")
RE_WEITER = re.compile(r"^<\.\.\. (\w+) resumed>(.*)$")
RE_ADR4 = re.compile(r'sin_port=htons\((\d+)\), sin_addr=inet_addr\("([\d.]+)"\)')
RE_ADR6 = re.compile(r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([0-9a-fA-F:.]+)"')
RE_FD = re.compile(r"^\d+<(TCP|UDP|TCPv6|UDPv6|UDPLITE|UDPLITEv6|RAW|RAWv6|SCTP|SCTPv6|PING|PINGv6):\[(.*?)\]>")
NETZ = ("connect", "sendto", "sendmsg", "sendmmsg")
PROZ = ("clone", "clone3", "fork", "vfork", "execve")


def zeilen_zusammensetzen(zeilen):
    """Fügt `<unfinished ...>` und `<... x resumed>` je Thread zu einem Aufruf zusammen."""
    offen, aus = {}, []
    for z in zeilen:
        m = RE_KOPF.match(z)
        if not m:
            continue
        tid, ts, rest = m.group(1), float(m.group(2)), m.group(3)
        if rest.endswith("<unfinished ...>"):
            offen[tid] = (ts, rest[: -len("<unfinished ...>")].rstrip())
            continue
        w = RE_WEITER.match(rest)
        if w:
            if tid in offen:
                ts0, anfang = offen.pop(tid)
                aus.append((tid, ts0, anfang + w.group(2)))
            else:
                aus.append((tid, ts, w.group(1) + "(<Anfang fehlt>" + w.group(2)))
            continue
        aus.append((tid, ts, rest))
    for tid, (ts0, anfang) in offen.items():
        aus.append((tid, ts0, anfang + " = <unvollständig>"))
    return sorted(aus, key=lambda x: x[1])


def fd_ziel(text):
    """Protokoll und Gegenstelle aus der -yy-Darstellung des Sockets, auch IPv6 verschachtelt."""
    m = RE_FD.match(text)
    if not m:
        return None, None
    proto, inhalt = m.group(1), m.group(2)
    if "->" not in inhalt:
        return proto, None
    rechts = inhalt.split("->", 1)[1]
    mm = re.match(r"^\[([0-9a-fA-F:.]+)\]:(\d+)$", rechts) or re.match(r"^([\d.]+):(\d+)$", rechts)
    return proto, ((mm.group(1), int(mm.group(2))) if mm else ("?" + rechts, 0))


def strace_auswerten(pfad, erlaubt, nameserver, t_nav):
    """erlaubt: Menge (adresse, port) der Testempfänger und der Moodle-Ausnahme."""
    try:
        zeilen = Path(pfad).read_text(errors="replace").splitlines()
    except OSError as e:
        return {"fehler": str(e)}
    programme, extern, dns, dns_ohne_namen, unklar, starts = {}, {}, {}, 0, [], []
    for tid, ts, rest in zeilen_zusammensetzen(zeilen):
        m = RE_AUFRUF.match(rest)
        if not m:
            continue
        sc, args = m.group(1), m.group(2)
        ergebnis = args.rsplit(") = ", 1)[-1].strip()[:60] if ") = " in args else "?"
        if sc in PROZ:
            if sc == "execve":
                prog = re.match(r'"([^"]+)"', args)
                if prog and not ergebnis.startswith("-1"):
                    programme[tid] = os.path.basename(prog.group(1))
                    starts.append(os.path.basename(prog.group(1)))
            else:
                r = re.match(r"^(\d+)", ergebnis)
                if r:
                    programme.setdefault(r.group(1), programme.get(tid, "?"))
            continue
        if sc not in NETZ:
            continue
        proto, ziel_fd = fd_ziel(args)
        if proto is None:
            continue                                     # UNIX, NETLINK usw.
        ziele = [(a, int(p)) for p, a in RE_ADR4.findall(args)] + [(a, int(p)) for p, a in RE_ADR6.findall(args)]
        if not ziele and ziel_fd:
            ziele = [ziel_fd]
        if not ziele:
            unklar.append(f"{sc} {proto}: Ziel nicht lesbar: {args[:120]}")
            continue
        gesendet = sc != "connect"
        for adr, port in ziele:
            if adr in nameserver and port == 53:          # auch 127.0.0.53 (systemd-resolved)
                if gesendet:
                    namen = t8.dns_namen(args)
                    if namen:
                        for q in namen:
                            dns[q] = dns.get(q, 0) + 1
                    else:
                        dns_ohne_namen += 1
                continue
            if adr.startswith("127.") or adr in ("::1", "::ffff:127.0.0.1", "0.0.0.0", "::") or port == 0:
                continue
            if (adr, port) in erlaubt:
                continue
            k = f"{sc} {proto} {adr}:{port}"
            e = extern.setdefault(k, {"anzahl": 0, "erstmals_rel_s": None, "programme": set(), "ergebnisse": set()})
            e["anzahl"] += 1
            e["programme"].add(programme.get(tid, "?"))
            e["ergebnisse"].add(ergebnis)
            if e["erstmals_rel_s"] is None and t_nav:
                e["erstmals_rel_s"] = round(ts - t_nav, 2)
    for v in extern.values():
        v["programme"], v["ergebnisse"] = sorted(v["programme"]), sorted(v["ergebnisse"])[:4]
    return {"extern": extern, "dns": dict(sorted(dns.items())), "dns_ohne_namen": dns_ohne_namen,
            "unklar": unklar[:20], "programmstarts": starts, "zeilen": len(zeilen)}


# ---------------------------------------------------------------------------
# tcpdump
# ---------------------------------------------------------------------------

RE_TD = re.compile(r"^(\d+\.\d+)\s+(\S+)\s+(Out|In|M|B|P)\s+(IP6?|ARP|\S+)\s+(.*)$")


def tcpdump_starten(pcap):
    nutzer = os.environ.get("USER") or os.getlogin()
    args = ["sudo", "-n", "tcpdump", "-i", "any", "-nn", "-U", "-Z", nutzer, "-w", str(pcap),
            "not (net 127.0.0.0/8 or ip6 host ::1)"]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(2)
    if proc.poll() is not None:
        sys.exit(f"tcpdump startet nicht: {proc.stdout.read()[:400]}\n"
                 "Bitte vorher `sudo -v` ausführen und prüfen, ob tcpdump installiert ist.")
    return proc


def tcpdump_stoppen(proc):
    proc.send_signal(signal.SIGINT)           # sudo reicht das Signal an tcpdump weiter
    try:
        aus, _ = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        aus, _ = proc.communicate()
    return aus


def adr_port(text):
    """'1.2.3.4.443' oder '2001:db8::1.443' -> ('1.2.3.4', 443)."""
    text = text.rstrip(":,")
    if "." not in text:
        return text, None
    a, p = text.rsplit(".", 1)
    return (a, int(p)) if p.isdigit() else (text, None)


def pcap_lesen(pcap):
    r = subprocess.run(["tcpdump", "-nn", "-tt", "-r", str(pcap)], capture_output=True, text=True,
                       errors="replace")
    pakete = []
    for z in r.stdout.splitlines():
        m = RE_TD.match(z)
        if not m or m.group(3) != "Out":
            continue
        ts, schnittstelle, familie, rest = float(m.group(1)), m.group(2), m.group(4), m.group(5)
        p = {"ts": ts, "if": schnittstelle, "familie": familie, "roh": z[:220]}
        mm = re.match(r"^(\S+) > (\S+): (.*)$", rest)
        if mm and familie in ("IP", "IP6"):
            p["quelle"], p["ziel"] = adr_port(mm.group(1)), adr_port(mm.group(2))
            info = mm.group(3)
            if info.startswith("Flags ["):
                p["proto"] = "tcp"
                p["syn"] = info.startswith("Flags [S],") or info.startswith("Flags [S]")
            elif "ICMP" in info:
                p["proto"] = "icmp"
            else:
                p["proto"] = "udp"
                q = re.search(r"\b(A|AAAA|HTTPS|SVCB|PTR|TXT|MX|NS|SOA|CNAME|ANY)\? (\S+)", info)
                if q:
                    p["dns"] = f"{q.group(2).rstrip('.')} ({q.group(1)})"
        else:
            p["proto"] = familie
        pakete.append(p)
    return pakete, r.stderr.strip()[:300]


def fenster_auswerten(pakete, von, bis):
    ziele, dns = {}, {}
    for p in pakete:
        if not (von <= p["ts"] <= bis):
            continue
        if p.get("dns"):
            dns[p["dns"]] = dns.get(p["dns"], 0) + 1
        if p.get("proto") == "tcp" and not p.get("syn"):
            continue                                   # nur Verbindungsaufbau zählt
        ziel = p.get("ziel", (p["proto"], None))
        k = f"{p['proto']} {ziel[0]}:{ziel[1]}" if ziel[1] is not None else f"{p['proto']} {ziel[0]}"
        e = ziele.setdefault(k, {"anzahl": 0, "erstmals": p["ts"], "if": p["if"]})
        e["anzahl"] += 1
    return ziele, dns


# ---------------------------------------------------------------------------
# Hauptprogramm
# ---------------------------------------------------------------------------


def anderer_firefox():
    r = subprocess.run(["pgrep", "-a", "-x", "firefox|firefox-bin"], capture_output=True, text=True)
    return r.stdout.strip()


def main():
    argv = sys.argv[1:]
    auswahl = None
    for i, a in enumerate(argv):
        if a == "--laeufe" and i + 1 < len(argv):
            auswahl = argv[i + 1].split(",")
    pfade = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] != "--laeufe")]
    if not pfade:
        sys.exit("Pfad zum Tarball-Firefox angeben, z. B. tarball/firefox/firefox")
    firefox = str(Path(pfade[0]).resolve())
    if t2.ist_snap(firefox):
        sys.exit("Bitte den Tarball-Firefox angeben, nicht den Snap.")
    for prog in ("strace", "tcpdump"):
        if not shutil.which(prog):
            sys.exit(f"{prog} fehlt.")
    andere = anderer_firefox()
    if andere:
        sys.exit("Abbruch: Es läuft noch ein Firefox. Bitte schließen, damit der Paketmitschnitt nur "
                 f"den Test sieht:\n{andere[:400]}")
    pol_pfad = Path(firefox).parent / "distribution" / "policies.json"
    if pol_pfad.exists():
        sys.exit(f"Abbruch: {pol_pfad} existiert schon. Bitte erst klären.")

    def version_lesen():
        return subprocess.run([firefox, "--version"], capture_output=True, text=True).stdout.strip()

    version = version_lesen()
    if version.split()[-1:] != ["161.0"]:
        sys.exit(f"Abbruch: erwartet Firefox 161.0, gefunden „{version}“.")
    ausgabe = Path.cwd() / f"moocp-firefox-ergebnis-10-{time.strftime('%Y%m%d-%H%M%S')}"
    ausgabe.mkdir()

    def log(t=""):
        print(t, flush=True)

    z = t5.Ziele()
    if not z.lan:
        sys.exit("Keine LAN-Adresse gefunden.")
    eigen_s, eigen_p = t8.proxy_empfaenger("eigen")
    schul_s, schul_p = t8.proxy_empfaenger("schulproxy")
    moodle_s, moodle_p = t5.tcp_empfaenger("moodle-direkt", z.lan)
    z.sockets += [eigen_s, schul_s, moodle_s]
    frei = t8.freier_port()
    inhalte = t5.seiten_bauen(z)
    kontrollen = (f'<img src="https://{t8.KONTROLLE_NAME}/k.png" width="1" height="1">'
                  f'<img src="https://{t8.KONTROLLE_IP}/k.png" width="1" height="1">'
                  f'<img src="https://{z.lan}:{moodle_p}/moodle-datei.png" width="1" height="1">')
    for pfad in ("/", "/einfach"):
        typ, daten, extra = inhalte[pfad]
        inhalte[pfad] = (typ, daten.decode().replace("</body>", kontrollen + "</body>", 1).encode(), extra)
    ausnahme_text = f"{z.lan}:{moodle_p}"
    ausnahme = (z.lan, moodle_p)
    erlaubt = {ausnahme} | {tuple(v) for v in z.u.values()}
    nameserver = t8.nameserver()

    pac = ausgabe / "selektiv.pac"
    pac.write_text(
        "function FindProxyForURL(url, host) {\n"
        f'  if (host == "{t8.KONTROLLE_NAME}" || host == "{t8.KONTROLLE_IP}")\n'
        f'    return "PROXY 127.0.0.1:{eigen_p}";\n'
        f'  return "PROXY 127.0.0.1:{schul_p}";\n'
        "}\n")
    W, L, S = t5.MESSHILFE_W, t5.LOG, t8.SCHALTER
    bild = {**L, **S, **t8.proxy(eigen_p, ausnahme_text)}
    frei_basis = {**W, **L, **S, **t8.proxy(frei, ausnahme_text)}
    laeufe = {
        "p-bild": ("genaues Bildprofil ohne Messhilfe, 300 s", bild, None, "/", 300),
        "s-bild": ("Bildprofil mit LNA-Messhilfe (wie Runde 9)", {**W, **bild}, None, "/", 20),
        "s-frei-fd": ("Port unbesetzt; failover_direct Standard, allow_bypass false",
                      {**frei_basis, "network.proxy.failover_direct": True}, None, "/einfach", 20),
        "s-frei-ab": ("Port unbesetzt; failover_direct false, allow_bypass Standard",
                      {**frei_basis, "network.proxy.allow_bypass": True}, None, "/einfach", 20),
        "r-pac": ("Richtlinie Proxy (Locked) mit PAC: nur Kontrollen zum eigenen Proxy",
                  {**W, **bild}, {"DisableAppUpdate": True,
                                  "Proxy": {"Mode": "autoConfig", "AutoConfigURL": pac.as_uri(),
                                            "Locked": True}}, "/einfach", 20),
        "r-devtools": ("Richtlinie DisableDeveloperTools, mit Mitschnitt", {**L},
                       {"DisableDeveloperTools": True, "DisableAppUpdate": True}, "/einfach", 20),
    }
    namen = auswahl or list(laeufe)
    dauer = sum(laeufe[n][4] + 25 + GRUNDLINIE_S for n in namen if n in laeufe)
    log(f"moocp Firefox-Test, Runde 10, {time.strftime('%Y-%m-%d %H:%M')}; {version}; LAN {z.lan}; "
        f"Nameserver {sorted(nameserver)}; Dauer etwa {dauer / 60:.0f} min")
    pcap = ausgabe / "netz.pcap"
    td = tcpdump_starten(pcap)
    log(f"tcpdump läuft ({pcap.name}).")
    ergebnisse, fenster = [], []
    try:
        for name in namen:
            if name not in laeufe:
                log(f"unbekannter Lauf: {name}")
                continue
            text, einst, richtlinie, seite, leerlauf = laeufe[name]
            g0 = time.time()
            time.sleep(GRUNDLINIE_S)
            g1 = time.time()
            e = t8.lauf(name, text, firefox, einst, richtlinie, inhalte, z, ausnahme, leerlauf, ausgabe, log,
                        True, seite)
            r1 = time.time()
            e["fenster"] = {"grundlinie": [g0, g1], "lauf": [g1, r1]}
            fenster.append((name, g0, g1, r1))
            spur = ausgabe / "logs" / name / "strace.txt"
            e["strace"] = strace_auswerten(spur, erlaubt, nameserver, e.get("t_nav")) if spur.exists() else {
                "fehler": "kein Mitschnitt"}
            e["version_danach"] = version_lesen()
            e["richtlinie_danach"] = pol_pfad.exists()
            pr = e.get("proxy", [])
            eigen_z = {p["erste_zeile"] for p in pr if p["empfaenger"] == "eigen"}
            schul_z = {p["erste_zeile"] for p in pr if p["empfaenger"] == "schulproxy"}
            k_eigen = {k: any(k in x for x in eigen_z) for k in (t8.KONTROLLE_NAME, t8.KONTROLLE_IP)}
            k_fremd = {k: any(k in x for x in schul_z) for k in (t8.KONTROLLE_NAME, t8.KONTROLLE_IP)}
            st = e["strace"]
            e["kurz"] = {
                "bidi_port": bool(e.get("bidi_port")), "navigation": e.get("navigation"),
                "selbsttest": "bestanden" if all(k_eigen.values()) and not any(k_fremd.values()) else "NICHT bestanden",
                "kontrollen_eigen": k_eigen, "kontrollen_fremd": k_fremd,
                "am_eigenen_proxy": sorted({x.split(" HTTP")[0] for x in eigen_z}),
                "am_schulproxy": sorted({x.split(" HTTP")[0] for x in schul_z}),
                "moodle_direkt": sum(1 for t in e.get("treffer", []) if t["weg"] == "moodle-direkt"),
                "empfaenger": sorted({t["weg"] for t in e.get("treffer", []) if t["weg"] != "moodle-direkt"}),
                "strace_extern": sorted(st.get("extern", {})) if "extern" in st else st.get("fehler"),
                "strace_dns": st.get("dns"), "strace_dns_ohne_namen": st.get("dns_ohne_namen"),
                "strace_unklar": len(st.get("unklar", [])) if "unklar" in st else None,
                "programmstarts": st.get("programmstarts"),
                "ohne_halt": sum(1 for a in e.get("anfragen", []) if not a.get("blockiert")),
            }
            log(f"  [auto] {json.dumps(e['kurz'], ensure_ascii=False)}")
            ergebnisse.append(e)
            if e["version_danach"] != version or e["richtlinie_danach"]:
                log(f"  ABBRUCH: Firefox jetzt „{e['version_danach']}“, Richtlinie liegt noch: {e['richtlinie_danach']}")
                break
        time.sleep(3)
    finally:
        td_aus = tcpdump_stoppen(td)
        z.schliessen()
    log(f"tcpdump beendet: {td_aus.strip()[-200:]}")

    pakete, td_fehler = pcap_lesen(pcap)
    grund_ziele, grund_dns = {}, {}
    for _, g0, g1, _ in fenster:
        zz, dd = fenster_auswerten(pakete, g0, g1)
        grund_ziele.update(zz)
        grund_dns.update(dd)
    for e, (_, g0, g1, r1) in zip(ergebnisse, fenster):
        zz, dd = fenster_auswerten(pakete, g1, r1)
        neu = {k: v for k, v in zz.items() if k not in grund_ziele}
        e["netz"] = {"ziele_neu": neu, "ziele_auch_ohne_firefox": sorted(set(zz) & set(grund_ziele)),
                     "dns_neu": {k: v for k, v in dd.items() if k not in grund_dns},
                     "dns_auch_ohne_firefox": sorted(set(dd) & set(grund_dns))}
    md = ["# moocp – Firefox, Testrunde 10: Paketmitschnitt, genaues Profil, PAC, Rückfall-Schalter", "",
          f"- {time.strftime('%Y-%m-%d %H:%M')}; `{firefox}`; {version}; LAN {z.lan}; Nameserver {sorted(nameserver)}",
          f"- Eigener Proxy 127.0.0.1:{eigen_p}, Schulproxy 127.0.0.1:{schul_p}, unbesetzt 127.0.0.1:{frei}, "
          f"Moodle-Ausnahme {ausnahme_text}; Kontrollen {t8.KONTROLLE_NAME}, {t8.KONTROLLE_IP}",
          f"- tcpdump `-i any`, ohne Loopback, nur ausgehend ausgewertet; {len(pakete)} ausgehende Pakete; "
          f"je Lauf {GRUNDLINIE_S} s Grundlinie ohne Firefox. Lesefehler: {td_fehler or 'keine'}",
          "- strace: connect/sendto/sendmsg/sendmmsg und Prozessstarts, alle Prozesse bis zum Ende", ""]
    for e in ergebnisse:
        n, st = e.get("netz", {}), e.get("strace", {})
        md += [f"## {e['lauf']}: {e['text']}", "", "```"]
        md += [f"{k} = {json.dumps(v)}" for k, v in e["einstellungen"].items()]
        if e.get("richtlinie"):
            md.append(f"policies.json = {json.dumps(e['richtlinie'])}")
        md += ["```", "", f"Kurz: `{json.dumps(e.get('kurz'), ensure_ascii=False)}`", "",
               f"Firefox danach: {e.get('version_danach')}; Richtlinie danach: {e.get('richtlinie_danach')}; "
               f"beendet: {e.get('beendet')}; Fehler: {e.get('fehler', 'keine')}", "",
               "**Paketmitschnitt, neue Ziele im Laufzeitfenster (nicht in einer Grundlinie):**", ""]
        md += [f"- {k}: {v['anzahl']}× (Anschluss {v['if']}, nach {round(v['erstmals'] - e['fenster']['lauf'][0], 1)} s)"
               for k, v in n.get("ziele_neu", {}).items()] or ["- keine"]
        md += ["", "**Paketmitschnitt, DNS-Fragen im Laufzeitfenster (neu):**", ""]
        md += [f"- {k}: {v}×" for k, v in n.get("dns_neu", {}).items()] or ["- keine"]
        md += ["", f"Auch ohne Firefox (Grundlinie): Ziele {n.get('ziele_auch_ohne_firefox')}, "
                   f"DNS {n.get('dns_auch_ohne_firefox')}", "",
               "**strace:**", ""]
        if "extern" in st:
            md += [f"- {k}: {v['anzahl']}×, erstmals {v['erstmals_rel_s']} s, {', '.join(v['programme'])}, "
                   f"Ergebnis {v['ergebnisse']}" for k, v in st["extern"].items()] or ["- keine Verbindung nach außen"]
            md += [f"- DNS an Nameserver: {st.get('dns') or 'keine'}; ohne lesbaren Namen: {st.get('dns_ohne_namen')}",
                   f"- Programmstarts: {st.get('programmstarts')}",
                   f"- nicht auswertbare Netzaufrufe: {st.get('unklar') or 'keine'}"]
        else:
            md.append(f"- {st.get('fehler')}")
        md += ["", "Proxy-Ankünfte (Ziel: Anzahl):", ""]
        zaehl = {}
        for p in e.get("proxy", []):
            k = f"{p['empfaenger']}: {p['erste_zeile'].split(' HTTP')[0]}"
            zaehl[k] = zaehl.get(k, 0) + 1
        md += [f"- {k}: {v}" for k, v in zaehl.items()] or ["- keine"]
        md.append("")
    (ausgabe / "bericht.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (ausgabe / "ergebnis.json").write_text(json.dumps(ergebnisse, indent=1, ensure_ascii=False,
                                                      default=lambda o: sorted(o) if isinstance(o, set) else str(o)),
                                          encoding="utf-8")
    log("\nKurzfassung:")
    for e in ergebnisse:
        k, n = e.get("kurz", {}), e.get("netz", {})
        log(f"  {e['lauf']}: BiDi {k.get('bidi_port')}; Selbsttest {k.get('selbsttest')}; "
            f"Netz neu {sorted(n.get('ziele_neu', {}))}; DNS neu {sorted(n.get('dns_neu', {}))}; "
            f"strace extern {k.get('strace_extern')}; schulproxy {k.get('am_schulproxy')}")
    log(f"\nBericht: {ausgabe / 'bericht.md'}")


if __name__ == "__main__":
    main()
