# Messskripte Netzwege (Bildschirmfoto-Browser, Chrome und Firefox)

Uwes Messskripte zur vertraulichen Meldung (Chrome-Weg) und zu #195 (Firefox), Stand 19.12.2026.
**Nur zum Abgleich mit `test/browser_netzwege_test.dart`, nicht zum Mergen.** Die Skripte sind auf
Deutsch geschrieben und reines Python ohne Fremdpakete. Messdaten liegen bewusst nicht bei.

## Was gemessen wird

Eine Testseite unter `https://moocp-test.invalid/` wird vollständig über das Abfangen
(CDP `Fetch` bzw. WebDriver BiDi `network`) beantwortet. Sie löst rund 30 Netzwege aus: Bilder,
CSS, Schriften, `srcset`, Video, SVG, iframe, `fetch`, XHR, Beacon, WebSocket, EventSource, Worker,
Popup, WebTransport, WebRTC (STUN), Service Worker, verspätete Anfragen, Anfragen beim Verlassen
der Seite, `<link>` dns-prefetch, preconnect und prefetch, dazu `Link: rel=preconnect` im
Antwortkopf. Oben auf der Seite und in einem abgeschotteten `srcdoc`-Rahmen.

Jeder Weg läuft zweimal:
- mit einem fremden Namen unter `moocp-fremd.invalid` (zeigt Namensauflösung)
- mit einer IP-Adresse auf einen eigenen Empfänger: TCP auf 127.0.0.1, UDP (STUN, QUIC) auf der
  LAN-Adresse (zeigt Verbindungsversuche)

Ein Empfängertreffer ist ein **Verbindungsversuch**. „TLS-Anfang“ heißt nur, dass das erste Byte
`0x16` war. Die Empfänger führen weder TLS noch einen WebSocket-Upgrade zu Ende.

## Dateien und Abhängigkeiten

Die Skripte laden sich gegenseitig aus demselben Ordner:

```
moocp_firefox_test2.py      Grundlage: BiDi-Client, Testhost, Firefox finden, Profilordner
└─ moocp_firefox_test5.py   Testseite, Empfänger, Abfangen, MOZ_LOG-Auswertung (Firefox Runde 6)
   ├─ moocp_chrome_gegenprobe.py   Chrome über --remote-debugging-pipe, CDP Fetch, NetLog
   ├─ moocp_firefox_test6.py       Runde 7: Service-Worker-Beweis, dns.disabled, toter Proxy
   │  └─ moocp_firefox_test7.py    Runde 8: toter Proxy mit Ausnahme (no_proxies_on)
   └─ moocp_firefox_test8.py       Runde 9: strace, Proxy-Kontrollen, Richtlinien (Tarball-Firefox)
      └─ moocp_firefox_test9.py    Runde 10: tcpdump, genaues Profil 300 s, PAC, Rückfall-Schalter
```

## Voraussetzungen

- Linux, Python 3.10 oder neuer, `ss` (iproute2)
- Chrome-Gegenprobe: Google Chrome oder Chrome for Testing
- Firefox Runde 6–8: Firefox (auch Snap; das Profil liegt dann unter `~/snap/firefox/common/`)
- Firefox Runde 9–10: Firefox als Tarball von Mozilla (für `strace` und eine eigene
  `distribution/policies.json`), `strace`; Runde 10 zusätzlich `tcpdump` und `sudo`

Kein Skript ändert etwas am System. Profile sind Wegwerf-Ordner. Runde 9 und 10 schreiben für
einzelne Läufe kurzzeitig `distribution/policies.json` in den **Tarball**-Ordner und entfernen sie
danach. Jede Richtlinie enthält `DisableAppUpdate`, weil sich ein Tarball-Firefox ohne die
empfohlenen Einstellungen des Remote Agent sonst selbst aktualisiert.

## Aufrufe

```
python3 moocp_chrome_gegenprobe.py [Pfad-zu-chrome] [--struktur]
python3 moocp_firefox_test5.py [Pfad-zu-firefox]
python3 moocp_firefox_test6.py [Pfad-zu-firefox]
python3 moocp_firefox_test7.py [Pfad-zu-firefox]
python3 moocp_firefox_test8.py <tarball>/firefox/firefox [--laeufe a,b] [--leerlauf 20]
sudo -v && python3 moocp_firefox_test9.py <tarball>/firefox/firefox [--laeufe a,b]
```

Ergebnisse landen im aktuellen Ordner unter `moocp-chrome-ergebnis-1/` bzw.
`moocp-firefox-ergebnis-<Runde>/`: `bericht.md`, `ergebnis.json`, `logs/` (Rohprotokolle).
Runde 10 legt zusätzlich `netz.pcap` ab. **Achtung:** Der Paketmitschnitt enthält allen Verkehr des
Rechners außer Loopback, also auch den anderer Programme. Nicht weitergeben.

## Stand der Chrome-Schalter

`MOOCP_SCHALTER` in `moocp_chrome_gegenprobe.py` entspricht moocp **vor #528**. Der Lauf
`c-struktur` (mit `--struktur`) ergänzt einen toten Proxy und
`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, aber noch nicht
`--host-resolver-rules`, `--disable-features=DnsOverHttps,IsolateSandboxedIframes` und das Entfernen
von `RTCPeerConnection` per Skript. Eine Fassung mit den Schaltern aus `main` folgt mit der
Windows-Gegenprobe (Chrome und Edge).

## Grenzen

- Je Fall bisher ein Lauf; headless; Linux.
- Empfänger sehen nur ihre eigenen Adressen und Ports. `ss` (alle 100 ms) übersieht kurze
  Verbindungen. MOZ_LOG und NetLog erfassen nur den Netzwerkstapel des Browsers.
- `strace` (Runde 9–10) erfasst `connect`, `sendto`, `sendmsg`, `sendmmsg` und Prozessstarts, nicht
  `write`/`writev` auf verbundenen Sockets, `io_uring` oder an Systemdienste übergebene Arbeit.
- `tcpdump` (Runde 10) sieht alle Pakete, kann sie aber keinem Prozess zuordnen. Zugeordnet wird über
  DNS-Antworten und den Servernamen (SNI) im TLS-Verbindungsaufbau. Am eindeutigsten auf einem sonst
  ruhigen Rechner.
- Ob ein Name das Gerät als DNS-Paket verlässt, hängt vom Resolver des Systems ab:
  systemd-resolved beantwortet `.invalid` selbst, ein direkt eingetragener Server bekommt die Anfrage.
