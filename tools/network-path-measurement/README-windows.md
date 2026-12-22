# Gegenprobe 2: Chrome und Edge mit den Schaltern aus main (#528), Windows und Linux

Stand 19.12.2026 (abends, mit Stufe 2). Vertraulich wie die Sicherheitsmeldung; nicht öffentlich weitergeben.

## Inhalt

- `moocp_chrome_gegenprobe2.py` – das neue Messskript (läuft unter Windows und Linux)
- `moocp_chrome_gegenprobe.py`, `moocp_firefox_test5.py`, `moocp_firefox_test2.py` – unverändert aus
  `fork-paket/network-path-measurement`; das neue Skript lädt Testseite, Empfänger und Auswertung daraus.
  Alle vier Dateien müssen im selben Ordner liegen.

## Voraussetzungen unter Windows

- Python 3.10 oder neuer von python.org (keine Zusatzpakete)
- Chrome und/oder Edge
- keine Administratorrechte, keine Änderung am System

## Aufruf

    py moocp_chrome_gegenprobe2.py

Dauer etwa 1,5 Minuten je Browser. Fragt die Windows-Firewall nach Python, ist beides in Ordnung
(„Zugriff zulassen“ oder „Abbrechen“); die Zeile „Selbsttest der Empfänger“ zeigt, ob Pakete ankommen.

Ergebnis: Ordner `moocp-chrome-ergebnis-2-<Zeitstempel>` im aktuellen Ordner
(`bericht.md`, `ergebnis.json`, `logs/`).

## Läufe

- `<browser>-vor528`: Kontrolle mit den Schaltern vor #528. Hier müssen Empfänger getroffen werden.
- `<browser>-main`: Schalter und Ablauf wie main nach #528 (toter Proxy, `--host-resolver-rules`,
  `--disable-features=DnsOverHttps,IsolateSandboxedIframes`, `RTCPeerConnection` per Skript entfernt,
  Startprüfung, `Fetch.enable` auf Browser-Ebene).

## Was Windows gegenüber Linux anders macht

- Pipe: zwei vererbte Handles und `--remote-debugging-io-pipes` (wie chromedriver) statt Dateinummern
  3 und 4. moocp nutzt unter Windows `lpReserved2`; für die Netzwege ist das gleich.
- Statt `ss`: `netstat -ano` etwa alle 0,3 s, gefiltert auf die Prozesse des Browsers. Zeigt nur TCP
  mit Gegenstelle. UDP sehen nur die eigenen Empfänger und das NetLog.
- Statt `tcpdump`: `--mitschnitt` nimmt je Lauf mit `pktmon` (Windows-Bordmittel) alles auf, was über
  die Netzkarte geht, und wertet die pcapng-Datei aus (Ziele, DNS-Namen, Pakete an öffentliche Adressen).
  Ohne Zuordnung zu Prozessen; ein Ersatz für `strace` (ETW je Prozess) fehlt noch.

## Stufe 2: Richtlinien (nur in einer Test-VM, braucht Administratorrechte)

    py moocp_chrome_gegenprobe2.py --richtlinien --mitschnitt

Zusätzliche Läufe wie `main`, je mit einer Richtlinie unter `HKLM\SOFTWARE\Policies\…`, die das
Skript vor dem Lauf setzt und danach wieder entfernt. Stehen dort schon Richtlinien, bricht es ab.

- `proxy-fest`: `ProxySettings` mit festem fremdem Proxy. Erwartung: Startprüfung scheitert, Abbruch.
- `proxy-pac`: `ProxySettings` mit PAC-Datei, die nur `*.moocp-fremd.invalid` umleitet.
- `popups`: `DefaultPopupsSetting = 1`.
- `popups-url`: `PopupsAllowedForUrls` für die Adresse der Testseite.

## Grenzen

- Je Fall ein Lauf, headless.
- Der Lauf `main` setzt das Skript in neuen Zielen und lässt sie danach weiterlaufen, ohne auf die
  Antwort zu warten; moocp wartet und bricht ab, wenn das Setzen scheitert. Gescheiterte Befehle
  stehen im Bericht unter „Lücken“.
- Der MathJax-Tunnel der App ist nicht nachgebaut (der tote Proxy weist alles ab).
- Der Schritt „Popup mit Nutzergeste“ geht über moocp hinaus (moocp löst keine Nutzergeste aus).
