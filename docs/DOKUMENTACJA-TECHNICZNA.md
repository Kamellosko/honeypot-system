# Honeypot: serwer plików z monitoringiem. Dokumentacja techniczna

**Stan na 18 grudnia 2026.** Dokument opisuje cały system na podstawie kodu z repozytorium: agenta `sys-auditd` (C),
kolektor `sysmon-collector` (Java 21), dashboard (JS), skrypty instalacyjne oraz konfigurację wabika (Samba, SSH).
Dokument opisuje *co* i *dlaczego*; kod nie jest tu kopiowany, bo kopie się rozjeżdżają. Linie „Kod:” wskazują plik i funkcję.

## Spis treści

1. [Cel, zakres i model zagrożeń](#1-cel-zakres-i-model-zagrożeń)
2. [Architektura](#2-architektura)
3. [Struktura repozytorium](#3-struktura-repozytorium)
4. [Agent `sys-auditd`](#4-agent-sys-auditd)
5. [Protokół agent → serwer](#5-protokół-agent--serwer)
6. [Serwer `sysmon-collector`](#6-serwer-sysmon-collector)
7. [Wykrywanie atakujących](#7-wykrywanie-atakujących)
8. [Dashboard](#8-dashboard)
9. [Wabik: persona, Samba, SSH](#9-wabik-persona-samba-ssh)
10. [Instalacja, usługi i operacje](#10-instalacja-usługi-i-operacje)
11. [Model bezpieczeństwa](#11-model-bezpieczeństwa)
12. [Testy](#12-testy)
13. [Znane ograniczenia i luki](#13-znane-ograniczenia-i-luki)
14. [Parametry i limity](#14-parametry-i-limity)
15. [Słownik operacji i klasyfikacji](#15-słownik-operacji-i-klasyfikacji)
16. [Rozwiązywanie problemów](#16-rozwiązywanie-problemów)

---

## 1. Cel, zakres i model zagrożeń

### 1.1 Cel

Maszyna z rodziny RHEL 9+ (wdrożenie wzorcowe: AlmaLinux 9.8) udaje serwer plików działu finansów małej firmy (Samba + SSH). Nikt uprawniony nie ma powodu się z nią łączyć,
więc każdy kontakt z jej usługami jest zdarzeniem wartym zapisania. System **niczego nie blokuje i nie odpowiada na atak**. Zbiera dowody:

- jakie pliki w udziałach zostały utworzone, zmienione, przeniesione, usunięte (z pełną treścią i diffem),
- jakie próby logowania (udane i nieudane) padły w logach Samby i SSH,
- kto (jaki adres IP, a w tej samej sieci L2 także MAC) łączył się z usługami TCP,
- czy agent nadal żyje (heartbeat) oraz kiedy sam przestał coś widzieć (`observation_gap`).

**Platforma:** rodzina RHEL 9+ (RHEL, AlmaLinux, Rocky Linux, Oracle Linux, CentOS Stream 9/10), jądro Linux **≥ 5.6**. Projekt jest
rozwijany i sprawdzany na AlmaLinux 9.8; pozostałe dystrybucje z rodziny różnią się tylko sposobem włączenia repozytoriów CRB i EPEL,
co obsługuje `install-all.sh`. Wymagania jądra wynikają z agenta:

| Funkcja jądra | Od wersji | Użycie |
|---|---|---|
| `openat2` z `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS` | **5.6** | każde otwarcie pliku pod korzeniem (`io.c`); brak ścieżki zastępczej |
| `getrandom` | 3.17 | identyfikatory raportów |
| `renameat2` z `RENAME_NOREPLACE` | 3.15 | kolejka raportów |
| netlink `sock_diag` (`inet_diag`) | 3.3 | połączenia TCP |
| `inotify` | 2.6.13 | obserwacja udziałów |
| `nft`: tablica `inet`, `meta skuid`, `ct state`, `reject with tcp reset` | ok. 3.18 | strażnik (9.6a) |

RHEL 8 (jądro 4.18) nie ma `openat2`, więc nie jest wspierany. Debian i Ubuntu mają wystarczające jądro, ale inne ścieżki logów
(`auth.log`, `syslog`), domyślny format czasu rsyslog, PAM (`common-auth`) i zaporę; nie są wspierane.
`scripts/check-platform.sh` sprawdza oba warunki i przerywa `install-all.sh` oraz `install-agent-service.sh` (test:
`scripts/tests/platform_test.sh`).

### 1.2 Model zagrożeń

| Założenie | Konsekwencja w projekcie |
|---|---|
| Atakujący może mieć konto Samby (z okruszka) i zapisywać w udziałach | agent trzyma kopię każdego pliku i raportuje diff oraz skróty SHA-256 |
| Atakujący kontroluje nazwy plików i treść logów (np. nazwa użytkownika w próbie logowania) | każdy tekst z zewnątrz jest escapowany w JSON i w dashboardzie; z linii logu liczy się tylko pierwszy adres IP (rozdz. 4.8, 7.2) |
| Atakujący może podstawić symlink pod udział | wszystkie odczyty idą przez `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` (rozdz. 4.3) |
| Atakujący może zabić agenta lub zrestartować maszynę | brak heartbeatów po 90 s daje `offline`; po starcie agent porównuje udziały z kopiami (`delete_during_downtime`) |
| Atakujący z rootem może skasować lokalne dane | kopia `events.jsonl` poza maszynę (`scripts/sync-events.sh`, rozdz. 10.6). To jedyne zabezpieczenie przed rootem |
| Maszyna stoi w odizolowanej sieci | kolektor słucha tylko na `127.0.0.1`, dashboard przez tunel SSH |

Czego system **nie** robi: nie identyfikuje sprawcy plików (pole `analysis.actor` agenta jest `null` lub nieobecne), nie blokuje,
nie kontratakuje, nie chroni przed użytkownikiem z uprawnieniami roota na honeypocie.

---

## 2. Architektura

### 2.1 Komponenty i przepływ danych

```
atakujący ──SMB (445/139)/SSH (22)──► Samba, sshd
                                        │ pliki w /srv/samba/*     logi: /var/log/samba/*, /var/log/secure, /var/log/messages
                                        ▼
                         ┌──────────────────────────────────────────────┐
                         │ AGENT sys-auditd (C, root, jeden proces)     │
                         │  wątek główny: inotify + poll logów +        │
                         │                netlink SOCK_DIAG + heartbeat │
                         │       raport JSON ─► pending/<id>.json       │
                         │  wątek sender_loop: pending ─► HTTPS POST    │
                         └──────────────────────┬───────────────────────┘
                                                │ https://127.0.0.1:8443/events
                                                ▼
                         ┌──────────────────────────────────────────────┐
                         │ KOLEKTOR sysmon-collector (Java 21, Javalin) │
                         │  walidacja ─► dedup (report_id) ─► fsync     │
                         │  /var/lib/sysmon/events.jsonl                │
                         │  /api/{agents,events,stats,attackers}        │
                         │  statyczny dashboard (ten sam origin)        │
                         └──────────────────────┬───────────────────────┘
                                                │ ssh -L 8443:127.0.0.1:8443
                                                ▼
                                       przeglądarka operatora
```

Wdrożenie jest **jednomaszynowe**: Samba, agent, kolektor i dashboard działają na tej samej maszynie. Skutki:

- agent łączy się z kolektorem przez loopback, więc kolektor musi filtrować własne połączenie agenta (rozdz. 6.4),
- port 8443 nie jest otwierany w firewallu,
- jedyny ruch wychodzący z maszyny to opcjonalny `rsync` z `sync-events.sh`.

### 2.2 Ścieżki i dane na dysku

| Ścieżka | Właściciel | Zawartość |
|---|---|---|
| `/usr/local/sbin/sys-auditd` | root, 0700 | binarka agenta |
| `/etc/systemd/system/sys-auditd.service` (+ `.service.d/override.conf`) | root, 0600 | jednostka agenta i parametry `--id/--ip/--port` |
| `/var/lib/sys-auditd/snapshots/` | root, 0700 | kopie plików (nazwa = SHA-256 ścieżki), `*.path`, `*.stat`, znaczniki `root-*` |
| `/var/lib/sys-auditd/pending/` | root, 0700 | kolejka raportów `<64 hex>.json` i `*.json.rejected` |
| `/opt/sysmon/collector.jar`, `/opt/sysmon/dashboard/` | root | kolektor i statyczny dashboard |
| `/etc/sysmon/collector.properties`, `/etc/sysmon/collector.p12` | root:sysmon 0640 / sysmon 0600 | konfiguracja i keystore TLS |
| `/var/lib/sysmon/events.jsonl` | sysmon, 0600 | dziennik zdarzeń (JSON Lines) |
| `/etc/pki/ca-trust/source/anchors/sysmon-ca.crt` | root | CA kolektora zaufane w systemie (agent weryfikuje TLS) |

### 2.3 Gwarancje

1. **Raport trafia na dysk przed zmianą stanu odniesienia.** Awaria agenta może dać duplikat, nigdy dziurę. Realizują to `hp_snapshot_event` i `report_end` (rozdz. 4.6, 4.12).
2. **Serwer odpowiada 2xx dopiero po `fsync` zapisu**, więc agent kasuje raport z kolejki dopiero po trwałym zapisie (rozdz. 6.5).
3. **Dostawa jest typu at-least-once**, duplikaty zdejmuje serwer po `report_id` (64 znaki hex z `RAND_bytes`).
4. **Luki w obserwacji są zgłaszane jawnie** raportami `observation_gap` i `source_unavailable` zamiast cichego pominięcia.

---

## 3. Struktura repozytorium

| Ścieżka | Zawartość |
|---|---|
| `agent/src`, `agent/include` | źródła agenta w C (12 plików `.c`, ok. 2 900 linii razem z nagłówkami) |
| `agent/tests` | testy jednostkowe i integracyjne (C + Python), techniką `ld --wrap` |
| `agent/third_party/cJSON` | biblioteka JSON używana tylko w testach |
| `agent/packaging/sys-auditd.service` | jednostka systemd agenta |
| `agent/Makefile` | build, `make check`, `make release`, `make install` |
| `server/src/main/java/pl/honeypot/server` | kolektor: `Main`, `ServerConfig`, `api/*`, `store/*` |
| `server/config/server.properties` | konfiguracja deweloperska |
| `server/scripts/gen-certs.sh` | lokalne CA i certyfikat serwera, keystore PKCS12 |
| `dashboard/` | `index.html`, `app.js`, `style.css` (statyczne, serwowane przez kolektor) |
| `scripts/` | `install-all.sh`, `check-platform.sh` (RHEL 9+, jądro ≥ 5.6), `doctor.sh`, instalatory usług, `setup-realism.sh`, `setup-lan-chatter.sh`, `setup-mail-host.sh`, `sync-events.sh` |
| `samba_structure/` | **obowiązująca** persona „Dział Finansów": `honeypot.conf.example`, `setup-honeypot.sh` |
| `docs/` | dokumentacja (ten plik, instrukcja wdrożenia, opisy historyczne, PDF) |

> Obowiązuje „Dział Finansów" (`samba_structure/`, opis w `docs/WDROZENIE-OD-ZERA.md`). Nie wolno mieszać ich na jednej maszynie.
> Ten dokument opisuje wariant obowiązujący.


---

## 4. Agent `sys-auditd`

Jednoprocesowy demon w C11 (Linux 5.6+ ze względu na `openat2`, `renameat2` i `getrandom`). Zależności linkowane: `libcurl`, `libcrypto` (OpenSSL), `libtdb`, `pthread`, `libm`.

### 4.1 Wiersz poleceń i budowanie

```
sys-auditd [--id AGENT_ID] [--ip DESTINATION_IP] [--port PORT]
```

Każda flaga może wystąpić najwyżej raz, nieznany argument kończy program kodem 2. Wartości domyślne pochodzą z `agent/include/config.h`
(`AGENT_ID "alma10-01"`, `DEST_IP "127.0.0.1"`, `DEST_PORT 443`, `HEARTBEAT_INTERVAL 60`), więc **instalator zawsze podaje je jawnie**:
kolektor słucha na 8443, a nie na 443.

Kod: `agent/src/config.c`, `hp_parse_args()`.

Budowanie (`agent/Makefile`): `-std=c11 -Wall -Wextra -Werror` oraz utwardzanie `-fstack-protector-strong -fPIE -fvisibility=hidden`,
`_FORTIFY_SOURCE=2` (GCC 11 z AlmaLinux 9 nie wspiera 3; `FORTIFY_LEVEL=3` na nowszych kompilatorach), linkowanie `-pie -Wl,-z,relro,-z,now,-z,noexecstack`.
Cele: `make` (build deweloperski), `make check` (testy), `make release` (binarka bez symboli + osobny plik `.debug`), `make install` (do `/usr/local/sbin`).

### 4.2 Start, wątki i pętla główna (`main.c`)

`main` ustawia `umask(0077)`, przekierowuje stdout i stderr do `/dev/null`, zmienia nazwę procesu na `sys-auditd` (`prctl(PR_SET_NAME)` oraz nadpisanie
`argv[0]`, żeby parametry nie były widoczne w `ps`) i instaluje obsługę SIGINT/SIGTERM przez flagę `atomic_int`.

Kod: `agent/src/main.c`, `main()`.

`hp_run` inicjuje kolejno: katalog stanu `/var/lib/sys-auditd`, libcurl, monitor inotify, wykrywanie źródeł, wątek wysyłający, a potem wchodzi w pętlę.
Struktura wątków:

- **wątek główny**: obserwacja i tworzenie raportów, iteracja co najwyżej 1 s,
- **wątek `sender_loop`**: wysyłka z `pending/`; po przebiegu bez dostarczenia czeka 5 s (50 × 100 ms).

Kod: `agent/src/main.c`, `sender_loop()`.

Jedna iteracja pętli głównej:

Kod: `agent/src/main.c`, `hp_run()`.

Znaczenie kolejnych kroków:

1. **Heartbeat** (`hp_heartbeat_tick`): co około 60 s raport `system/heartbeat`.
2. **Monitor** (`hp_monitor_poll(&monitor, 1000)`): czeka do 1 s na zdarzenia inotify (`poll`), potem czyta nowe linie logów.
3. **TCP** (`hp_connections_poll`): zapytanie do jądra o gniazda. Błąd jest zgłaszany **raz** (flaga `network_failed`), nie przy każdej iteracji.
4. **`gap_pending`**: jeśli którykolwiek krok się nie powiódł, agent próbuje zapisać raport `monitor/observation_gap`. Dopóki zapis się nie uda, flaga zostaje.
5. **Co 60 s** ponowne wykrycie źródeł (`hp_discover_sources`); przy zmianie zestawu budowany jest nowy monitor, do którego przenoszone są offsety logów
   (nowy udział nie wymaga restartu, a logi nie są czytane od nowa).

Zamknięcie: po `SIGTERM` pętla się kończy, `pthread_join` czeka na wątek wysyłający (do 45 s, `TimeoutStopSec` w jednostce systemd).

### 4.3 Bezpieczne operacje plikowe (`io.c`)

Wszystkie ścieżki spod udziałów są otwierane względem deskryptora katalogu bazowego przez `openat2`, co uniemożliwia wyjście poza udział
(symlinki, `..`, dowiązania `/proc/*/fd`). Wyklucza to również podmianę ścieżki między sprawdzeniem a użyciem (TOCTOU).

Kod: `agent/src/io.c`, `hp_open_beneath()`.

Pliki robocze agenta (kolejka, kopie, metadane) przechodzą dodatkową kontrolę: zwykły plik, właściciel = bieżący euid, brak praw dla grupy i innych, dokładnie jedno dowiązanie.
Katalog roboczy jest sprawdzany podobnie (`hp_private_directory`). Jeśli ktoś podmieni plik w kolejce, agent go odrzuci.

Kod: `agent/src/io.c`, `hp_private_file()`.

`hp_read_file` czyta plik w całości i porównuje `fstat` sprzed i po odczycie (rozmiar, mtime i ctime z dokładnością do nanosekund). Zmiana w trakcie daje `EAGAIN`.
Bufor jest zerowany przez `explicit_bzero` przed `free`.

### 4.4 Wykrywanie źródeł (`config.c`)

Agent nie ma własnej listy katalogów. `hp_discover_sources` składa listę z trzech części:

1. **Udziały i log Samby** z `/etc/samba/smb.conf` (`hp_discover_config`): własny parser sekcji INI z obsługą `include`, `path`, `available`, `printable`, `log file`.
   Udział `[homes]` jest rozwijany na katalogi domowe użytkowników z bazy kont Samby (`resolve_homes`, `getpwnam_r`).
2. **Logi systemowe**: `/var/log/messages`, `/var/log/secure`, `/var/log/cron`, `/var/log/maillog`, `/var/log/boot.log`. Brakujący plik daje źródło
   o statusie `missing_log`, a nie ciche pominięcie.
3. **Cały katalog `/var/log/samba/`**: każdy zwykły plik poza archiwami (`.gz .xz .bz2 .zst .zip`) i `.old`. Dzięki temu agent czyta także `audit.log` z `full_audit`.

Kod: `agent/src/config.c`, `hp_discover_sources()`.

Konta Samby czytane są natywnie z `passdb.tdb` (`libtdb`) albo z tekstowego `smbpasswd`, bez uruchamiania `pdbedit`. Plik otwierany jest przez własny deskryptor,
z blokadą odczytu `F_RDLCK`, z limitem 2 s i limitem liczby kluczy (`ACCOUNT_LIMIT`). Nazwa pliku przekazywana do `tdb_open` to `/proc/self/fd/N`, a nie ścieżka
kontrolowana przez kogokolwiek.

Kod: `agent/src/config.c`, `read_tdb()`.

Czego agent nie umie zinterpretować (niedostępny log, błąd składni konfiguracji), zgłasza raportem `source_unavailable` z polem `error`.

### 4.5 Obserwacja plików: inotify (`monitor.c`)

Każdy udział jest obserwowany rekurencyjnie z maską:

Kod: `agent/src/monitor.c`.

Katalog bazowy udziału jest otwierany przez `openat2` z `RESOLVE_BENEATH`, a `refresh_roots` sprawdza co iterację, czy to nadal ten sam katalog (`st_dev`/`st_ino`).
Podmiana lub usunięcie katalogu udziału daje `observation_gap` (`share_root_replaced_or_removed`) i ponowne zbudowanie obserwacji z rekoncyliacją.

Mapowanie zdarzeń inotify na operacje jest w pętli obsługi.

Kod: `agent/src/monitor.c`, `hp_monitor_poll()`.

| Zdarzenie inotify | Operacja w raporcie |
|---|---|
| `IN_CLOSE_WRITE` (plik utworzony wcześniej) | `create` |
| `IN_CLOSE_WRITE` (plik istniał) | `modify` |
| `IN_MOVED_TO` bez pary `IN_MOVED_FROM` | `create` |
| `IN_MOVED_FROM` + `IN_MOVED_TO` o tym samym `cookie` | `rename` (z `previous_path`) |
| `IN_MOVED_TO` na istniejący plik | `rename_overwrite` (diff nadpisanego pliku) + `delete` starego miejsca |
| `IN_ATTRIB` | `metadata` (raport tylko, gdy zmieniły się tryb, uid, gid lub mtime) |
| `IN_DELETE` | `delete` (raport z całą ostatnią treścią) |
| `IN_DELETE` pliku utworzonego i usuniętego przed zamknięciem | `create_delete` (treść niedostępna) |
| `IN_Q_OVERFLOW` | `observation_gap` `inotify_overflow` |

Pamiętane są najwyżej **128** oczekujących utworzeń (`created`) i **128** oczekujących przeniesień (`moves`); przepełnienie daje `observation_gap`
(`create_queue_capacity`, `rename_cookie_capacity`). Czytane jest jedno `read()` na `poll`, żeby klient tworzący pliki szybciej niż agent nie zagłodził pętli.

### 4.6 Migawki, hashe i raport zmiany pliku (`snapshot.c`)

Dla każdego pliku agent trzyma w `snapshots/` pełną kopię pod nazwą `SHA-256(pełna ścieżka)`, plik `<hash>.path` z pełną ścieżką i `<hash>.stat`
z metadanymi (uid, gid, tryb, mtime, SHA-256 treści). Znacznik `root-<hash>` oznacza, że pierwszy skan danego udziału już się odbył.

Funkcja `capture()` kopiuje plik blokami po 64 KiB i do trzech razy powtarza próbę, jeśli w trakcie zmieniły się metadane pliku (`dev`, `ino`, rozmiar, mtime, ctime)
albo ścieżka wskazuje już na inny plik. Plik większy niż 64 MiB nie jest kopiowany. Po trzech nieudanych próbach raport dostaje błąd `unstable_capture`.

Kod: `agent/src/snapshot.c`, `capture()`.

`hp_snapshot_event` jest centralną funkcją dla zdarzeń plikowych. Kolejność działań jest istotna, bo realizuje gwarancję „raport przed stanem":

1. wyznacza klucz (SHA-256 ścieżki) i otwiera starą kopię, jeśli istnieje (`old_fd`),
2. kopiuje obecny plik do pliku tymczasowego (`capture`), liczy SHA-256 obu wersji,
3. ignoruje zmiany bez znaczenia (ten sam rozmiar, hash i metadane), a ścieżki spod katalogu stanu agenta w ogóle pomija,
4. buduje raport: metadane, `evidence`, `content_changes` (diff tekstowy lub bloki binarne),
5. **`report_end`** (zapis i `fsync` raportu),
6. **dopiero potem** podmienia kopię (`renameat`) i zapisuje `.stat`, a przy usunięciu kasuje kopię.

Kod: `agent/src/snapshot.c`, `hp_snapshot_event()`.

Operacja `baseline` jest wewnętrzna: pierwszy skan udziału tylko zapamiętuje stan (bez raportów). Przy kolejnym starcie ten sam skan porównuje pliki z kopiami,
a różnice raportuje jako **`downtime_change`** (zmiana w czasie, gdy agent był wyłączony). Pliki usunięte w czasie przestoju wykrywa
`hp_snapshot_reconcile_deleted` (`delete_during_downtime`). Jeżeli katalog udziału jest pusty, kopie zostają, a agent zgłasza jeden `observation_gap` `share_root_empty`
zamiast raportować usunięcie wszystkiego.

Pola `complete` i `error` w raporcie: `complete=false` oznacza, że agent nie ma pełnego punktu odniesienia (`missing_baseline`, `missing_metadata_baseline`)
albo diff się nie powiódł (`diff_failed`).

#### Powiązanie pliku z logiem (`evidence`)

Każda linia logu, którą agent przeczytał, trafia do pierścienia 32 ostatnich linii (`hp_store_record_log`). W raporcie zmiany pliku `evidence[]` zawiera te z nich,
które są młodsze niż 60 s i **zawierają nazwę pliku** (sam człon po ostatnim `/`, także poprzednią nazwę przy `rename`). Dzięki `full_audit` taka linia niesie
użytkownika, adres IP klienta i nazwę udziału, więc raport zmiany pliku dostaje kontekst „kto". Jest to **kontekst, nie dowód** (`context_only: true`).

Kod: `agent/src/snapshot.c`, `write_evidence()`.

### 4.7 Diff (`diff.c`)

Dla plików tekstowych (poprawny UTF-8, brak bajtu `0x00`, rozmiar do 1 MiB) `hp_write_text_diff` generuje **unified diff** z kontekstem 3 linii.
Algorytm: pominięcie wspólnego prefiksu i sufiksu linii, a środek porównywany metodą najdłuższego wspólnego podciągu na tablicy programowania dynamicznego
(**nie** jest to algorytm Myersa). Tablica ma najwyżej `HP_LCS_CELLS` = 1 048 576 komórek; przy większych zmianach agent nie oblicza LCS i oznacza cały zakres
jako usunięty i dodany (jeden duży hunk).

Kod: `agent/src/diff.c`, `hp_write_text_diff()`.

Pliki binarne, niepoprawny UTF-8 lub pliki ponad 1 MiB dostają zamiast tego **diff blokowy**: `hp_write_text_diff` zwraca 1, a `snapshot.c` zapisuje listę bloków
64 KiB, które się zmieniły (`offset`, `old_base64`, `new_base64`), do łącznie 16 MiB na raport (`BLOCKS_MAX`). Przekroczenie daje `diff_failed`.

Kod: `agent/src/snapshot.c`, `write_blocks()`.

### 4.8 Obserwacja logów i klasyfikacja (`monitor.c`, `snapshot.c`)

Logi są czytane przyrostowo przy każdej iteracji. Zasady:

- przy pierwszym zobaczeniu pliku offset ustawiany jest na jego **koniec**, więc historia sprzed startu agenta jest pomijana,
- **istotna linia logu to jeden raport** `log/append` (`hp_log_relevant` w `event.c`): logowania i odmowy, sondy, audyt Samby, komendy z `auditd` (`audit(`), `sudo`/`su`, otwarcie sesji, `crontab[`. Reszta (cron co minutę, systemd...) i dwa duplikaty linii Samby (`check_ntlm_password`, `gensec_spnego_...`; zostaje kanoniczna `Auth:`) nie dają raportu, ale trafiają do lokalnego bufora dowodów; pominięcia nie są nigdzie liczone (widać je tylko w `--dev`). Linia dłuższa niż 64 KiB jest dzielona (`long_record_segment`) i wysyłana zawsze,
- niedokończona linia jest buforowana i wysyłana po dojściu znaku nowej linii,
- na plik przypada do 1 MiB odczytu na iterację,
- rotacja (zmiana `st_dev`/`st_ino`) i obcięcie (`st_size < offset` albo zmiana odcisku początku pliku) dają raport `rotation` / `truncation` z błędem `possible_log_gap`;
  niedokończona linia w momencie rotacji jest wysyłana osobno (`partial_record_at_rotation`).

Kod: `agent/src/monitor.c`, `poll_logs()`.

#### Klasyfikacja linii

Agent rozpoznaje linię po znaczniku programu (5. pole nagłówka syslog, np. `sshd[123]:`, którego atakujący z sieci nie
kontroluje) i po początku komunikatu. Pierwsza pasująca reguła wygrywa, w kolejności z tabeli:

Kod: `agent/src/event.c`, `hp_classify()`.

| Klasyfikacja | Warunek |
|---|---|
| `authentication_attempt` | linia hooka PAM `hp-pam: u=… h=… p=…` (hasło z nieudanej próby SSH) |
| `authentication_failure` | `Failed password`, `NT_STATUS_LOGON_FAILURE`, `NT_STATUS_WRONG_PASSWORD` lub `NT_STATUS_NO_SUCH_USER` |
| `authentication_success` | `status [NT_STATUS_OK]`, `Accepted password` lub `Accepted publickey` |
| `anonymous_session` | sesja Samby bez konta (`status [NT_STATUS_OK]` i `ANONYMOUS LOGON` albo `user []\[]`) |
| `access_denied` | `NT_STATUS_ACCESS_DENIED` poza liniami `smbd_audit` (Samba odmówiła dostępu) |
| `invalid_user` | `Invalid user <nazwa> from <IP>` (sshd: konto nie istnieje) |
| `service_probe` | `Did not receive identification string from`, `banner exchange: Connection from`, `kex_exchange_identification:`, `Connection closed by IP port N` bez `[preauth]` (połączenie z portem 22 bez rozmowy po SSH, np. `nmap -sV`) |
| `samba_audit` | `smbd_audit` (linie `full_audit` z syslogu i `audit.log`) |
| `heartbeat` | operacja `heartbeat` |
| `unknown` | wszystko inne |

Kolejność sprawdzania (`hp_classify` w `agent/src/event.c`): linia hooka PAM, `authentication_failure`, `anonymous_session`, `authentication_success`,
`access_denied`, `invalid_user`, `service_probe`, `samba_audit`, `heartbeat`. Linia z hasłem wygrywa więc z `Invalid user` z tej samej próby.

Odpowiadające typy w bloku `event` (schema v2):

| Klasyfikacja | `event.type` | `event.service` | Uwagi |
|---|---|---|---|
| `authentication_failure` | `auth.failure` | `ssh` / `smb` | serwis z treści linii (`NT_STATUS`/`smbd` → `smb`) |
| `authentication_success` | `auth.success` | `ssh` / `smb` | |
| `access_denied` | `auth.denied` | `smb` | użytkownik z `user [DOMENA]\[nazwa]` |
| `invalid_user` | `auth.invalid_user` | `ssh` | nie liczy się jako nieudane logowanie (linia `Failed password` przychodzi osobno) |
| `service_probe` | `net.probe` | `ssh` | IP brany po **ostatnim** ` from `; linia `kex_exchange_identification` nie ma IP, adres daje następna linia `Connection closed by IP port N` (bez `[preauth]` i bez nazwy konta), też klasyfikowana jako sonda |
| `anonymous_session` | `auth.anonymous` | `smb` | udana sesja `[NT AUTHORITY]\[ANONYMOUS LOGON]`; wymaga `auth_audit:5` |

Adres i port źródłowy przy `Invalid user` i sondzie są brane po ostatnim ` from ` w linii, bo nazwę użytkownika podaje atakujący
i może ona zawierać fałszywe ` from <IP>`.

Raporty „proste" (`hp_report_simple`) mają w `analysis` tylko pole `classification`; raporty zmian plików mają także `"actor": null`.

#### Kontekst sieciowy z linii (`network.c`, `arp.c`)

Dla każdego raportu z treścią agent wyciąga adresy IP (`hp_extract_ips`, najwyżej `HP_NETWORK_MAX` różnych) i zapisuje je w `network_context.endpoints[]`.
**Kolejność ma znaczenie**: w liniach Samby klient jest w `remote host [ipv4:A.B.C.D:port]`, a nazwa użytkownika przed nim jest kontrolowana przez atakującego,
dlatego ten adres jest dodawany jako pierwszy. Serwer bierze adres z `event.src.ip` (rozdz. 7.2).

Kod: `agent/src/network.c`, `hp_extract_ips()`.

Adresy mogą występować w formatach `A.B.C.D`, `A.B.C.D:port`, `ipv4:A.B.C.D:port` (Samba), IPv6 i IPv4-mapped IPv6. `hp_write_network_context` zapisuje je z
`mac_status: "not_looked_up"`. Dla **połączeń TCP** i tam, gdzie wywołano `hp_write_endpoint`, adres MAC jest odczytywany z tablicy ARP jądra
(`ioctl(SIOCGARP)`) tylko dla adresów IPv4 z tej samej podsieci co któryś interfejs:

Kod: `agent/src/arp.c`, `hp_lookup_mac()`.

Możliwe wartości `mac_status`: `resolved`, `not_in_local_arp_cache`, `ambiguous_interfaces`, `ipv6_no_arp`, `invalid_ip`, `lookup_error`, `not_looked_up`.
MAC jest widoczny tylko w obrębie jednej sieci L2; dla klienta zza routera jest `null`.

#### 4.8a Hasła z prób SSH i skany portów (0.3.0)

- **`auth.attempt`.** `scripts/hp-pam-log` (wywoływany z `pam_exec.so expose_authtok` w `/etc/pam.d/sshd`) zapisuje przez `logger`
  linię `hp-pam: u=<base64 użytkownik> h=<rhost> p=<base64 hasło>` do `/var/log/secure`. Wpięcie w PAM ma uruchamiać hook
  **tylko po nieudanym `pam_unix`**, więc hasło udanego logowania nie trafia do logu. Instalator robi to tylko przy
  `HP_PAM_HOOK=yes` (niezweryfikowane na Almie). Agent parsuje linię
  w `event.c` (`parse_pam`): znacznik programu musi być 5. polem linii syslog (nazwa użytkownika w linii `sshd` jest kontrolowana
  przez atakującego, więc podrobiona linia `hp-pam:` nie tworzy zdarzenia), base64 dekodowany ściśle, hasło obcinane do 256 bajtów.
- **`net.scan`.** `firewall-cmd --set-log-denied=all` zapisuje odrzucone pakiety do `/var/log/messages`. W `poll_logs` (`monitor.c`)
  linie z logu o nazwie `messages` trafiają najpierw do `hp_scan_feed` (`scan.c`): linia zapory (5. pole `kernel:`, `PROTO=TCP` lub `UDP`,
  `SRC=`, `DST=`, `DPT=`) jest **konsumowana i nie tworzy osobnego raportu**. Tracker liczy różne porty na źródło (tablica
  1024 źródeł, wypieranie najstarszego); po 10 portach w 10 s powstaje jedno `net.scan`, a źródło jest wyciszane do końca okna
  (`hp_scan_ack` po udanym zapisie raportu, więc nieudany zapis jest ponawiany). Drugi próg łapie powolny skan: 5 różnych portów w godzinie (bez pakietów ACK/RST, które zostają po zamkniętych połączeniach).
  Szybki skan zgłoszony raz nie daje drugiego raportu jako powolny. Krótka seria 5–9 portów zostanie zgłoszona dopiero z następnym pakietem po 10 s.
  UDP liczy się tylko, gdy pakiet jest wysłany wprost do maszyny. Nie liczą się rozgłoszenia i multicast (Windows) ani odpowiedzi z portów DNS/NTP/mDNS/NetBIOS itp. na port ≥ 32768.
  Linie ze znacznikiem `HP-NBNS` (137/udp) i `HP-PING` (ICMP) z reguł zapory dają `net.nbns_query` i `net.ping`, najwyżej raz na godzinę na źródło.
  Skan `nmap -sn` z tej samej podsieci używa tylko ARP i **nie jest wykrywany**. Pozostałe linie jądra z `SRC=`/`DST=`/`PROTO=` są konsumowane i nie liczą się do skanu, żeby
  `--set-log-denied=all` nie zalewał serwera raportami. Skutek uboczny: pojedyncze odrzucone pakiety poniżej progu nie zostawiają śladu. Wpięcie hooka w PAM robi `scripts/hp-pam-wire` (kopia z bieżącego pliku, weryfikacja przed
  zapisem); zastępuje podstawkę `password-auth`, więc znikają m.in. `pam_sss` i `pam_faildelay` (sonda B9). Próg i okno to stałe w `scan.h` (bez konfiguracji w czasie działania); stan trackera
  zeruje się przy zmianie źródeł logów (nowy monitor w `main.c`).

### 4.9 Połączenia TCP (`connections.c`)

Co iterację (około 1 s) agent wysyła do jądra zapytanie netlink `NETLINK_SOCK_DIAG` / `SOCK_DIAG_BY_FAMILY` osobno dla `AF_INET` i `AF_INET6`
(najwyżej `HP_SOCKET_LIMIT` = 65 536 gniazd) i dostaje listę gniazd TCP. Połączenie `ESTABLISHED` jest raportowane **raz**, jeśli na tym samym porcie lokalnym
i w tej samej rodzinie adresów istnieje gniazdo `LISTEN` (na adresie wildcard albo na tym samym adresie). To znaczy: raportowane są połączenia do **każdej**
usługi nasłuchującej na maszynie, nie tylko 22/139/445. Także własne połączenie agenta do kolektora (rozdz. 6.4) i tunel SSH operatora.

Kod: `agent/src/connections.c`, `has_listener()`.

Kod: `agent/src/connections.c`, `hp_connections_update()`.

Zbiór już zaraportowanych gniazd (`observer->seen`) jest sortowany po cookie gniazda z jądra i przeszukiwany przez `bsearch`; gniazdo znika ze zbioru, gdy
połączenie się zakończy. Raport ma `source: network`, `operation: tcp_connection_observed`, `classification: tcp_connection`
i `connection.peer` z IP oraz MAC klienta.

### 4.10 Heartbeat (`heartbeat.c`)

Raport `system/heartbeat` wysyłany jest co `HEARTBEAT_INTERVAL` = 60 s z losowym rozrzutem ±15% z `getrandom()`. Pierwsze wywołanie tylko ustawia termin (nie wysyła).
Kolektor uznaje agenta za `online`, jeśli ostatni raport dotarł w ciągu 90 s.

Kod: `agent/src/heartbeat.c`, `hp_heartbeat_tick()`.

### 4.11 Raport i kolejka (`snapshot.c`, `protocol.c`)

Raport powstaje w pliku tymczasowym `.<id>.tmp` w `pending/` (`O_CREAT|O_EXCL`, tryb 0600) i jest zapisywany strumieniowo. `report_end` dopisuje `}`,
robi `fflush`, `fsync` pliku, **atomowy `renameat2(..., RENAME_NOREPLACE)`** na `<id>.json` i `fsync` katalogu. Kolejka nigdy nie zawiera połowicznego raportu.

Kod: `agent/src/snapshot.c`, `report_end()`.

`protocol.c` dostarcza serializację: `hp_valid_utf8` (ścisła walidacja sekwencji UTF-8), `hp_json_escaped`, `hp_json_base64` (`EVP_EncodeBlock`, porcje 3072 bajtów),
`hp_report_id` (32 bajty z `RAND_bytes` jako 64 znaki hex), `hp_utc_time` (`gmtime_r`, format `YYYY-MM-DDTHH:MM:SSZ`). Ścieżki i treści, które nie są poprawnym UTF-8,
trafiają do pól `*_base64`, a pole tekstowe ma wtedy wartość `null`.

Kod: `agent/src/protocol.c`, `hp_report_id()`.

Kolejka mieści `PENDING_MAX` = 10 000 raportów; liczbę plików agent szacuje i skanuje katalog najwyżej raz na sekundę. Po przekroczeniu limitu nowe raporty są odrzucane
(serwer niedostępny przez długi czas), a agent zgłasza `observation_gap`.

### 4.12 Wysyłka (`port.c`)

Wątek wysyłający przegląda `pending/`, bierze pliki o nazwie `<64 hex>.json`, otwiera je przez `hp_private_file` i wysyła `POST` przez libcurl
(`https://IP:PORT/events`, dla IPv6 w nawiasach). Weryfikacja TLS jest **zawsze włączona**, przekierowania i proxy wyłączone, timeouty 5 s na połączenie i 30 s całkowity.

Kod: `agent/src/port.c`, `init_shared_handle()`.

Reakcja na odpowiedź:

Kod: `agent/src/port.c`, `hp_send_pending()`.

Kod: `agent/src/port.c`, `hp_send_pending()`.

| Odpowiedź | Skutek |
|---|---|
| 2xx | `unlinkat` raportu i `fsync` katalogu |
| 3xx, 4xx (poza 408 i 429) | plik zmienia nazwę na `<id>.json.rejected` i jest pomijany; reszta kolejki idzie dalej |
| 5xx, 408, 429 | raport zostaje; po 3 takich odpowiedziach z rzędu przebieg się kończy |
| brak odpowiedzi (błąd połączenia, TLS) | przebieg się kończy, kolejna próba po 5 s |

Zaparkowanie raportu agent zgłasza jednym raportem `observation_gap` (`source=monitor`, `error=report_rejected`); flaga w procesie (`rejection_reported`) zeruje się po pierwszym przyjętym raporcie, więc serwer odrzucający wszystko nie wywoła łańcucha luk. Po restarcie agenta może powstać jedna kolejna. Stderr jest poza `--dev` zamknięty, dlatego sygnał idzie potokiem raportów, a nie logiem.

Pliki `.rejected` są odkładane na stałe (agent ich nie ponawia) i nie liczą się do limitu kolejki, bo zablokowałyby agenta. Mają własny limit 1000 (`REJECTED_MAX` w `port.c`): powyżej niego odrzucony raport jest usuwany, a zostają najstarsze, które pokazują przyczynę. Powód: bez parkowania jeden zły raport byłby
ponawiany w nieskończoność jako pierwszy i blokowałby resztę.

### 4.13 Mechanizmy ochronne w agencie

- **Brak `fork`/`exec`.** W kodzie agenta nie ma `fork`, `exec*`, `system` ani `popen`; konfigurację Samby, bazę kont, ARP i gniazda czyta się przez API jądra i biblioteki.
- **Ścieżki:** `openat2` z `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` (rozdz. 4.3).
- **Uprawnienia:** `umask(0077)`, katalogi 0700, pliki 0600, `hp_private_file` odrzuca pliki cudze, czytelne dla innych lub z dodatkowymi dowiązaniami.
- **Zerowanie pamięci:** bufory z treścią plików, logów, kont, adresów i hashy są zerowane przez `explicit_bzero` (kilkadziesiąt miejsc), żeby nie trafiły do swapa ani zrzutu pamięci.
- **Jedno połączenie na wiele raportów:** uchwyt `CURL*` jest statyczny i budowany raz (`port.c`), więc seria raportów (np. atak brute-force) kosztuje jeden handshake TLS, a nie jeden na raport. Zerwane połączenie otwiera się ponownie przy następnej wysyłce.
- **TLS:** `CURLOPT_SSL_VERIFYPEER=1`, `CURLOPT_SSL_VERIFYHOST=2`, bez opcji wyłączenia. Adres docelowy musi być w SAN certyfikatu kolektora.
- **Maskowanie procesu:** nazwa procesu i `argv[0]` to `sys-auditd`. Utrudnia to odczytanie parametrów w `ps`, ale nie chroni przed rootem.

### 4.14 Jednostka systemd (`agent/packaging/sys-auditd.service`)

Kod: `agent/packaging/sys-auditd.service`.

Agent działa jako root, ale z ograniczeniem uprawnień do `CAP_DAC_READ_SEARCH` (czytanie plików niezależnie od praw), `NoNewPrivileges`, `ProtectSystem=strict`
(zapis tylko do `StateDirectory=/var/lib/sys-auditd`), bez zrzutów pamięci (`LimitCORE=0`) i bez stdout/stderr. `Restart=on-failure` z 5 s przerwy.
Parametry `--id/--ip/--port` instalator dopisuje w `/etc/systemd/system/sys-auditd.service.d/override.conf` (rozdz. 10.3).


---

## 5. Protokół agent → serwer

Transport: HTTPS (TLS 1.2 lub 1.3), `POST /events`, `Content-Type: application/json`, treść do 64 MB. Ten sam odbiornik jest dostępny jako `POST /api/events`;
agent ma ścieżkę `/events` zapisaną na stałe w `port.c`. Pełna specyfikacja API: `server/docs/api.md`.

### 5.1 Koperta

| Pole | Typ | Opis |
|---|---|---|
| `schema_version` | int | zawsze `2`; inna wartość to 400 |
| `agent_version` | string | wersja agenta |
| `event` | object | znormalizowane zdarzenie: `type`, `category`, `severity`, `outcome`, `service`, `src`, `user` … (schemat: `docs/schema/event-v2.schema.json`) |
| `report_id` | string | 64 znaki hex (małe litery); unikalny, transmisja bywa ponawiana |
| `agent_id` | string | `[A-Za-z0-9._-]`, 1–64 znaków |
| `observed_at` | string | czas zdarzenia UTC, `YYYY-MM-DDTHH:MM:SSZ` |
| `source` | string | `share`, `log`, `network`, `system`, `monitor`, `source` |
| `operation` | string | `[a-z0-9_]`, 1–64 znaków (słownik w rozdz. 15) |
| `path` | string lub `null` | ścieżka; `null` + `path_base64`, gdy nazwa nie jest poprawnym UTF-8 |
| `metadata` | object | rozmiary, tryb, uid/gid, mtime (zmiany plików) lub `{}` |
| `analysis` | object | `classification` oraz (dla zmian plików i połączeń) `actor: null` |
| `evidence` | array | linie logów z ostatnich 60 s powiązane z plikiem (zmiany plików, rename) |
| `content_changes` | object lub null | `old_sha256`, `new_sha256`, `format` (`unified` lub `blocks64k`), `diff`/`blocks` |
| `network_context` | object | `endpoints[]` z IP (i MAC) wyciągniętymi z treści linii logu |
| `content` / `content_base64` | string | treść linii logu (raporty `log`) |
| `connection` | object | tylko `tcp_connection_observed` |
| `complete`, `error` | bool, string | `complete=false` i przyczyna, gdy agent nie ma pełnych danych |

### 5.2 Przykłady

Prawdziwe raporty v2 są w `server/examples/` (`report-file-change.json`, `report-connection.json`, `report-auth-failure.json`,
`report-auth-attempt.json`, `report-net-scan.json`, `report-heartbeat.json`). `SchemaExamplesTest` sprawdza je ze schematem, więc
nie rozjadą się z kodem. Raport połączenia zapisuje `hp_report_connection()` w `agent/src/snapshot.c`.

### 5.3 Odpowiedzi serwera

| Kod | Treść | Zachowanie agenta |
|---|---|---|
| `201` | `{"event_id":N,"report_id":"..."}` | zapisany (na dysku, `fsync`), agent kasuje z kolejki |
| `200` | `{"report_id":"...","duplicate":true}` | ten `report_id` już był, agent kasuje |
| `200` | `{"report_id":"...","ignored":true}` | własne połączenie agenta z kolektorem na loopbacku; nie zapisano, agent kasuje |
| `400` | błąd | zły JSON lub zła koperta albo ponad 1000 różnych `agent_id`; agent parkuje raport jako `.rejected` |
| `413` | błąd | raport ponad 64 MB; jak wyżej |
| `5xx` | błąd | chwilowy problem; agent ponawia |

---

## 6. Serwer `sysmon-collector`

Java 21, Javalin (Jetty), Jackson, Maven (`server/pom.xml`). Pakiet `pl.honeypot.server`: `Main`, `ServerConfig`, `api/*` (handlery), `store/*` (`JsonlLog`, `ReportStore`).
Artefakt: `target/honeypot-server.jar`.

### 6.1 Konfiguracja (`ServerConfig`)

Plik `.properties` jako pierwszy argument (domyślnie `config/server.properties`).

| Klucz | Domyślnie | Znaczenie |
|---|---|---|
| `server.bind` | `127.0.0.1` | adres nasłuchu |
| `server.port` | `8443` | port HTTPS |
| `server.keystore` | **wymagany** | PKCS12 z certyfikatem i kluczem; plik musi istnieć |
| `server.keystore.password` | **wymagane, niepuste** | hasło keystore |
| `data.dir` | `data` | katalog `events.jsonl` (tworzony przy starcie) |
| `dashboard.dir` | `../dashboard` | katalog statycznego dashboardu; pusty lub nieistniejący = nie serwuj |
| `detection.confirm.accounts` | `backup_srv` | konta-przynęty; każda próba logowania = `bait` |
| `detection.trusted.accounts` | `svc-admin` | konta, które logują się bez alarmu (admin, tylko klucz); każde inne udane logowanie = `confirmed` |
| `detection.breadcrumb.marker` | `kopia_zapasowa.sh` | fragment treści logu oznaczający odczyt okruszka |
| `alert.enabled` | `false` | alarmy e-mail (rozdz. 7.6) |
| `alert.smtp.host` | **wymagany przy `alert.enabled=true`** | serwer SMTP (laboratorium: przekaźnik na hoście, `192.168.56.1`) |
| `alert.smtp.port` | `25` | |
| `alert.smtp.starttls` | `false` | `true` = wymagaj STARTTLS |
| `alert.smtp.user`, `alert.smtp.password` | puste | logowanie do serwera SMTP; puste = bez logowania. Wymaga `alert.smtp.starttls=true`, inaczej serwer nie wstanie |
| `alert.from` | **wymagany przy `alert.enabled=true`** | nadawca |
| `alert.to` | **wymagany przy `alert.enabled=true`** | odbiorcy po przecinku |
| `alert.max_per_hour` | `60` | limit maili na godzinę |
| `alert.cooldown_minutes` | `10` | przerwa między mailami o tym samym adresie (wyższy poziom ją omija) |
| `alert.agent_silence_minutes` | `5` | mail, gdy agent milczy dłużej (i drugi po powrocie); `0` wyłącza. Obserwowani są tylko agenci widziani żywi od startu serwera |

`scripts/install-server-service.sh` przepisuje `collector.properties` przy każdej instalacji, ale zachowuje linie `alert.*`. Gdy istnieje `server/alert.properties` (poza gitem; wzór: `server/alert.properties.example`), instalator wpisuje je do `collector.properties`.
`scripts/install-all.sh` robi całą instalację jedną komendą (pakiety, jar, certyfikaty, serwer, wabik, agent); powtórzone uruchomienie aktualizuje bez ruszania certyfikatów, `alert.*` i wabika.

Kod: `server/src/main/java/pl/honeypot/server/ServerConfig.java`, `load()`.

### 6.2 Start i HTTPS (`Main`)

Serwer składa się z jednego `Javalin` z własnym konektorem Jetty: wyłącznie TLS 1.2 i 1.3 (`SslConnectionFactory`), keystore PKCS12, nasłuch na `bindAddress:port`.
Limit żądania to 64 MB (domyślny 1 MB odrzucałby diffy, a agent ponawiałby taki raport w nieskończoność). Jackson ma podniesiony limit długości pojedynczego stringa do 64 MB
(domyślnie 20 MB), bo raport z diffem binarnym w base64 bywa większy. Pusty `dashboard.dir` oznacza „nie serwuj" (`Path.of("")` byłby katalogiem roboczym i wystawiłby go).

Kod: `server/src/main/java/pl/honeypot/server/Main.java`, `main()`.

Trasy:

Kod: `server/src/main/java/pl/honeypot/server/api/Routes.java`, `register()`. (jedna tabela tras, używana przez `Main` i przez testy)

### 6.3 Przyjmowanie raportu (`ReportHandler`)

Walidacja koperty: obiekt JSON, `schema_version == 2`, blok `event` (`EventValidator`), `report_id` = 64 znaki `[0-9a-f]`, `agent_id` = `[A-Za-z0-9._-]{1,64}`, `source` ze zbioru
{`share`, `log`, `network`, `system`, `monitor`, `source`}, `operation` = `[a-z0-9_]{1,64}`, `analysis.classification` = `[A-Za-z0-9_.-]{1,64}`.
Reszta pól jest zapisywana **bez interpretacji**. Błędny JSON daje 400, a inny wyjątek (np. 413 dla zbyt dużego ciała) zachowuje swój status.

Kod: `server/src/main/java/pl/honeypot/server/api/ReportHandler.java`, `handle()`.

### 6.4 Filtr własnego uploadu

Agent i kolektor działają na jednej maszynie, więc agent widzi własne połączenie do `127.0.0.1:8443` i zaraportowałby je, co wygenerowałoby kolejne połączenie
i tak w kółko. Kolektor rozpoznaje taki raport (operacja `tcp_connection_observed`, `local_port` równy portowi serwera, oba końce na loopbacku), odpowiada
`200 {"ignored":true}` (żeby agent skasował raport) i niczego nie zapisuje.

Kod: `server/src/main/java/pl/honeypot/server/api/ReportHandler.java`, `isOwnUpload()`.

### 6.5 Trwały dziennik (`JsonlLog`)

`events.jsonl` to **append-only JSON Lines**: jedna linia na raport, UTF-8, tryb 0600 (zawiera treść plików i logów). Do każdego raportu dopisywane są `event_id`
(licznik rosnący, inicjowany przy starcie największą wartością z pliku) i `received_at` (czas serwera, UTC, sekundy).
Zapis jest serializowany blokadą, a odpowiedź 2xx idzie dopiero po `FileChannel.force`. Gdy zapis się nie powiedzie, niedokończona linia jest obcinana (`truncate(before)`),
żeby ponowna wysyłka nie skleiła się z fragmentem.

Kod: `server/src/main/java/pl/honeypot/server/store/JsonlLog.java`, `append()`.

Po awarii (np. utrata zasilania) ostatnia linia może być urwana. Przy starcie `repairTail` odcina fragment po ostatnim `\n`, bo inaczej następny rekord skleiłby się z nim i oba byłyby nieczytelne.

Kod: `server/src/main/java/pl/honeypot/server/store/JsonlLog.java`, `repairTail()`.

Odczyt `GET /api/events` idzie **od końca pliku** porcjami po 64 KiB (`readNewestFirst`) i zatrzymuje się po `limit` pasujących raportach, więc koszt zapytania
nie zależy od rozmiaru pliku. Uszkodzone linie są pomijane.

### 6.6 Stan w pamięci (`ReportStore`)

Kolektor trzyma w pamięci: zbiór ostatnich 100 000 `report_id` (dedup, FIFO: starsze są zapominane, bo ponowna wysyłka przychodzi w minutach), stan agentów, liczniki `by_source` / `by_operation` / `by_event_type` / `by_event_kind` i tablicę atakujących.
Wszystko jest **odbudowywane z `events.jsonl` przy starcie** (`rebuild`), więc restart nie gubi stanu (cena: pełne przeczytanie pliku przy starcie).

#### Deduplikacja i kolejność zapisu

Kod: `server/src/main/java/pl/honeypot/server/store/ReportStore.java`, `insert()`.

Kolejność jest istotna: najpierw `log.append`, dopiero potem `seen.add(reportId)`. Gdy zapis na dysk się nie powiedzie, `report_id` nie jest zapamiętany, więc ponowna
wysyłka zostanie zapisana, a nie uznana za duplikat. Limit **1000 różnych `agent_id`** (`MAX_AGENTS`) chroni pamięć przed zalewem wymyślonych identyfikatorów (odpowiedź 400).

#### Indeksowanie raportu

`index` aktualizuje liczniki, stan agenta (czas pierwszego i ostatniego raportu liczony z **`received_at`**, czyli z zegara serwera, nie agenta) i tablicę atakujących.
Liczba różnych kluczy w licznikach `by_operation`, `by_event_type` i `by_event_kind` jest ograniczona do 200 (`MAX_KEYS`); nadmiar liczy się pod kluczem `other`.

Kod: `server/src/main/java/pl/honeypot/server/store/ReportStore.java`, `index()`.

### 6.7 API odczytu

Wszystkie endpointy `GET /api/*` są tylko do odczytu i **bez uwierzytelniania**; ochroną jest nasłuch na `127.0.0.1`.

| Endpoint | Zwraca |
|---|---|
| `GET /api/agents` | lista agentów: `agent_id`, `status` (`online` gdy ostatni raport nie starszy niż 90 s), `first_seen`, `last_seen`, `total_reports`, `last_source`, `last_operation`, `last_classification` |
| `GET /api/events?agent_id=&source=&limit=` | pełne raporty z `event_id` i `received_at`, od najnowszych; `limit` domyślnie 100, maks. 1000 (większy jest obcinany), `limit < 1` lub nie liczba daje 400 |
| `GET /api/stats` | `total_events`, `total_agents`, `online_agents`, `by_source`, `by_operation`, `by_event_type`, `by_event_kind` (klucz `typ/serwis`, np. `auth.failure/ssh`, albo sam typ, gdy zdarzenie nie ma serwisu), `unknown_event_types` |
| `GET /api/attackers` | wykryci atakujący (rozdz. 7) |
| `GET /api/version` | `server_version`, obsługiwane `schema_versions` |

`agents()` i `stats()` nie biorą blokady (współbieżna mapa i pola `volatile`), więc nie czekają na `fsync` zapisu.

Kod: `server/src/main/java/pl/honeypot/server/store/ReportStore.java`, `agents()`.

### 6.8 TLS i certyfikaty (`server/scripts/gen-certs.sh`)

Agent weryfikuje łańcuch TLS **i** nazwę hosta z SAN certyfikatu, bez możliwości wyłączenia. Skrypt generuje lokalne CA (`ca.crt`), certyfikat serwera z SAN podanym w argumentach
(domyślnie `IP:127.0.0.1`) i keystore PKCS12 (`server-keystore.p12`). Ważność domyślnie 3650 dni (`CERT_DAYS`): po wygaśnięciu agent cicho przestałby raportować,
więc nie stosujemy krótkich terminów. Po wygenerowaniu **`ca.key` jest usuwany** (`KEEP_CA_KEY=yes` go zachowuje), bo CA jest zaufane w całym systemie i jej klucz pozwalałby
wystawić certyfikat na dowolną nazwę.

Kod: `server/scripts/gen-certs.sh`.

Instalator agenta kopiuje `ca.crt` do `/etc/pki/ca-trust/source/anchors/sysmon-ca.crt` i wywołuje `update-ca-trust`.

---

## 7. Wykrywanie atakujących

Logika jest w `ReportStore` i wystawiona przez `GET /api/attackers`. Założenie: na tej maszynie nikt uprawniony nie ma konta ani powodu do kontaktu,
więc **każde zdalne IP** widziane w połączeniach lub nieudanych logowaniach jest wrogie; progi służą do stopniowania. Ruch z `127.0.0.0/8` i `::1` jest pomijany
(agent, tunel dashboardu, własne dostawy). Szczegóły i uzasadnienia: `server/docs/attacker-detection.md`.

### 7.1 Źródła adresów

| Źródło w raporcie | Pole | Liczone jako |
|---|---|---|
| `tcp_connection_observed` | `connection.peer.ip`, `.mac`, `connection.local_port` | połączenie (i port lokalny do wykrywania skanów) |
| `event.type: auth.failure`, `auth.denied` | `event.src.ip` | nieudane logowanie |
| `event.type: auth.success` z kontem spoza `detection.trusted.accounts` | `event.src.ip` | `confirmed` (udane logowanie: konto-przynęta albo persona) |
| `event.type: samba.audit`, którego `content` zawiera `detection.breadcrumb.marker` | `event.src.ip` | flaga `breadcrumb_read` (marker w innym tekście, np. w nazwie użytkownika SSH, jest ignorowany) |
| `event.type: net.scan` | `event.src.ip` | flaga `scanned` (skan wykryty przez agenta) |
| `event.type: net.probe` | `event.src.ip` | flaga `probed` (nie jest nieudanym logowaniem ani połączeniem) |
| `event.type: auth.invalid_user` | `event.src.ip` | licznik `invalid_users` (nie jest nieudanym logowaniem) |
| `event.type: net.nbns_query`, `auth.anonymous`, `net.ping` | `event.src.ip` | flagi `nbns_query`, `anonymous_session`; ping to tylko kontakt |
| `auth.failure`, `auth.invalid_user`, `auth.attempt` z `event.user.name` | `event.src.ip` | różne konta w 60 min (`accounts_1h`, poziom `spray`) |
| `auth.failure`, `auth.invalid_user`, `auth.attempt` z `event.user.name` z `detection.confirm.accounts` | `event.src.ip` | flaga `decoy_attempt` |

### 7.2 Skąd adres atakującego

Serwer bierze adres tylko z `event.src.ip`, który ustawia agent: w sshd to adres po **ostatnim** ` from ` (nazwę konta przed nim wpisuje
atakujący), w Sambie `remote host [...]` albo pole `%I` z `full_audit`. Linia Samby zawiera też adres serwera (`local host [...]`), a
nazwa użytkownika może udawać adres, dlatego serwer nigdy nie zgaduje adresu z treści linii. Gdy agent adresu nie ustalił, zdarzenie
nie trafia do tabeli atakujących. Podrobione linie „Accepted … for backup_srv from X” w nazwie konta odrzuca już agent (tag programu
i początek komunikatu); sprawdza to `agent/tests/event_test.c`. Tabela jest ograniczona do 10 000 adresów (`MAX_ATTACKERS`); gdy jest pełna, usuwane jest 1000 najdawniej widzianych adresów bez alarmu (rekordy zostają w logu), a adresy z alarmem zostają zawsze.

### 7.3 Poziomy zagrożenia

Dla każdego IP trzymane są liczniki łączne oraz okna przesuwne (znaczniki czasu przycinane przy każdym dopisaniu). Poziom wylicza się przy odczycie względem „teraz".

Kod: `server/src/main/java/pl/honeypot/server/store/ReportStore.java`, stałe `*_WINDOW`/`*_THRESHOLD` i `threatOf()`.

| Poziom | Dashboard | Warunek | Znaczenie | Mail |
|---|---|---|---|---|
| `confirmed` | POTWIERDZONY | udane logowanie (SSH lub SMB) na konto spoza `detection.trusted.accounts` | pewny atak: na wabiku nikt uprawniony się nie loguje poza adminem; hasło `backup_srv` leży tylko w okruszku, hasło persony ktoś zgadł | tak |
| `bait` | PRZYNĘTA | próba logowania na konto-przynętę (także z błędnym hasłem) albo odczyt okruszka | atakujący przeszukał udziały i znalazł przynętę | tak |
| `spray` | SPRAYING | ≥ 4 różne konta z jednego IP w 60 min | to samo hasło na wielu kontach; Windows sam próbuje zwykle 2 kont | tak |
| `brute_force` | BRUTE FORCE | ≥ 5 nieudanych logowań (w tym `auth.denied`) z jednego IP w 10 min | zgadywanie haseł | tak |
| `fast_enum` | SKANER | ≥ 3 różne porty lokalne z jednego IP w 60 s albo `net.scan` od agenta | skan portów (zwykły klient Windows dotyka tylko 445/139) | tak |
| `suspicious` | PODEJRZANY | ≥ 1 nieudane logowanie, sonda usługi (`net.probe`), nieistniejące konto, zapytanie NetBIOS albo sesja anonimowa | warte uwagi | nie |
| `contact` | kontakt | samo połączenie lub ping | szum lub wczesny kontakt | nie |

Lista jest sortowana malejąco po poziomie, przy remisie po `last_seen`. Okna liczone są względem chwili zapytania, więc stary atak sprzed godziny ma `failures_10m = 0`
i spada do `suspicious`/`contact`, mimo że `auth_failures` (licznik łączny) pozostaje wysoki.

### 7.4 Odpowiedź

```json
[
  { "ip": "10.13.37.66", "mac": "00:0c:29:ab:cd:ef", "threat": "brute_force",
    "first_seen": "2026-11-11T12:51:25Z", "last_seen": "2026-11-11T12:51:25Z",
    "connections": 0, "auth_failures": 5, "events": 5,
    "failures_10m": 5, "events_1m": 5, "distinct_ports": 1,
    "confirmed": false, "breadcrumb_read": false, "last_operation": "append",
    "probed": false, "invalid_users": 0, "decoy_attempt": false,
    "last_brute_force": "2026-11-11T12:51:25Z", "accounts_1h": 1, "nbns_query": false, "anonymous_session": false,
    "stages": { "login": "2026-11-11T12:51:20Z" } }
]
```

### 7.5 Ograniczenia detekcji

- `breadcrumb_read` działa tylko przy włączonym `full_audit` w Sambie (agent nie widzi odczytów plików).
- Zdarzenia `share` (zapis pliku) nie niosą adresu klienta, więc aktywności na plikach nie da się przypisać do IP w tej tabeli. Powiązanie jest tylko w `evidence[]` raportu zmiany pliku.
- `nmap -sn` z tej samej podsieci (sam ARP) nie jest widoczny. Lista udziałów po zalogowaniu i RID brute nie są rozróżniane od zwykłego Windowsa.
- Odpowiedź na rozgłoszenie `nmbd` z portu 137 wygląda jak zapytanie NetBIOS i może dać `suspicious` (bez maila).
- Korelacja „odczyt okruszka → logowanie `backup_srv`" nie jest łączona w jedną historię: oba sygnały są niezależnymi flagami (`breadcrumb_read`, `confirmed`).

### 7.6 Alarmy e-mail

Pakiet `pl.honeypot.server.alert`; włączane kluczem `alert.enabled=true` (rozdz. 6.1). Konfiguracja krok po kroku: `docs/WDROZENIE-OD-ZERA.md`, rozdz. 10a.

- **Kiedy.** Mail od razu, gdy adres wejdzie na nowy poziom alertowy; dalsze zdarzenia tego adresu czekają `alert.cooldown_minutes` (domyślnie 10) i idą razem; wyższy poziom omija cooldown. Zegar co `3600 / alert.max_per_hour` s (domyślnie 60 s) wysyła zaległe wpisy, których cooldown minął. Limit `alert.max_per_hour` liczy maile w ostatniej godzinie; nadmiar czeka w buforze.
  `ReportStore` po każdym przyjętym raporcie liczy poziom adresów, których raport dotyczył, i dla każdego adresu na poziomie z `ALERT_LEVELS`
  (`fast_enum`, `brute_force`, `spray`, `bait`, `confirmed`) woła `AlertSink.activity(AlertNotice)`. Adresy `suspicious` i `contact` nie trafiają do maili.
  `AlertNotice.newLevel` oznacza pierwsze wejście adresu na dany poziom (w mailu: „NOWY INCYDENT"). Atak trwający dalej trafia do kolejnych maili.
- **Start.** Raporty wczytywane z `events.jsonl` nie trafiają do maili; ustawiają tylko poziom „widziany", więc po restarcie trwający atak
  nie jest drugi raz oznaczany jako „NOWY INCYDENT".
- **Wysyłka.** `AlertService`: bufor per IP (maks. 1000 adresów, nadmiar liczony jako „pominięto N") i zegar w wątku `alert-mailer`;
  `activity` tylko dopisuje do bufora w pamięci. Błąd SMTP: wpis `alert: mail not sent ...` w logu usługi, a zawartość bufora idzie
  w następnym mailu (z czasem od początku niewysłanego okresu).
- **Treść.** Temat `[Honeypot <agent_id>] <POZIOM> – <adres>` (przy wielu: `<N> adresy, m.in. <adres>`; bez nowego incydentu z prefiksem `Aktualizacja:`); dla każdego adresu (najgroźniejsze pierwsze): poziom,
  „NOWY INCYDENT", zalecenie, powód, zdarzenia z okresu zliczone po typie i serwisie z maks. 5 nazwami kont (np. `12× SMB · nieudane logowanie   konta: administrator`),
  liczniki łączne z `/api/attackers`. Bez haseł (`event.credential`) i bez surowej treści logów.
- **SMTP.** `SmtpMailer` (Jakarta Mail, implementacja Eclipse Angus), limity czasu 10 s; STARTTLS i logowanie tylko gdy ustawione.
- **Cisza agenta.** `AgentWatch` (własny wątek, sprawdzenie co 60 s) wysyła mail, gdy agent widziany żywy od startu serwera milczy dłużej niż
  `alert.agent_silence_minutes` (domyślnie 5; `0` wyłącza), i drugi po jego powrocie. Jeden mail na przerwę; nieudana wysyłka jest ponawiana.
  Agent martwy już przy starcie serwera nie alarmuje. Kolektor stoi na tej samej maszynie, więc zatrzymanie obu przez roota nie wyśle maila.
- **Test.** `java -jar collector.jar --test-alert <plik.properties>` wysyła jeden mail „[honeypot] test alarmu" na podstawie samych kluczy `alert.*`
  (bez keystore); kod wyjścia 0 = wysłano.

---

## 8. Dashboard

Statyczna strona (`dashboard/index.html`, `app.js`, `style.css`, motyw ciemny) serwowana przez kolektor z tego samego origin, więc bez CORS. Dostęp tylko przez tunel SSH:
`ssh -L 8443:127.0.0.1:8443 <użytkownik>@<host>` i `https://127.0.0.1:8443/` (przeglądarka ostrzeże o własnym CA).

### 8.1 Odświeżanie

Co 4 s (przełącznik „odświeżaj co 4 s") `refresh()` pobiera równolegle `/api/stats`, `/api/agents` i `/api/events`. Żądania nie nakładają się (flaga `busy`, timeout 3 s),
a powolny serwer nie powoduje kolejki zapytań. Przy filtrowaniu po stronie przeglądarki pobiera się do 5 razy więcej zdarzeń (maks. 1000), żeby po odfiltrowaniu została pełna lista.

Kod: `dashboard/app.js`, `refresh()`.

### 8.2 Widoki

- **Pasek stanu:** liczba agentów online/wszystkich, liczba zdarzeń, liczba źródeł, sześć najczęstszych rodzajów zdarzeń z `by_event_kind`
  (np. „SSH · nieudane logowanie", bez heartbeat); starszy serwer bez tego pola: sześć najczęstszych klasyfikacji.
- **Agenci:** tabela stanu (`● online` / `○ offline`), czas ostatniego raportu, liczba raportów, ostatnia operacja.
- **Atakujący:** dane z `/api/attackers`: adres IP, ocena jako znaczek (POTWIERDZONY, PRZYNĘTA, SPRAYING, BRUTE FORCE: czerwone; SKANER, PODEJRZANY: żółte),
  nieudane logowania (łącznie i w 10 min), sygnały (skan, sonda usługi, nieistniejące konta, próba na konto-przynętę, odczyt przynęty), pierwsze
  i ostatnie wystąpienie; obok niższej niż brute force oceny (albo po wygaśnięciu okna 10 min) stoi dodatkowy znaczek BRUTE FORCE z czasem `last_brute_force`. Adresy z samym połączeniem są tylko zliczone. Kliknięcie IP wpisuje go do wyszukiwarki dziennika.
  Przycisk „oś czasu" rozwija etapy ataku z `stages`: kontakt, rekonesans, logowanie, przynęta, przejęcie.
- **Dziennik zdarzeń:** tabela z filtrami (źródło, agent, limit, szukanie tekstu, „ukryj szum (unknown)" domyślnie włączone), grupowana po dniach.
  Powtórzone identyczne nieudane logowania (ten sam typ, serwis, IP, login i hasło, przerwa do 10 min) składają się w jeden wiersz z licznikiem; linie Samby bez adresu grupują się po pliku logu klienta. Log trzyma każdy raport, grupuje tylko widok.
  Wiersze z błędem lub `complete=false` są widoczne zawsze, nawet przy filtrach (luki w obserwacji nie mogą zniknąć).
- **Szuflada szczegółów:** kliknięcie wiersza otwiera pełny surowy JSON raportu z kolorowaniem składni i przyciskiem „kopiuj".
- **Kolumna „klasyfikacja"** pokazuje etykietę z `event.type` i `event.service` (np. „SMB · odmowa dostępu", „SSH · sonda usługi (np. nmap -sV)").
  W szczegółach jest `konto @ IP:port` i znaczek oceny atakującego przy IP.

### 8.3 Kolorowanie

Kod: `dashboard/app.js`, `typeTone()`.

Kolor zależy od `event.type`: czerwone `auth.failure`, `auth.attempt`, `auth.denied`, `net.scan`, `net.probe`, `file.change`;
żółte `auth.success`, `auth.invalid_user`, `net.connection`, `samba.audit`, `net.nbns_query`, `auth.anonymous` i luki w obserwacji
(`system.observation_gap`, `system.source_unavailable`); reszta neutralna.

### 8.4 Bezpieczeństwo dashboardu

Treści pochodzące od atakującego (nazwy plików, linie logów, adresy) trafiają na stronę wyłącznie przez `esc()`; kolorowanie JSON również escapuje każdy fragment,
więc raport nie może wstrzyknąć HTML. Raporty większe niż 200 000 znaków są pokazywane jako zwykły tekst (`HIGHLIGHT_MAX`).

Kod: `dashboard/app.js`, `esc()`.

Kod: `dashboard/app.js`, `highlightJson()`.


---

## 9. Wabik: persona, Samba, SSH

Obowiązuje wariant „Dział Finansów" (`samba_structure/`). Konfigurację wartości trzyma `honeypot.conf` (poza repozytorium, bo zawiera hasła), a w repo jest tylko
`honeypot.conf.example`. Skrypt `setup-honeypot.sh` uruchamia się jako root na AlmaLinux 9 i jest idempotentny w zakresie kont i plików. Decyzje projektowe
opisuje `samba_structure/ustalenia-konfiguracja.md`.

### 9.1 Tożsamość i konta

| Element | Wartość |
|---|---|
| Hostname | `fs-finanse` (`HP_HOSTNAME`), strefa `Europe/Warsaw`, locale `pl_PL.UTF-8` |
| `svc-admin` | **prawdziwy administrator**: tylko klucz SSH (`Match User`, `AuthenticationMethods publickey`), `wheel`; nigdy nie generuje nieudanych logowań |
| `backup_srv` | konto SSH z powłoką, **przynęta**; jego hasło leży w okruszku w udziale `Archiwum$` |
| `a.kowalska`, `m.nowak`, `k.wisniewska`, `p.zielinski`, `administrator` | konta tylko-Samba (`/sbin/nologin`), członkowie grupy `finanse`; każde udane logowanie to atakujący (serwer: `confirmed`) |

Skrypt waliduje wymagane pola (`HP_SHELL_DECOY_PASS`, `HP_ADMIN_PUBKEY`, hasła każdego konta Samby) i przerywa, jeśli któreś jest puste.

### 9.2 Udziały Samby i `full_audit`

Wszystkie udziały mają `vfs objects = full_audit`, więc odczyty, zapisy, tworzenie, usuwanie i zmiany nazw trafiają do sysloga (`facility local5`), a rsyslog kieruje je do
`/var/log/samba/audit.log`, który agent czyta (rozdz. 4.4). Prefiks `%u|%I|%m|%S` daje w każdej linii: użytkownika, **adres IP klienta**, nazwę maszyny klienta i nazwę udziału.
Dzięki temu `network_context` raportu zawiera IP, a odczyt okruszka jest widoczny.

Kod: `samba_structure/setup-honeypot.sh`.

| Udział | Dostęp | Uwagi |
|---|---|---|
| `Wspolny` | gość, tylko odczyt | niegroźne pliki i subtelna wskazówka o ukrytym `Archiwum` |
| `Finanse` | `@finanse`, zapis | faktury, rozliczenia VAT, zestawienia, budżet, umowy (lata 2022–2024, daty `touch -d` rozłożone w czasie) |
| `Archiwum$` | `@finanse`, odczyt, `browseable = no` | ukryty; zawiera okruszek `IT/kopia_zapasowa.sh` |
| `Zarzad` | `@zarzad` (nikt), odczyt | widoczny, ale odmawia dostępu |

Globalnie: `map to guest = Never` (zły login daje `NT_STATUS_LOGON_FAILURE`, a nie cichego gościa), `log level = 1 auth:3 auth_audit:5` (poziom 5 zapisuje też sesje anonimowe), drukarki wyłączone.
Nazwy operacji `full_audit:success` muszą istnieć w danej wersji Samby (`fdopendir mkdirat unlinkat open openat read pread write pwrite renameat`
działają w Samba 4.23 z Almy 9.8); stare nazwy `opendir`, `mkdir`, `unlink`, `rename` powodują `NT_STATUS_UNSUCCESSFUL` przy każdym udziale.

Routing logów do rsyslog:

Kod: `samba_structure/setup-honeypot.sh`.

### 9.3 Okruszek (breadcrumb)

Hasło konta `backup_srv` leży w `Archiwum$/IT/kopia_zapasowa.sh` jako zmienna `PASS=`, razem z celem `scp` na nieistniejący host `nas-arch01`.
Atak „okruszkiem" przebiega tak: napastnik zdobywa konto persony, otwiera plik (widoczne w `full_audit`, serwer ustawia `breadcrumb_read`), loguje się przez SSH
jako `backup_srv` (serwer ustawia `confirmed`). Dom `backup_srv` zawiera `.bash_history` i `.ssh/known_hosts` z hostami `db-fin01` i `nas-arch01`, `.viminfo`, `.lesshst`, `Pobrane/`.

Kod: `samba_structure/setup-honeypot.sh`.

> **Dostępność okruszka:** `Archiwum$` wymaga członkostwa w `@finanse`, więc okruszek jest osiągalny dopiero po zdobyciu konta persony. To świadoma, odnotowana w ustaleniach cecha;
> przeniesienie kopii do `Wspolny` zmieniłoby scenariusz ataku.

### 9.4 SSH, firewall, SELinux, auditd

- **sshd** (`/etc/ssh/sshd_config.d/10-honeypot.conf`): logowanie hasłem włączone (przynęta i telemetria nieudanych prób), `PermitRootLogin no`, `LogLevel VERBOSE`,
  baner przed logowaniem, MOTD z notką działu IT; `svc-admin` tylko kluczem. Linie `Failed password` / `Accepted ...` trafiają do `/var/log/secure`, który agent czyta.
- **auditd:** reguły `execve` dla `auid>=1000` (klucz `hp_cmd`), plugin `syslog` przekazuje je do `/var/log/messages` (best-effort). Pozwala to zobaczyć komendy wykonywane przez
  `backup_srv`, który ma prawdziwą powłokę.
- **Firewall:** tylko `ssh` (port odczytany z `sshd -T`) i `samba` (+ `3702/udp` i `5357/tcp` dla `wsdd`), pozostałe usługi usuwane ze strefy.
- **SELinux:** `samba_share_t` na `/srv/samba`, `samba_export_all_rw/ro`, jawna etykieta `var_log_t` dla `audit.log`, żeby `rsyslog` mógł pisać do katalogu Samby.
- **WS-Discovery (`wsdd`):** wabik jest widoczny w „Sieci" Windows; szum Windows (np. porty 3702, 445, 139) nie może być liczony jako skan, stąd próg `fast_enum` na różnych portach. Port 5357 (opis serwera,
  który Windows pobiera przy otwarciu „Sieci") jest zwykłym połączeniem, ale nie liczy się do progu 3 portów.
- **Ruch w sieci** (`scripts/setup-lan-chatter.sh`, `HP_LAN_CHATTER`): timer `db-check.timer` pyta rozgłoszeniem NetBIOS (`nmblookup`) o host z `HP_FAKE_DB_HOST`,
  w dni robocze 8–15 co 4–20 min, poza tym co ok. 2 godziny. To ten sam host co w `.bash_history` konta `backup_srv`; nie może istnieć w sieci.
  Odpowiedzi z portu 137 na port ≥ 32768 agent pomija, żeby odpowiadający host nie wyglądał na skanera.

### 9.5 „Oznaki życia"

Maszyna ma wyglądać na używaną, ale **bez fałszywych alarmów**:

- świeżość plików ustawiana jest **raz przy instalacji** (`touch -d`); cron nie rusza monitorowanych udziałów,
- historia logowań to wyłącznie **udane** logowania kont z powłoką, zasiane przed startem agenta: linie `Accepted publickey` w `/var/log/secure` (klasyfikowane jako
  `authentication_success`, nigdy atak) oraz rekordy `wtmp` (agent ich nie czyta),
- agent jest na czas zasiewania zatrzymywany, żeby nie zgłosić tych linii,
- nigdy nie są zasiewane fałszywe nieudane logowania,
- zrotowane logi (`messages-YYYYMMDD`) mają puste ciało i stare daty.

### 9.6 `setup-realism.sh`

Ukrywa procesy innych użytkowników (`hidepid=2` na `/proc`, więc zwykły użytkownik nie zobaczy `sys-auditd` ani Javy kolektora).
Nic więcej nie robi: nie rusza środowiska graficznego, swapu ani IPv6. MAC, DMI, rozmiary dysku i pamięci trzeba ustawić ręcznie w hiperwizorze.

### 9.6a `install-loopback-guard.sh`

Reguła `nft` w osobnej tabeli `inet sysmon_guard` (hook `output`): połączenia na `lo` z portem kolektora od uid spoza listy
`root`, `sysmon`, `HP_ADMIN_USER` dostają `reject with tcp reset`, czyli to samo, co zamknięty port. Ładuje ją `sysmon-guard.service`
przy starcie (przed kolektorem i agentem). Agent działa jako root, a tunel SSH administratora łączy się z jego uid, więc nic w
agencie ani serwerze się nie zmienia. Ochrona nie ukrywa samego widoku portu w `ss -tln`.

Druga reguła w tym samym łańcuchu: procesy kont z `HP_EGRESS_USERS` (domyślnie konto-przynęta `backup_srv`) nie otwierają **nowych**
połączeń poza `lo`: `meta skuid { … } oifname != "lo" ct state new drop`. Dotyczy TCP, UDP (także DNS) i ICMP, IPv4 i IPv6.
Sesja SSH atakującego działa, bo to połączenie przychodzące. `drop` daje timeout, jak w firmie z ostrym firewallem. `backup_srv`
nie ma roota ani sudo, więc reguły nie zdejmie; dopiero eskalacja uprawnień by to umożliwiła. Prób nie logujemy w `nft` (linia jądra
z `SRC=`/`DST=` wpadłaby do licznika skanów agenta); wywołane polecenia (`curl`, `ssh`, `nc`) zapisuje auditd. `install-all.sh`
instaluje strażnika zawsze, także z `--no-realism`. Gdy konta-przynęty nie ma, skrypt ostrzega i pomija tę regułę.
Sprawdzenie na wabiku: `sudo -u backup_srv curl -m5 https://1.1.1.1` → timeout, `sudo -u backup_srv getent hosts example.com` → brak
odpowiedzi; logowanie `ssh backup_srv@wabik` działa.

Test: `scripts/tests/loopback_guard_test.sh` (tekst obu reguł oraz ich działanie w `unshare -Urn`, ruch wychodzący przez interfejs
`dummy`; bez `unshare` test działania jest pomijany).

### 9.6b `install-log-trust.sh` i `check-log-trust.sh`

Agent i serwer ufają znacznikowi programu w linii syslog, ale lokalny użytkownik (np. atakujący na `backup_srv`) może go podać
sam: `logger -p authpriv.info -t 'sshd[1]' 'Accepted password for backup_srv from <niewinny IP> …'`. Reguła rsyslog
`/etc/rsyslog.d/00-hp-trust.conf` sprawdza pola, które journald bierze z jądra: `sshd`, `sshd-session` i `hp-pam` muszą mieć
`_UID=0`, `smbd_audit` musi mieć `_EXE=/usr/sbin/smbd` (smbd pisze z euid użytkownika Samby, więc uid nic nie mówi), a `kernel`
musi mieć `_TRANSPORT=kernel`. Linie, które nie pasują, są **przenoszone** do `/var/log/hp-untrusted.log` (z dopisanym uid/exe/transport),
a nie kasowane. Pomyłka w regule nie powoduje więc ślepoty. Instalator sprawdza składnię (`rsyslogd -N1`) i przy błędzie nic nie
zmienia; `--remove` cofa zmianę. Wymaga wejścia `imjournal` (domyślne w Alma 9).

Po instalacji `sudo scripts/check-log-trust.sh` sprawdza obie strony: podrobione linie od `nobody` lądują w `hp-untrusted.log`, a
prawdziwe (sonda SSH, `Invalid user`, złe hasło na koncie-przynęcie z linią `hp-pam`, sesja gościa Samby) zostają w logach agenta.
Ruch idzie z 127.0.0.x, więc serwer nie tworzy atakującego i nie wysyła maila. Linię zapory (`HP-PING`) trzeba sprawdzić ręcznie,
pingiem z innej maszyny. Skrypt nie jest jeszcze częścią `install-all.sh`. Test offline: `scripts/tests/log_trust_test.sh`.

### 9.7 `install-all.sh`

Jedna komenda: pakiety (tylko brakujące), jar i certyfikaty (tylko gdy brak), usługa serwera (`install-server-service.sh`, bierze `alert.*` z
`server/alert.properties`), wabik (`setup-honeypot.sh`, tylko gdy `smb` nie jest jeszcze włączony; puste pola `honeypot.conf` uzupełnia pytaniami
z terminala), agent (`install-agent-service.sh`) i `setup-realism.sh`. Idempotentny: aktualizacja nie rusza certyfikatów, ustawień `alert.*` ani
istniejącego wabika. Opcje: `--samba`, `--no-samba`, `--no-realism`. Opis użycia: `WDROZENIE-OD-ZERA.md`, rozdz. 0a.

### 9.8 `doctor.sh`

Diagnostyka tylko do odczytu (nic nie zmienia, haseł nie czyta): usługi, odpowiedź kolektora, status i wersja agenta, ważność CA, dysk i rozmiar
`events.jsonl`, alarmy i osiągalność SMTP, `auth_audit` w `log level` Samby (bez niego filtr agenta gubi nieudane logowania do Samby), `log-denied`
zapory, `hidepid`, uprawnienia i sprzątanie po instalacji. Wynik `[ OK ]`/`[WARN]`/`[FAIL]` z podpowiedzią, kod wyjścia 1 przy FAIL.
Ścieżki nadpisują zmienne `HP_ETC_SYSMON`, `HP_DATA_DIR`, `HP_CA_ANCHORS`, `HP_SMB_CONF`, `HP_AGENT_OVERRIDE`, `HP_URL`, `HP_AGENT_ID`. Test: `sh scripts/tests/doctor_test.sh`.

## Dodatek: powiązane dokumenty

| Dokument | Zawartość |
|---|---|
| `README.md` | skrót i spis katalogów |
| `docs/WDROZENIE-OD-ZERA.md` | pełna instrukcja wdrożenia „Dział Finansów" krok po kroku |
| `docs/PRZEGLAD.md` | jak to działa w skrócie |
| `server/docs/api.md`, `server/docs/attacker-detection.md` | API i wykrywanie atakujących |
| `samba_structure/ustalenia-konfiguracja.md` | decyzje projektowe persony |
