# Jak działa agent i serwer — w skrócie

Całość działa na jednej maszynie z rodziny RHEL 9+ (AlmaLinux, Rocky, RHEL, Oracle Linux, CentOS Stream; jądro ≥ 5.6). Samba udaje serwer plików firmy, agent to obserwuje,
serwer zbiera raporty, dashboard je pokazuje. System niczego nie blokuje — tylko zapisuje dowody.

```
atakujący ─SMB/SSH─► Samba (/srv/samba/*, logi w /var/log/samba)
                         │ pliki / logi / połączenia
                         ▼
                  AGENT sys-auditd (C, root)
                   raport JSON → /var/lib/sys-auditd/pending/
                         │ HTTPS POST /events (127.0.0.1:8443)
                         ▼
                  SERWER sysmon-collector (Java)
                   dedup → /var/lib/sysmon/events.jsonl
                   API /api/* → DASHBOARD (przeglądarka, tunel SSH)
```

---

## Agent (C) — `agent/`

Jeden proces, dwa wątki:

- **Wątek główny** obserwuje i tworzy raporty. Pętla co ≤1 s.
- **Wątek wysyłający** bierze gotowe raporty z `pending/` i wysyła je do serwera.

### Co robi w jednej iteracji pętli

1. **Heartbeat** co ~60 s: sygnał życia. Brak sygnału oznacza, że ktoś mógł wyłączyć agenta.
2. **Pliki**: czeka na zdarzenia inotify z udziałów.
3. **Logi**: czyta nowe linie z logów Samby, SSH i systemu.
4. **Połączenia**: pyta jądro o gniazda TCP.
5. Co 60 s od nowa wykrywa, co obserwować.

### Skąd wie, co obserwować

Agent sam czyta `/etc/samba/smb.conf` (własny parser) i znajduje udziały oraz logi.
Robi to co 60 s, więc nowy udział nie wymaga restartu. Czego nie umie zinterpretować, zgłasza
raportem `source_unavailable`, zamiast zgadywać.

### Pliki (`monitor.c`, `snapshot.c`)

- Obserwuje je rekursywnie przez **inotify**: tworzenie, zapis, usunięcie, zmiana nazwy, chmod/chown.
- Trzyma **pełną kopię każdego pliku** w `/var/lib/sys-auditd/snapshots/` razem z hashem SHA-256 i metadanymi.
  Miejsce na dysku jest więc mniej więcej równe rozmiarowi udziałów. Plik większy niż 64 MiB nie jest kopiowany.
- Przy zmianie porównuje nowy plik z kopią i robi **diff**:
  - tekst: unified diff, z kontekstem 3 linii;
  - binaria: tylko zmienione bloki 64 KiB w base64.
- Przy usunięciu raport zawiera całą dawną treść pliku.
- Pierwszy skan udziału to tylko zapamiętanie stanu, bez raportów. Przy kolejnym starcie agent porównuje
  pliki z kopiami i wykrywa zmiany zrobione, gdy był wyłączony (`delete_during_downtime`).
- Symlinki w udziale nie przekierują agenta poza udział (`openat2` z `RESOLVE_BENEATH`).

### Logi

- Odpytuje je przy każdej iteracji. Zaczyna od końca pliku, więc historia sprzed startu agenta jest pomijana.
- **Jedna linia logu to jeden raport.**
- Wykrywa rotację i obcięcie plików (`possible_log_gap`).
- Klasyfikacja to zwykłe szukanie tekstu w linii:
  - `Failed password` lub `NT_STATUS_LOGON_FAILURE` daje `authentication_failure`,
  - `smbd_audit:` daje `samba_audit`,
  - wszystko inne to `unknown`.
- Z linii wyciąga adresy IP, a dla IP z tej samej podsieci także MAC z tablicy ARP. To tylko kontekst, nie dowód.

### Połączenia TCP (`connections.c`)

Co 1 s agent pyta jądro przez netlink `SOCK_DIAG` o gniazda `LISTEN` i `ESTABLISHED`.
Połączenie przychodzące do naszej usługi (445, 139, 22) raportuje **raz**, z adresem IP klienta.
Nie widać skanów SYN ani bardzo krótkich połączeń.

### Raport i kolejka (`port.c`)

- Raport to plik JSON w `pending/`. Zapis jest bezpieczny: plik tymczasowy, `fsync`, atomowy `rename`.
  **Raport trafia na dysk przed aktualizacją stanu odniesienia**, więc awaria da najwyżej duplikat, nigdy dziurę.
- Wątek wysyłający robi `POST https://127.0.0.1:8443/events`. Weryfikacja TLS jest zawsze włączona.
- Reakcja na odpowiedź serwera:
  - **2xx**: raport jest kasowany z kolejki.
  - **4xx** (poza 408 i 429): raport dostaje nazwę `.rejected` i nie jest ponawiany. Agent zgłasza to jednym raportem `observation_gap` z błędem
    `report_rejected` (widać go na dashboardzie), dopóki serwer nie przyjmie kolejnego raportu.
  - **5xx lub błąd sieci**: raport zostaje i jest ponawiany po ~5 s.
- Kolejka mieści 10 000 raportów.
- Gdy agent czegoś nie widzi (przepełnienie inotify, błąd, zniknięty udział), sam zgłasza `observation_gap`.
- Agent nie ocenia, kto jest sprawcą: pole `actor` jest zawsze `null`.

---

## Serwer (Java 21, Javalin) — `server/`

Tylko HTTPS, nasłuch na `127.0.0.1:8443`. Agentów nie trzeba rejestrować — serwer poznaje ich z raportów.

### `POST /events` (`ReportHandler`)

1. Sprawdza kopertę: `schema_version=2`, blok `event`, `report_id` (64 znaki hex), `agent_id`, `source`, `operation`.
   Zła koperta daje 400, a agent odkłada taki raport jako `.rejected`.
2. Odfiltrowuje połączenie agenta do własnego kolektora (inaczej raportowałby je w kółko).
3. **Deduplikacja** po `report_id` (zbiór w pamięci, odbudowywany z pliku przy starcie).
   Powtórka daje `200 duplicate`, nowy raport daje `201`.
4. Dopisuje linię JSON do `events.jsonl` z dodanymi `event_id` i `received_at`, robi `force` na dysk
   i dopiero wtedy odpowiada 2xx. Dzięki temu agent kasuje raport z kolejki dopiero po trwałym zapisie.
   Wyjątek: heartbeat (`system.heartbeat`) nie jest zapisywany. Serwer tylko odnotowuje w pamięci, że agent żyje, i
   odpowiada `200 ignored`.
5. **Sprzątanie** raz na dobę (pierwszy raz 10 min po starcie): serwer przepisuje `events.jsonl` atomowo i usuwa
   pozostałe heartbeaty, połączenia z loopbacka oraz połączenia adresów, które nie zrobiły nic poza połączeniem
   (poziom `contact`) i milczą dłużej niż `cleanup.contact_days` (domyślnie 7). Wszystko od adresów `suspicious`
   w górę, każdy adres, który kiedykolwiek osiągnął poziom alertowy (skaner, brute force; po minucie czy dziesięciu minutach
   wraca do `contact`, ale jego dowody zostają), oraz luki obserwacji (`observation_gap`, `source_unavailable`) zostaje. Rozmiar pliku pilnuje dodatkowo
   `logrotate` (`/etc/logrotate.d/sysmon`: 200 MB, 14 archiwów).

Reszta raportu (diffy, logi, połączenia) jest zapisywana bez interpretacji.

### API odczytu (`/api/*`, bez uwierzytelniania)

| Endpoint | Zwraca |
|---|---|
| `/agents` | stan agentów: pierwszy i ostatni raport, liczba raportów. **Online** = raport nie starszy niż 90 s |
| `/events?agent_id=&source=&limit=` | zdarzenia, od najnowszych |
| `/stats` | liczniki po `source`, `operation`, `classification`, typie zdarzenia i typie z serwisem (np. `auth.failure/ssh`) |
| `/attackers` | wykryci atakujący (IP), stopniowani: `contact`, `suspicious`, `fast_enum`, `brute_force`, `spray`, `bait`, `confirmed` |

Serwer serwuje też sam dashboard z katalogu `dashboard/`.

### Alarmy e-mail

Gdy adres wejdzie na poziom `fast_enum` (skaner), `brute_force`, `spray` (wiele kont), `bait` (próba na konto-przynętę albo odczyt okruszka) lub `confirmed` (każde udane logowanie poza kontem admina),
serwer wysyła mail od razu; dalsze zdarzenia z tego adresu idą w jednym mailu po `alert.cooldown_minutes` (10 min), a wyższy poziom znów od razu.
Osobny mail przychodzi, gdy agent milczy dłużej niż `alert.agent_silence_minutes` (5 min) i gdy wróci. Mail pokazuje, co adres robił (zliczone po typie, z kontami) i czy to nowy incydent (po 30 minutach ciszy z danego adresu jego kolejny atak znów jest oznaczony jako nowy poziom). Pojedyncze nieudane logowania
nie trafiają do maili (to głównie szum z Windowsów). Najwyżej 60 maili na godzinę, bez haseł w treści. Domyślnie wyłączone; w laboratorium poczta trafia do lokalnej skrzynki na hoście (`scripts/setup-mail-host.sh`,
`WDROZENIE-OD-ZERA.md` rozdz. 10a).

### Dashboard (`dashboard/app.js`)

Co 4 s pobiera `stats`, `agents`, `events` i `attackers`. Pokazuje karty agentów (ONLINE/OFFLINE), panel atakujących z oceną
(POTWIERDZONY, PRZYNĘTA, BRUTE FORCE, SKANER, PODEJRZANY), tabelę zdarzeń z filtrami i po kliknięciu pełny surowy JSON raportu.
Zdarzenia mają czytelne etykiety z typem i serwisem („SSH · nieudane logowanie", „SMB · odmowa dostępu"), a przy IP stoi znaczek oceny;
kliknięcie IP filtruje dziennik. Identyczne nieudane logowania (IP, login, hasło) zwijają się w jeden wiersz z licznikiem. Dostęp tylko przez tunel SSH.

---

## Przykład: ktoś podmienia plik `Faktury/FV_003.csv`

1. Samba zapisuje plik, a inotify daje `CLOSE_WRITE`.
2. Agent kopiuje plik, liczy SHA-256 i porównuje z zapisaną kopią.
3. Powstaje raport `share/modify` z diffem, starym i nowym hashem oraz metadanymi, który trafia do `pending/`.
4. Dopiero po zapisie raportu agent aktualizuje swoją kopię pliku.
5. Wątek wysyłający wysyła raport do serwera. Serwer deduplikuje go i dopisuje do `events.jsonl`.
6. Wiersz pojawia się na dashboardzie w ciągu kilku sekund.

Kto to zrobił, z samego raportu nie wynika. Trzeba to dopasować po czasie do raportów `tcp_connection_observed` i logowań.

## Znane luki

- Odczyt lub pobranie pliku ma problemy.
- API serwera nie ma uwierzytelniania; chroni je nasłuch na `127.0.0.1` i reguła `nft` (`install-loopback-guard.sh`), która wpuszcza
  na port tylko `root`, `sysmon` i admina. Ta sama reguła odcina `backup_srv` od ruchu wychodzącego (także DNS). Zostaje ryzyko: atakujący z rootem usunie regułę i przez `GET /api/events` odczyta
  dowody oraz wyśle fałszywe raporty przez `POST /events`, a sam nasłuch widać w `ss -tln`.
