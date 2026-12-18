# API serwera

Transport: **HTTPS** (TLS 1.2+), treść JSON. Serwer nasłuchuje
na `127.0.0.1:8443`; z zewnątrz tylko przez tunel SSH. Agent wysyła **wszystkie** raporty na
`POST /events` (ten sam odbiornik także jako `POST /api/events`), endpointy `GET /api/...` służą dashboardowi.
**Odczyt nie ma uwierzytelniania** (ochrona: bind na loopbacku, strażnik nft i uprawnienia plików).
**Zapis (`POST`) wymaga sekretu**, gdy w konfiguracji jest `server.ingest_token_file=<plik>`: agent wysyła nagłówek
`Authorization: Bearer <sekret>` (opcja `--token-file` agenta), a bez niego serwer odpowiada `401` i nie czyta ciała.
Sekret (min. 16 znaków, jedna linia, `root:sysmon 0640`) tworzy `install-server-service.sh`, a `install-agent-service.sh`
dopisuje do agenta `--token-file`. Bez ustawienia `server.ingest_token_file` zapis jest otwarty jak dawniej. Kolejność
przy ręcznej zmianie: najpierw agent z `--token-file`, potem serwer z sekretem (odrzucony raport `4xx` agent odkłada
jako `.rejected`).

Agent weryfikuje łańcuch TLS i adres w SAN certyfikatu (nie da się tego wyłączyć). Certyfikat
tworzy `server/scripts/gen-certs.sh` (SAN domyślnie `IP:127.0.0.1`), a CA musi być w magazynie
zaufania systemu (`/etc/pki/ca-trust/source/anchors/sysmon-ca.crt`).

## 1. Zgłoszenie raportu (agent → serwer)

```
POST /events        Content-Type: application/json        (do 64 MB)
```

Wspólna koperta:

| Pole | Typ | Opis |
|------|-----|------|
| `schema_version` | int | zawsze `2`; inna wartość to `400` |
| `report_id` | string | 64 znaki hex (lowercase), unikalny; transmisja bywa ponawiana |
| `agent_id` | string | `[A-Za-z0-9._-]`, 1–64 znaków |
| `observed_at` | string | czas zdarzenia UTC, `YYYY-MM-DDTHH:MM:SSZ` |
| `source` | string | `share` \| `log` \| `network` \| `system` \| `monitor` \| `source` |
| `operation` | string | `[a-z0-9_]`, 1–64 znaków, np. `create_delete`, `append`, `tcp_connection_observed`, `observation_gap`, `heartbeat` |
| `path` | string \| null | ścieżka; `null` + `path_base64` gdy nazwa nie jest poprawnym UTF-8 |
| `analysis` | object | `{ "classification": ..., "actor": null }` |
| `complete` | bool | czy raport jest kompletny |
| `error` | string \| null | przyczyna niekompletności |
| `agent_version` | string | tylko v2: wersja agenta (plik `VERSION`) |
| `event` | object | tylko v2: ustandaryzowany opis zdarzenia, patrz niżej |

Blok `event` (v2; schemat: [`docs/schema/event-v2.schema.json`](../../docs/schema/event-v2.schema.json), pola zbliżone do ECS):

| Pole | Opis |
|------|------|
| `category`, `type` | `[A-Za-z0-9_.-]{1,64}`, np. `authentication` / `authentication_failure` |
| `severity` | `info` \| `low` \| `medium` \| `high` |
| `outcome` | `success` \| `failure` \| `unknown` |
| `service`, `action` | string lub `null` |
| `src`, `dst` | `{ip, port, mac}`; `mac` jest zawsze `null` (etap 1) |
| `user` | `null` albo `{ "name": ... }` |
| `credential` | `null` albo `{ "password": tekst\|null, "password_base64": tekst }` (0.3.0, tylko `auth.attempt`; hasło nie-UTF-8 idzie w `password_base64`, `password` jest wtedy `null`; limit 1024 znaków) |
| `detail` | `null` albo `{ "ports": int>=1, "scan": nazwa, "window_seconds": int>=1 }` (0.3.0, tylko `net.scan`) |

**Typy dodane w 0.3.0 (etap 2).** `auth.attempt` (`authentication`, `medium`, `failure`, `service: ssh`): próbowane hasło SSH
z hooka PAM; zawsze towarzyszy mu zwykłe `auth.failure` z logu `sshd` (dwa niezależne źródła, serwer nie liczy prób
podwójnie). `net.scan` (`network`, `medium`, `unknown`, `src.ip` ustawione, `dst.port` `null`): agent zgłasza skan, gdy jedno
źródło dotknie co najmniej 10 różnych zamkniętych portów w 10 s (rodzaj w `detail.scan`: `syn`, `null`, `xmas`, `fin`, `other`, `udp`) albo
5 różnych portów w godzinie (`window_seconds: 3600`, powolny skan).
Serwer oznacza takie źródło w `/api/attackers` jako `fast_enum` (flaga trwała, nie okienkowa).
Ciche sygnały rekonesansu: `net.nbns_query` (`low`) i `net.ping` (`info`), najwyżej jeden raport na źródło na godzinę, oraz
`auth.anonymous` (`medium`, `success`, `service: smb`). `detail` jest w nich `null`.
**Hasła są zapisywane jawnie** (`credential.password`, a także w surowej treści logu); zabezpiecz magazyn tak jak raporty z treścią plików.

Blok `event` jest obowiązkowy; serwer go waliduje (brak lub zły blok → `400`) i liczy zdarzenia po `event.type`
(`by_event_type` w `/api/stats`). `analysis.classification` agent nadal wysyła; serwer pokazuje ją tylko w `last_classification` agenta.

Pola zależne od typu: `metadata`, `content_changes`, `evidence[]`, `connection{}`,
`previous_path`, `content` / `content_base64`, `network_context`. Przykłady: `examples/report-*.json`.
Źródłem prawdy o schemacie jest kod agenta (`agent/src/snapshot.c`, `network.c`, `heartbeat.c`).

**Odpowiedzi**

| Kod | Treść | Znaczenie dla agenta |
|-----|-------|----------------------|
| `201` | `{"event_id": N, "report_id": "..."}` | zapisany (na dysku, `fsync`) — agent kasuje z kolejki |
| `200` | `{"report_id": "...", "duplicate": true}` | ten `report_id` już był — agent kasuje |
| `200` | `{"report_id": "...", "ignored": true}` | własne połączenie agenta z serwerem na loopbacku (zapobiega pętli zwrotnej); nie zapisano — agent kasuje |
| `200` | `{"report_id": "...", "ignored": true}` | heartbeat (`system.heartbeat`): nie zapisano, agent jest tylko oznaczony jako żywy — agent kasuje |
| `400` | błąd | zły JSON albo zła koperta (`schema_version`, `report_id`, `agent_id`, `source`, `operation`, `analysis.classification` `[A-Za-z0-9_.-]`, 1–64 znaki) albo więcej niż 1000 różnych `agent_id` — agent **przenosi raport do `*.rejected`** i wysyła następne |
| `413` | błąd | raport > 64 MB — jak wyżej |
| `5xx` | błąd | chwilowy problem — agent ponawia ten sam raport |

Serwer odpowiada 2xx dopiero po zapisie. Przy błędzie zapisu (np. brak miejsca) odpowiada 500 i **nie**
zapamiętuje `report_id`, więc ponowna wysyłka zostanie zapisana. Serwer dokleja `event_id` i `received_at`
(czas serwera; używany też do oceny, czy agent jest `online`).

## 2. Lista agentów (serwer → dashboard)

```
GET /api/agents
```

Agenci wykrywani są dynamicznie z raportów. `status` to `online`, gdy ostatni raport dotarł w ciągu 90 s,
inaczej `offline`. Pola: `agent_id`, `status`, `last_seen`, `first_seen`, `total_reports`,
`last_source`, `last_operation`, `last_classification`.

## 3. Dziennik zdarzeń (serwer → dashboard)

```
GET /api/events?agent_id=&source=&limit=
```

Najnowsze pierwsze; `limit` ≥ 1, domyślnie 100, maksymalnie 1000 (większa wartość jest obcinana do 1000).
Każdy element to pełny raport z `event_id` i `received_at`. Serwer czyta plik zdarzeń od końca i
zatrzymuje się po `limit` pasujących raportach albo po przejrzeniu 20 000 najnowszych, więc koszt nie zależy od rozmiaru
całego pliku. Filtr `agent_id` / `source` szuka więc tylko wśród tych 20 000 najnowszych raportów. Gdy wyszukiwanie
przerwano na tym limicie, odpowiedź ma nagłówek `X-Scan-Truncated: 20000`, a dashboard pisze przy liczniku, że starsze
raporty mogą pasować; pusta lista bez tego nagłówka naprawdę znaczy „brak”.

## 4. Statystyki (serwer → dashboard)

```
GET /api/stats
```

Pola: `total_events`, `total_agents`, `online_agents`, `by_source`, `by_operation`, `by_event_type`, `by_event_kind`
(klucz `typ/serwis`, np. `auth.failure/ssh`), `unknown_event_types`. W licznikach jest najwyżej 200 różnych kluczy, dalsze nowe
wartości liczą się pod `other`.

## 5. Wykryci atakujący (serwer → dashboard)

```
GET /api/attackers
```

Zdalne IP z połączeń TCP i nieudanych logowań, stopniowane po zachowaniu: `contact` → `suspicious` →
`fast_enum` (≥ 3 różne porty z jednego IP w 60 s) → `brute_force` (≥ 5 nieudanych logowań w 10 min) →
`spray` (≥ 4 różne konta w 60 min) → `bait` (użycie przynęty) →
`confirmed` (udane logowanie na konto spoza `detection.trusted.accounts`). Loopback jest pomijany.
Pola: `ip`, `mac`, `threat`, `first_seen`, `last_seen`, `connections`, `auth_failures`, `events`,
`failures_10m`, `events_1m`, `distinct_ports`, `confirmed`, `breadcrumb_read`, `last_operation`, `last_brute_force`
(czas ostatniego przekroczenia progu brute force albo `null`; zostaje po wygaśnięciu okna 10 min i obok wyższych poziomów), `probed`, `invalid_users`, `decoy_attempt`, `accounts_1h` (różne konta w 60 min), `nbns_query`,
`anonymous_session`, `stages` (pierwszy czas każdego osiągniętego etapu: `contact`, `recon`, `login`, `bait`, `takeover`).
Szczegóły i progi: [`attacker-detection.md`](attacker-detection.md).

## 6. Wersja (GET /api/version)

`{"server_version": "...", "schema_versions": [2]}`: wersja serwera i wersje schematu, które przyjmuje.

## Uwagi

- Pliki zdarzeń: `/var/lib/sysmon/events.jsonl` (`0600`). Zawierają treść plików i logów.
- **MAC przechodzi tylko w obrębie jednej sieci L2.** Dla napastnika zza routera `peer.mac` bywa `null`
  z `mac_status` wyjaśniającym powód.
- Deduplikacja po `report_id` jest po stronie serwera; agent może słać duplikaty.
