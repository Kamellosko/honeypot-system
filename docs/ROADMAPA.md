# Roadmapa

Cel projektu: **wykryć** kontakt z wabikiem i powiadomić (mail, dashboard). System niczego nie blokuje, zbiera dowody.
Plik zastępuje usunięte w 0.4.2 plany i specyfikacje (`docs/superpowers/`), które można odczytać z historii gita (gałąź `v0.4.1`).

## Zrobione

| Co | Gdzie |
|---|---|
| Schemat zdarzeń v2, wersja projektu, tryb `--dev` | etap 1 |
| Hasła z prób SSH (hook PAM, domyślnie wyłączony i niezweryfikowany na Almie), wykrywanie skanów portów | etap 2 |
| Alarmy e-mail: od razu przy nowym incydencie, cooldown per adres, ponowne uzbrojenie po 30 min ciszy | etap 3 |
| Alarm o ciszy agenta (`alert.agent_silence_minutes`) | 0.4.3+ |
| Instalacja jedną komendą (`scripts/install-all.sh`) | etap 4 |
| `scripts/doctor.sh`: diagnostyka tylko do odczytu (usługi, kolektor, agent, certyfikat, poczta, Samba, zapora) | 0.4.3+ |
| Poprawka `src_ip` dla SSH (nazwa użytkownika nie podmienia adresu klienta) | 0.4.1 |
| Filtr linii logu w agencie (szum i duplikaty Samby nie dają raportów) | 0.4.3+ |
| Grupowanie identycznych nieudanych logowań w dashboardzie, `last_brute_force` | 0.4.1 |
| `setup-realism.sh` ogranicza się do `hidepid=2`, wywoływany z `install-all.sh` | 0.4.3+ |
| Blokada ruchu wychodzącego konta-przynęty (`nft`, tylko uid `backup_srv`, także DNS); reszta maszyny (DHCP, SMTP alarmów) bez zmian | 0.5.0 |
| Alarm `confirmed` na każde udane logowanie poza kontem admina (także persony) | 0.5.0 |
| Wymagania platformy sprawdzane przy instalacji (`check-platform.sh`: rodzina RHEL 9+, jądro ≥ 5.6) | 0.5.0 |

## Potencjalnie do zrobienia

Nic z tego nie jest zaplanowane. Rozważyć, gdy wabik ma pracować długo w prawdziwej sieci.

| Co | Po co | Uwagi |
|---|---|---|
| **Symulacja użycia serwera („żywy wabik")** | serwer, na którym nic się nie dzieje, jest podejrzany | Wersja robocza (poziomy 1 i 3: zmiany plików w `Finanse` w godzinach pracy, nocna kopia, `sysstat`; timery systemd, ok. 11 akcji dziennie) została zrobiona i **wycofana na życzenie**, nie testowana na Almie; jest w historii gałęzi (commit „Skrypty: install-all (hidepid, --lifesim)…"). Jej słabość: zmiany lokalne nie mają odpowiednika w logach Samby ani `wtmp`. Rozważany inny kierunek: ruch widoczny w sieci (rozgłoszenia NetBIOS, LLMNR, WS-Discovery, mDNS), bo ruch „do samego siebie" idzie przez pętlę zwrotną i z zewnątrz go nie widać |
| **Rotacja `events.jsonl`** | plik rośnie, przy floodzie może zapełnić dysk wabika, a wtedy padają agent i kolektor. Od `v0.4.4` codzienne czyszczenie usuwa heartbeaty, połączenia z pętli zwrotnej i adresy, które nie wyszły poza `contact`, ale nie ogranicza rozmiaru pliku | po rotacji trzeba przy starcie wczytać też ostatnie archiwum, bo tabela atakujących odtwarza się z pliku. Przed decyzją sprawdź rozmiar: `ls -lh /var/lib/sysmon/events.jsonl` |
| Komendy atakującego jako zdarzenia | `auditd` zapisuje każde `execve` konta-przynęty (klucz `hp_cmd`), agent je przepuszcza, ale nikt ich nie parsuje | w mailu nie pokazywać argumentów (mogą zawierać hasła) |
| Więcej przynęt | serwer zna jeden znacznik pliku-przynęty | lista znaczników, fałszywe dane dostępu do `db-fin01` |
| CI na GitHubie | wykrywanie takich błędów jak rozjazd `pom.xml` i `VERSION` przy PR-ach | `mvn test` plus budowa agenta |
| Wyciszenie maili dla znanego adresu | własne testy z hosta wyglądają jak atak | tylko maile, ocena zostaje (nie ignorować adresu całkiem: podszycie) |
| Licznik odrzuconych linii logu | filtr agenta gubi linie bez śladu | np. w heartbeacie |
| Dziennik pracy agenta (journald) | w produkcji agent kieruje stdout/stderr do `/dev/null` | agent czyta `messages`, więc własne wpisy trzeba pomijać, inaczej pętla raportów |
| Kolektor poza wabikiem | dowody i kolektor poza zasięgiem kogoś, kto przejmie wabika | wymaga certyfikatu z adresem hosta i zapory |

## Odrzucone

Autoupdate i podpisane wydania (Alma bez internetu), GeoIP (adresy prywatne), tarpit, rozsyłanie IoC, mTLS, wiele czujników
(pierwotna koncepcja 12-tygodniowa; projekt poszedł w jednego wabika z personą).
