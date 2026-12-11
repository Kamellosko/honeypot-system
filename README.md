# Honeypot: fałszywy serwer plików z monitoringiem

Maszyna AlmaLinux udaje zwykły serwer plików małej firmy (Samba). Agent `sys-auditd` (C) obserwuje udziały,
logi i połączenia TCP, a raporty wysyła przez HTTPS do kolektora (Java), który zapisuje je i pokazuje na dashboardzie.
System niczego nie blokuje, tylko zbiera dowody.

## Gdzie co jest

| Ścieżka | Zawartość |
|---|---|
| [`docs/DOKUMENTACJA-TECHNICZNA.md`](docs/DOKUMENTACJA-TECHNICZNA.md) | **pełna dokumentacja techniczna** (architektura, agent, protokół, serwer, dashboard, wabik, bezpieczeństwo, testy, limity) z fragmentami kodu |
| [`docs/WDROZENIE-OD-ZERA.md`](docs/WDROZENIE-OD-ZERA.md) | **pełna instrukcja wdrożenia na nowej maszynie** (wariant „Dział Finansów": klucz SSH, serwer, persona, agent, testy, sprzątanie, usunięcie konta tymczasowego) |
| [`docs/ROADMAPA.md`](docs/ROADMAPA.md) | co zrobione, w toku i potencjalnie do zrobienia |
| [`docs/PRZEGLAD.md`](docs/PRZEGLAD.md) | jak to działa, w skrócie |
| [`agent/`](agent/README.md) | agent w C (źródła, testy, usługa systemd) |
| [`server/`](server/README.md) | serwer w Javie, API ([`server/docs/api.md`](server/docs/api.md)), wykrywanie atakujących ([`attacker-detection.md`](server/docs/attacker-detection.md)), certyfikaty |
| [`docs/schema/event-v2.schema.json`](docs/schema/event-v2.schema.json) | JSON Schema bloku `event` (schema v2); wersja projektu w pliku `VERSION`; od 0.3.0 także `auth.attempt` (hasła z prób SSH) i `net.scan` |
| `dashboard/` | statyczny dashboard serwowany przez serwer |
| `scripts/` | `install-all.sh` (cała instalacja jedną komendą), `doctor.sh` (diagnostyka tylko do odczytu), `setup-lifesim.sh` (opcjonalny „żywy wabik", [`docs/ZYWY-WABIK.md`](docs/ZYWY-WABIK.md)), instalatory usług, `setup-realism.sh` (`hidepid`), skrzynka na alarmy (`setup-mail-host.sh`), kopia logu |
| [`samba_structure/`](samba_structure/ustalenia-konfiguracja.md) | persona „Dział Finansów" (SSH + Samba z `full_audit`, okruszek `backup_srv`) |

## Szybki start

Jedna maszyna (Alma 9.8): `sudo ./scripts/install-all.sh` instaluje i aktualizuje wszystko (pyta o brakujące hasła w `samba_structure/honeypot.conf`, ustawienia alarmów bierze z `server/alert.properties`, wzór: `server/alert.properties.example`). Ręcznie: serwer, Samba, agent. Krok po kroku (skrzynka na maile, konfiguracja, `install-all.sh`, sprawdzenie `doctor.sh`): [`docs/WDROZENIE-OD-ZERA.md`](docs/WDROZENIE-OD-ZERA.md), rozdział 0a.
Dashboard otwierasz tunelem SSH: `ssh -L 8443:127.0.0.1:8443 <user>@<host>` i `https://127.0.0.1:8443/`.

Maszyna ma stać w izolowanej sieci. Każdy kontakt z portami 22, 139 i 445 jest dla agenta zdarzeniem.
