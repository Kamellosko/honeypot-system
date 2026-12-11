# Żywy wabik: symulacja użycia serwera (poziomy 1 i 3)

Serwer plików, na którym nic się nie dzieje, jest podejrzany. Ten dokument opisuje, jak wabik zyskuje ślady używania bez
drugiej maszyny: **poziom 1** (pliki w udziale zmieniają się w godzinach pracy) i **poziom 3** (zadania w tle). Poziom 2
(druga maszyna z prawdziwymi sesjami SMB) jest odłożony, ale projekt go nie utrudnia. Cel projektu to nadal samo wykrycie,
więc najważniejsze jest, żeby symulacja nie psuła wykrywania i nie zalewała systemu szumem.

## Co powstało

| Element | Rola |
|---|---|
| `scripts/lifesim.py` → `/usr/local/sbin/fs-housekeeping` (root, 0700) | generator planu dnia, wykonawca, nocna kopia |
| `scripts/setup-lifesim.sh` | instalacja: skrypt, timery systemd, sysstat; `--disable/--enable/--remove/--dry-run` |
| `fs-housekeeping.timer` (co 15 min), `fs-housekeeping-backup.timer` (02:10) | uruchamianie |
| `install-all.sh --lifesim`, `doctor.sh`, `scripts/tests/lifesim_test.sh` | integracja i testy |

## Model aktywności (poziom 1)

- **Aktywny folder zamiast całego serwera.** Prawdziwy serwer ma ok. 90% danych zimnych. Zmieniają się tylko: `Finanse/Faktury/<rok>`,
  `Rozliczenia_VAT/<rok>`, `Zestawienia`, `Budzet`, `do_sprawdzenia`. Archiwum (z przynętą), Wspolny, Zarzad i Umowy **nigdy** nie są
  ruszane; zapis poza tą listą kończy się błędem (`fin_path`), także przez dowiązanie symboliczne.
- **Plan dnia to czysta funkcja daty** (`plan_day`, ziarno z daty), niezależna od systemu plików. Ten sam plan może kiedyś wykonywać druga
  maszyna przez `smbclient` (poziom 2); wtedy lokalne zapisy się wyłącza.
- **Kiedy:** pon–pt 7:30–17:30 (szczyt 8–12, dołek 12–13), akcje w krótkich seriach; sobota rzadko (ok. 15% sobót, 1–3 akcje),
  niedziele i stałe święta praktycznie wcale; więcej pracy w końcówce miesiąca. Ruchomych świąt (Wielkanoc) nie znamy.
- **Ile:** 6–16 akcji na dzień roboczy bazowo (po korektach średnio ok. 11,5, maks. ok. 23 w roku 2026).
- **Co:** nowa faktura z ciągłą numeracją (`FV_<rok>_NNN.csv` w formacie jak zasiane), edycja zestawienia kosztów i budżetu na przyszły
  rok (od września), plik blokady `~$nazwa` na czas edycji (znika po 4–40 min), krótkie notatki w `do_sprawdzenia` (stare znikają),
  zmiana wersji pliku budżetu (`_v2`), raz w miesiącu rozliczenie VAT (przedostatni dzień roboczy).
- **Kto:** konta z grupy `finanse` (odkrywane z systemu, bo `honeypot.conf` po instalacji usuwamy), bez `administrator`. Zmiany robione jako
  konto persony (`seteuid`), więc właściciel nowych plików jest zgodny z życiem, a nie ma dodatkowych zdarzeń `chown`. Tryb 0660, katalogi
  dziedziczą grupę po `setgid`.
- **Czas nie jest fałszowany:** każda operacja dzieje się naprawdę o swojej porze (sekunda losowa), więc `mtime` i `ctime` są zgodne, nie
  ma plików „z przyszłości", a godziny nie układają się w kwadranse (wykonawca czeka do dokładnej godziny akcji).
- **Przerwa w pracy maszyny:** akcje starsze niż 30 minut są pomijane, nie nadrabiane (zryw po starcie zdradziłby symulację). Blokady plików
  są zawsze zdejmowane.

## Zadania w tle (poziom 3)

- **Nocna kopia** `Finanse` do `/var/backups/finanse-RRRRMMDD.tar.gz` (0600, 7 ostatnich), o 02:10 z losowym opóźnieniem do 10 min.
  `/var/backups` leży poza obserwowanymi udziałami, a odczyt plików nie wywołuje zdarzeń agenta. W logu tylko liczby, **bez nazw plików**
  (nazwa przynęty w logu zostałaby uznana za jej odczyt).
- **sysstat** (`sar`): historia obciążenia. Uczciwie: przy kilku KB danych kopia trwa ułamek sekundy i w `sar` jej nie widać; wartością jest
  istnienie niepłaskiej historii systemowej, a nie „garb" o 02:10.

## Szum w naszym systemie

Agent obserwuje **wszystkie cztery udziały** rekurencyjnie (zdarzenia zapisu, utworzenia, usunięcia, przeniesienia i zmiany atrybutów) i nie potrafi
odróżnić zmiany z crona od zmiany atakującego. Ignorowanie po właścicielu pliku odpada: atakujący na koncie persony przez Sambę ma tego samego
właściciela. Ignorowanie ścieżki lub okna czasowego dałoby martwą strefę dla zmian atakującego. Dlatego **szum jest zaakceptowany i ograniczony
skalą**: symulacja 28 dni dała ok. 12 akcji dziennie i ok. 160 nowych plików (łącznie kilkanaście KB). Każda akcja to 1–3 zdarzenia agenta;
rzeczywistej liczby zdarzeń nie mierzyliśmy, bo wymaga to agenta na Almie.

Tego, co symulacja nie powoduje: nie dotyka kont ani plików przynęty (żadnego `bait`/`confirmed`), nie loguje się przez SSH ani Sambę, nie robi
nieudanych logowań (brak `brute_force`), nie tworzy połączeń na portach 22/139/445 (brak wpisów w tabeli atakujących), a linie `logger`
(tylko liczby) są odfiltrowywane przez filtr logów agenta.

## Wynik krytyki pierwotnego planu (sprawdzone w kodzie)

1. **Cron zastąpiono timerami systemd.** Zadanie z crona działa w ograniczonej domenie SELinux i mogłoby nie mieć prawa pisać do udziałów
   (`samba_share_t`); usługa z `/usr/local/sbin` działa jak sam agent. (Niezweryfikowane na Almie.)
2. **Zasiane dane kończą się na 2024**, a maszyna ma rok 2026. Symulacja zakłada katalogi bieżącego roku, ale luka lat (2025) pozostaje.
   Można ją łatwo uzupełnić w `setup-honeypot.sh`, jeśli ma to znaczenie.
3. **Zasiane pliki należą do `root:finanse`**, nowe do person: różnica odpowiada rzeczywistości (nowe pliki tworzy użytkownik przez Sambę).
4. **Zmiany lokalne nie mają odpowiednika w logach Samby, `wtmp` ani w logach uwierzytelniania.** Tego nie da się załatwić na poziomie 1:
   ktoś z rootem, kto porówna daty plików z logami sesji, zobaczy rozbieżność. Rozwiązuje to dopiero poziom 2.
5. **Przywrócenie snapshotu maszyny** cofa zegar; pliki zmienione „w przyszłości" względem zegara mogą się wtedy pojawić. Dla `sar` i plików
   zalecamy zapisywanie stanu maszyny zamiast przywracania snapshotu (wskazówka z instrukcji wdrożenia).
6. **Wąski dzień roboczy bez rozrzutu** zdradza skrypt: stąd losowe sekundy, serie, dołek w lunch, weekendy i święta, nierówne dni.

## Droga do poziomu 2

Generator planu jest oddzielony od wykonawcy. Druga maszyna mogłaby wywoływać `fs-housekeeping plan` i wykonywać akcje prawdziwymi sesjami
SMB na kontach person; wtedy lokalne zapisy wyłączamy (`setup-lifesim.sh --disable`), a ślady w logach, `wtmp` i `ss` stają się prawdziwe.
Wymagałoby to też listy „znanych adresów" w dashboardzie i wyciszenia maili dla stacji symulującej (roadmapa).

## Ograniczenia i status

- **Nie uruchomione na prawdziwej Almie.** Testy (`sh scripts/tests/lifesim_test.sh`) działają na sztucznym zegarze i katalogu tymczasowym,
  bez roota. Kod napisany bez składni nowszej niż Python 3.9, ale testowany lokalnie na 3.12.
- Nie sprawdzono: działanie `seteuid`/grup na Almie, zachowanie SELinux, rzeczywistą liczbę zdarzeń agenta, wzrost katalogu stanu agenta
  przy kilkuset nowych plikach.
- Pierwsze uruchomienie: `sudo fs-housekeeping plan` (podgląd), `setup-lifesim.sh`, po dniu `doctor.sh` i przegląd dashboardu.
  Wyłącznik awaryjny: `setup-lifesim.sh --disable`.
