#!/usr/bin/env bash
# Żywy wabik (poziomy 1 i 3): wabik wygląda na używany. Instaluje na wabiku:
#   - /usr/local/sbin/fs-housekeeping (root, 0700): pliki w udziale Finanse zmieniają się w godzinach pracy
#     (nowe faktury, edycja budżetu z plikiem blokady ~$..., notatki, rozliczenie VAT na koniec miesiąca),
#   - timer co 15 minut uruchamiający ten skrypt oraz nocną kopię Finanse do /var/backups (7 ostatnich),
#   - pakiet sysstat (historia obciążenia dla `sar`).
# Opis i model aktywności: docs/ZYWY-WABIK.md. Domyślnie wyłączone w install-all.sh (opcja --lifesim).
#
#   sudo ./scripts/setup-lifesim.sh              # zainstaluj i włącz (można powtarzać)
#   ./scripts/setup-lifesim.sh --dry-run         # tylko wypisz, co zostanie zrobione (root niepotrzebny)
#   sudo ./scripts/setup-lifesim.sh --disable    # wyłącznik awaryjny: zmiany plików ustają (timer dalej chodzi)
#   sudo ./scripts/setup-lifesim.sh --enable     # zdejmij wyłącznik
#   sudo ./scripts/setup-lifesim.sh --remove     # usuń timery i skrypt (stan i kopie zostają)
#
# Dlaczego timery systemd, a nie cron: zadanie z crona działa w ograniczonej domenie SELinux i mogłoby nie mieć prawa
# pisać do udziałów Samby (etykieta samba_share_t); usługa systemd uruchamia plik z /usr/local/sbin tak jak agenta.
# Nazwy są neutralne, bo `systemctl list-timers` widzi każdy użytkownik.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
BIN=/usr/local/sbin/fs-housekeeping
STATE=/var/lib/fs-housekeeping
UNITS=/etc/systemd/system
MODE=install
case "${1:-}" in
  "") ;;
  --dry-run) MODE=dry ;;
  --disable) MODE=disable ;;
  --enable) MODE=enable ;;
  --remove) MODE=remove ;;
  *) echo "Użycie: $0 [--dry-run | --disable | --enable | --remove]" >&2; exit 2 ;;
esac

if [ "$MODE" != dry ] && [ "$(id -u)" -ne 0 ]; then
  echo "Uruchom jako root:  sudo $0 ${1:-}" >&2
  exit 1
fi

run() { if [ "$MODE" = dry ]; then printf '+'; printf ' %q' "$@"; printf '\n'; else "$@"; fi; }

case "$MODE" in
  disable) install -d -m 0700 "$STATE"; touch "$STATE/disabled"; echo "Wyłączone: zmiany plików ustały (timery chodzą dalej, kopia też)."; exit 0 ;;
  enable) rm -f "$STATE/disabled"; echo "Włączone ponownie."; exit 0 ;;
  remove)
    systemctl disable --now fs-housekeeping.timer fs-housekeeping-backup.timer 2>/dev/null || true
    rm -f "$UNITS"/fs-housekeeping.service "$UNITS"/fs-housekeeping.timer "$UNITS"/fs-housekeeping-backup.service \
          "$UNITS"/fs-housekeeping-backup.timer "$BIN"
    systemctl daemon-reload
    echo "Usunięto timery i skrypt. Stan ($STATE), kopie (/var/backups) i pakiet sysstat zostają."
    exit 0 ;;
esac

# --- wymagania
command -v python3 >/dev/null || { echo "Brak python3 (dnf install -y python3)" >&2; exit 1; }
if [ "$MODE" != dry ]; then
  getent group finanse >/dev/null || { echo "Brak grupy finanse: najpierw wabik (samba_structure/setup-honeypot.sh)" >&2; exit 1; }
  [ -d /srv/samba/Finanse ] || { echo "Brak /srv/samba/Finanse: najpierw wabik (samba_structure/setup-honeypot.sh)" >&2; exit 1; }
fi

echo ">> Skrypt $BIN"
run install -d -m 0700 -o root -g root "$STATE"
run install -m 0700 -o root -g root "$REPO/scripts/lifesim.py" "$BIN"

echo ">> Timery systemd (co 15 minut oraz kopia o 02:10)"
unit() {   # nazwa, treść ze stdin
  if [ "$MODE" = dry ]; then echo "+ zapis $UNITS/$1:"; sed 's/^/    /'; else cat > "$UNITS/$1"; chmod 644 "$UNITS/$1"; fi
}
unit fs-housekeeping.service <<EOF
[Unit]
Description=Share housekeeping

[Service]
Type=oneshot
ExecStart=$BIN run --window 15
TimeoutStartSec=20min
EOF
unit fs-housekeeping.timer <<EOF
[Unit]
Description=Share housekeeping

[Timer]
OnCalendar=*:0/15
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF
unit fs-housekeeping-backup.service <<EOF
[Unit]
Description=Share backup

[Service]
Type=oneshot
ExecStart=$BIN backup --jitter 600
EOF
unit fs-housekeeping-backup.timer <<EOF
[Unit]
Description=Share backup

[Timer]
OnCalendar=*-*-* 02:10:00
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF

echo ">> sysstat (historia obciążenia dla sar)"
if [ "$MODE" = dry ]; then
  echo "+ dnf install -y sysstat; systemctl enable --now sysstat"
elif rpm -q sysstat >/dev/null 2>&1 || dnf install -y sysstat; then
  systemctl enable --now sysstat || echo "UWAGA: nie udało się włączyć sysstat (sar nie będzie zbierał historii)" >&2
else
  echo "UWAGA: nie zainstalowano sysstat (brak internetu?); reszta działa, tylko sar nie ma historii" >&2
fi

run systemctl daemon-reload
run systemctl enable --now fs-housekeeping.timer fs-housekeeping-backup.timer

if [ "$MODE" != dry ]; then
  echo
  echo "Gotowe. Podgląd planu dnia (nic nie zmienia):  sudo $BIN plan"
  echo "Pierwsze zmiany plików pojawią się o zaplanowanych godzinach (pon-pt 7:30-17:30; zdarzenia w dashboardzie jako zmiany plików)."
  echo "Wyłącznik awaryjny:  sudo $0 --disable    Wycofanie:  sudo $0 --remove"
fi
