#!/usr/bin/env bash
# Ruch w sieci, po którym wabik wygląda na używany: co kilka-kilkanaście minut pyta rozgłoszeniem NetBIOS o serwer bazy
# (HP_FAKE_DB_HOST z honeypot.conf, ten sam host co w .bash_history przynęty). Widzi to każdy w tej samej podsieci.
# Wywoływany przez setup-honeypot.sh. Sama zmiana nazwy bez ponownej konfiguracji wabika:
#   sudo HP_FAKE_DB_HOST=DB-FIN01 ./scripts/setup-lan-chatter.sh
# Wyłączenie:
#   sudo HP_LAN_CHATTER=no ./scripts/setup-lan-chatter.sh
#
# Nazwa nie może należeć do prawdziwej maszyny w sieci. Najwyżej 15 znaków: litery, cyfry, myślnik (NetBIOS).
# HP_CHATTER_RENDER=1 tylko wypisuje jednostki systemd.
set -euo pipefail

UNIT=/etc/systemd/system/db-check

if [ "${HP_LAN_CHATTER:-yes}" != yes ] && [ "${HP_CHATTER_RENDER:-}" != 1 ]; then
  [ "$(id -u)" -eq 0 ] || { echo "Uruchom jako root:  sudo $0" >&2; exit 1; }
  systemctl disable --now db-check.timer >/dev/null 2>&1 || true
  rm -f "$UNIT.service" "$UNIT.timer"
  systemctl daemon-reload
  echo "   ruch w sieci: wyłączony"
  exit 0
fi

NAME="${HP_FAKE_DB_HOST:-}"
if ! [[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,14}$ ]]; then
  echo "HP_FAKE_DB_HOST='$NAME': potrzebna nazwa do 15 znaków (litery, cyfry, myślnik)" >&2
  exit 1
fi
NAME="${NAME^^}"

# nmblookup kończy się kodem 1, gdy nikt nie odpowie, a to tutaj normalny wynik.
service() {
  cat <<UNIT_END
[Unit]
Description=Database server availability check
After=network-online.target nmb.service

[Service]
Type=oneshot
ExecStart=/usr/bin/nmblookup $NAME
SuccessExitStatus=1
DynamicUser=yes
StandardOutput=null
StandardError=null
UNIT_END
}

# Dni robocze 8-15: co 12 min plus losowo 0-8 min, czyli odstępy 4-20 min. Poza tym co 2 godziny.
timer() {
  cat <<'UNIT_END'
[Unit]
Description=Database server availability check

[Timer]
OnCalendar=Mon..Fri *-*-* 08..14:00/12:00
OnCalendar=*-*-* 00/2:30:00
RandomizedDelaySec=8min
AccuracySec=1s

[Install]
WantedBy=timers.target
UNIT_END
}

if [ "${HP_CHATTER_RENDER:-}" = 1 ]; then service; timer; exit 0; fi

[ "$(id -u)" -eq 0 ] || { echo "Uruchom jako root:  sudo $0" >&2; exit 1; }
[ -x /usr/bin/nmblookup ] || dnf install -y samba-client \
  || { echo "brak nmblookup (pakiet samba-client)" >&2; exit 1; }
service > "$UNIT.service"
timer > "$UNIT.timer"
chmod 0644 "$UNIT.service" "$UNIT.timer"
systemctl daemon-reload
systemctl enable db-check.timer >/dev/null 2>&1
systemctl restart db-check.timer
echo "   ruch w sieci: zapytania o $NAME, podgląd: systemctl list-timers db-check.timer"
