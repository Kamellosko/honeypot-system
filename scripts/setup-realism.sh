#!/usr/bin/env bash
# Ukrywa procesy innych użytkowników (hidepid=2 na /proc): zwykły użytkownik (np. ktoś na koncie-przynęcie) nie zobaczy
# w ps / top sys-auditd ani Javy kolektora.
# Uruchom jako root, najlepiej przez SSH:
#   sudo ./scripts/setup-realism.sh
# Skrypt można uruchamiać wielokrotnie. Zmiana działa od razu; restart tylko sprawdza, że przetrwała (wpis w /etc/fstab).
#
# Nie robi (ręcznie, w hiperwizorze): MAC, DMI, rozmiar dysku i RAM, odłączenie NAT. Środowiska graficznego, swapu ani
# IPv6 też nie rusza.
#
# Wycofanie: usuń linię "proc /proc ..." z /etc/fstab i wykonaj  mount -o remount,hidepid=0 /proc
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Uruchom jako root:  sudo $0" >&2
  exit 1
fi

echo ">> hidepid=2 na /proc"
getent group proc >/dev/null || groupadd -r proc
PROC_GID=$(getent group proc | cut -d: -f3)
# logind musi widzieć wszystkie procesy, inaczej logowanie przestaje działać
install -d -m 0755 /etc/systemd/system/systemd-logind.service.d
printf '[Service]\nSupplementaryGroups=proc\n' > /etc/systemd/system/systemd-logind.service.d/hidepid.conf
sed -i '/^proc[[:space:]]\+\/proc[[:space:]]/d' /etc/fstab
echo "proc /proc proc defaults,hidepid=2,gid=$PROC_GID 0 0" >> /etc/fstab
mount -o "remount,hidepid=2,gid=$PROC_GID" /proc
systemctl daemon-reload
systemctl restart systemd-logind
echo "   /proc: $(findmnt -no OPTIONS /proc)"

echo
echo "Gotowe. Sprawdź jako zwykły użytkownik:  ps -e | wc -l  (kilka procesów, nie cały system)"
echo "Usługi:  systemctl is-active sysmon-collector sys-auditd smb"
