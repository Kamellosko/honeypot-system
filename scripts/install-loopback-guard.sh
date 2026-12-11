#!/usr/bin/env bash
# Port kolektora (127.0.0.1:8443) ma odpowiadac tylko tym, ktorzy go potrzebuja: root (agent), sysmon (usluga) i admin
# (tunel SSH do dashboardu laczy sie z uprawnieniami admina). Kazdy inny uzytkownik, np. atakujacy zalogowany na
# backup_srv, dostaje "connection refused", dokladnie jak przy zamknietym porcie. Bez zmian w agencie i serwerze.
# Samo istnienie nasluchu widac nadal w `ss -tln` (bez nazwy procesu dzieki hidepid=2); tego nie da sie ukryc.
#
# Regula nft w osobnej tabeli `inet sysmon_guard` (firewalld jej nie rusza), ladowana przy starcie przez
# sysmon-guard.service. Idempotentne. Cofniecie: sudo scripts/install-loopback-guard.sh --remove
#
# Zmienne (opcjonalne):
#   HP_ADMIN_USER   konto admina (domyslnie svc-admin)
#   HP_GUARD_PORT   port kolektora (domyslnie server.port z /etc/sysmon/collector.properties, inaczej 8443)
#   HP_GUARD_UIDS   lista uid zamiast sprawdzania kont, np. "0 995 1001" (do testow)
#   HP_GUARD_RENDER=1   tylko wypisz regule i wyjdz, nic nie instaluj
set -euo pipefail

ADMIN="${HP_ADMIN_USER:-svc-admin}"
PORT="${HP_GUARD_PORT:-}"
if [ -z "$PORT" ]; then
  PORT=$(sed -n 's/^server\.port=//p' /etc/sysmon/collector.properties 2>/dev/null | tail -n1 | tr -d '[:space:]' || true)
fi
PORT="${PORT:-8443}"
case "$PORT" in ''|*[!0-9]*) echo "Zly port kolektora: '$PORT'" >&2; exit 1 ;; esac

if [ "${1:-}" = "--remove" ]; then
  [ "$(id -u)" -eq 0 ] || { echo "Uruchom jako root:  sudo $0 --remove" >&2; exit 1; }
  systemctl disable --now sysmon-guard >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/sysmon-guard.service /etc/sysmon/loopback-guard.nft
  systemctl daemon-reload
  nft delete table inet sysmon_guard 2>/dev/null || true
  echo "Strażnik loopbacka usunięty."
  exit 0
fi

if [ -n "${HP_GUARD_UIDS:-}" ]; then
  read -r -a ids <<<"$HP_GUARD_UIDS"
else
  ids=(0)
  for u in sysmon "$ADMIN"; do
    id -u "$u" >/dev/null 2>&1 || { echo "Brak konta '$u' (strażnik instaluj po usłudze serwera i wabiku)." >&2; exit 1; }
    ids+=("$(id -u "$u")")
  done
fi
UIDS=$(IFS=,; echo "${ids[*]}" | sed 's/,/, /g')

RULES="table inet sysmon_guard
delete table inet sysmon_guard
table inet sysmon_guard {
  chain out {
    type filter hook output priority 0; policy accept;
    oifname \"lo\" tcp dport $PORT meta skuid != { $UIDS } reject with tcp reset
  }
}"

if [ "${HP_GUARD_RENDER:-}" = 1 ]; then
  printf '%s\n' "$RULES"
  exit 0
fi

[ "$(id -u)" -eq 0 ] || { echo "Uruchom jako root:  sudo $0" >&2; exit 1; }
NFT=$(command -v nft) || { echo "Brak nft (pakiet nftables)." >&2; exit 1; }
install -d -m 0755 /etc/sysmon
printf '%s\n' "$RULES" > /etc/sysmon/loopback-guard.nft
chmod 644 /etc/sysmon/loopback-guard.nft
"$NFT" -c -f /etc/sysmon/loopback-guard.nft   # skladnia przed zapisem jednostki
cat > /etc/systemd/system/sysmon-guard.service <<UNIT
[Unit]
Description=System monitor loopback access guard
Before=sysmon-collector.service sys-auditd.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$NFT -f /etc/sysmon/loopback-guard.nft
ExecStop=$NFT delete table inet sysmon_guard

[Install]
WantedBy=multi-user.target
UNIT
chmod 644 /etc/systemd/system/sysmon-guard.service
systemctl daemon-reload
systemctl enable sysmon-guard >/dev/null
systemctl restart sysmon-guard
echo "Strażnik loopbacka: port $PORT dostępny tylko dla uid $UIDS (reszta: connection refused)."
