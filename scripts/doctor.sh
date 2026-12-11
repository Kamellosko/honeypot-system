#!/usr/bin/env bash
# Diagnostyka honeypota (AlmaLinux): sprawdza usługi, kolektor, agenta, certyfikat, dysk,
# alarmy, Sambę, zaporę i sprzątanie po instalacji. Tylko CZYTA: niczego nie zmienia w systemie.
#
#   sudo ./scripts/doctor.sh        # pełna diagnoza (bez sudo część sprawdzeń da WARN)
#
# Kod wyjścia: 0 gdy brak [FAIL], 1 gdy jest choć jeden [FAIL].
# Ścieżki można nadpisać (testy): HP_ETC_SYSMON, HP_DATA_DIR, HP_CA_ANCHORS, HP_SMB_CONF,
# HP_AGENT_OVERRIDE, HP_URL (adres kolektora), HP_AGENT_ID (domyślnie z drop-inu systemd albo hostname -s),
# HP_LIFESIM_BIN, HP_LIFESIM_STATE, HP_BACKUPS_DIR (żywy wabik, sprawdzany tylko gdy zainstalowany).
set -u

REPO=$(cd "$(dirname "$0")/.." && pwd)
ETC=${HP_ETC_SYSMON:-/etc/sysmon}
DATA=${HP_DATA_DIR:-/var/lib/sysmon}
ANCHORS=${HP_CA_ANCHORS:-/etc/pki/ca-trust/source/anchors}
SMB_CONF=${HP_SMB_CONF:-/etc/samba/smb.conf}
OVERRIDE=${HP_AGENT_OVERRIDE:-/etc/systemd/system/sys-auditd.service.d/override.conf}
URL=${HP_URL:-https://127.0.0.1:8443}
LS_BIN=${HP_LIFESIM_BIN:-/usr/local/sbin/fs-housekeeping}
LS_STATE=${HP_LIFESIM_STATE:-/var/lib/fs-housekeeping}
BACKUPS=${HP_BACKUPS_DIR:-/var/backups}
PROPS="$ETC/collector.properties"
ROOT=0; [ "$(id -u)" = 0 ] && ROOT=1

if [ -t 1 ]; then G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' N=$'\e[0m'; else G='' Y='' R='' N=''; fi
NOK=0 NWARN=0 NFAIL=0
ok()   { NOK=$((NOK+1));     printf '%s[ OK ]%s %s\n' "$G" "$N" "$1"; }
warn() { NWARN=$((NWARN+1)); printf '%s[WARN]%s %s\n       -> %s\n' "$Y" "$N" "$1" "$2"; }
fail() { NFAIL=$((NFAIL+1)); printf '%s[FAIL]%s %s\n       -> %s\n' "$R" "$N" "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }
need_root() { warn "$1: brak uprawnień" "uruchom przez sudo: sudo $0"; }

# Wartość klucza z collector.properties (ostatnie wystąpienie, bez spacji na brzegach).
prop() { sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$PROPS" 2>/dev/null | tail -n1 | sed 's/[[:space:]]*$//'; }

# Pole z JSON-a na stdin: json_get <wyrażenie jq> <kod python na zmiennej d> [id agenta].
# ID trafia jako argument ($id w jq, sys.argv[1] w pythonie), nie jest wklejane w kod.
json_get() {
  if have jq; then jq -r --arg id "${3:-}" "$1" 2>/dev/null
  elif have python3; then python3 -c "import json,sys
d=json.load(sys.stdin)
$2" "${3:-}" 2>/dev/null
  else return 2; fi
}

# GET do kolektora: najpierw magazyn zaufania systemu, potem CA z repo.
api() {
  have curl || return 2
  curl -sf --max-time 5 "$URL$1" 2>/dev/null && return 0
  [ -f "$REPO/server/certs/ca.crt" ] && curl -sf --max-time 5 --cacert "$REPO/server/certs/ca.crt" "$URL$1" 2>/dev/null
}

check_services() {
  if ! have systemctl; then warn "usługi: brak systemctl" "pominięto"; return; fi
  local s st
  for s in sysmon-collector sys-auditd smb nmb sshd firewalld auditd; do
    st=$(systemctl is-active "$s" 2>/dev/null); st=${st:-unknown}
    if [ "$st" = active ]; then ok "usługa $s: active"
    else fail "usługa $s: $st" "sudo systemctl enable --now $s; przyczyna: sudo journalctl -u $s -n 50"; fi
  done
}

SERVER_VER=''
check_collector() {
  have curl || { warn "kolektor HTTPS: brak curl" "pominięto (dnf install curl)"; return; }
  local body; body=$(api /api/version) || {
    fail "kolektor HTTPS: brak odpowiedzi z $URL/api/version" "sprawdź: systemctl status sysmon-collector; zaufanie CA: sudo update-ca-trust"; return; }
  SERVER_VER=$(printf '%s' "$body" | json_get '.server_version' 'print(d["server_version"])')
  ok "kolektor HTTPS odpowiada (wersja serwera: ${SERVER_VER:-nieznana})"
}

AGENT_ID=${HP_AGENT_ID:-}
check_agent() {
  if [ -z "$AGENT_ID" ]; then
    AGENT_ID=$(sed -n 's/.*sys-auditd.*--id[[:space:]]\+\([^[:space:]]\+\).*/\1/p' "$OVERRIDE" 2>/dev/null | tail -n1)
    AGENT_ID=${AGENT_ID:-$(hostname -s 2>/dev/null)}
  fi
  have jq || have python3 || { warn "agent: brak jq i python3" "pominięto (dnf install jq)"; return; }
  local body st
  body=$(api /api/agents) || { fail "agent $AGENT_ID: /api/agents nie odpowiada" "najpierw napraw kolektor (wyżej)"; return; }
  st=$(printf '%s' "$body" | json_get '.[] | select(.agent_id == $id) | .status' \
      'print(next((a.get("status","") for a in d if a.get("agent_id")==sys.argv[1]), ""))' "$AGENT_ID")
  case "$st" in
    online) ok "agent $AGENT_ID: online" ;;
    '') fail "agent $AGENT_ID: nieznany kolektorowi" "sudo systemctl status sys-auditd; ID inne? ustaw HP_AGENT_ID=<id>" ;;
    *) fail "agent $AGENT_ID: $st" "sudo systemctl restart sys-auditd; sudo journalctl -u sys-auditd -n 50" ;;
  esac
}

check_versions() {
  local repo_ver agent_ver body
  repo_ver=$(cat "$REPO/VERSION" 2>/dev/null)
  body=$(api "/api/events?agent_id=$AGENT_ID&limit=1") || body=''
  agent_ver=$(printf '%s' "$body" | json_get '.[0].agent_version // empty' 'print(d[0].get("agent_version",""))')
  if [ -z "$SERVER_VER" ] || [ -z "$agent_ver" ]; then
    warn "wersje: nie da się ustalić (serwer: ${SERVER_VER:-?}, agent: ${agent_ver:-?}, repo: ${repo_ver:-?})" "pominięto; wymaga działającego kolektora i raportu od agenta"
  elif [ "$SERVER_VER" != "$agent_ver" ]; then
    warn "wersje: serwer $SERVER_VER, agent $agent_ver (repo: ${repo_ver:-?})" "przeinstaluj starszy element: sudo ./scripts/install-all.sh"
  else ok "wersje: serwer i agent $agent_ver (repo: ${repo_ver:-?})"; fi
}

check_ca() {
  have openssl || { warn "certyfikat CA: brak openssl" "pominięto"; return; }
  local f end left
  for f in "$ANCHORS/sysmon-ca.crt" "$ANCHORS/internal-ca.crt" ''; do [ -f "$f" ] && break; done
  [ -n "$f" ] || { fail "certyfikat CA: brak sysmon-ca.crt/internal-ca.crt w $ANCHORS" "sudo ./scripts/install-agent-service.sh (instaluje CA i update-ca-trust)"; return; }
  end=$(openssl x509 -enddate -noout -in "$f" 2>/dev/null | cut -d= -f2)
  [ -n "$end" ] || { fail "certyfikat CA: nie da się odczytać $f" "sprawdź plik; wygeneruj ponownie: server/scripts/gen-certs.sh"; return; }
  left=$(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 ))
  if [ "$left" -lt 0 ]; then fail "certyfikat CA wygasł ($end)" "wygeneruj nowe certyfikaty (server/scripts/gen-certs.sh) i przeinstaluj"
  elif [ "$left" -lt 90 ]; then warn "certyfikat CA wygasa za $left dni ($end)" "zaplanuj odnowienie: server/scripts/gen-certs.sh"
  else ok "certyfikat CA ważny jeszcze $left dni"; fi
}

check_disk() {
  [ -d "$DATA" ] || { fail "dysk: brak katalogu $DATA" "sudo ./scripts/install-server-service.sh"; return; }
  local used size
  used=$(df -P "$DATA" 2>/dev/null | awk 'NR==2 {sub("%","",$5); print $5}')
  if [ -z "$used" ]; then warn "dysk: df nie zadziałał dla $DATA" "sprawdź ręcznie: df -h $DATA"
  elif [ $((100 - used)) -lt 15 ]; then warn "dysk: wolne tylko $((100 - used))% w $DATA" "zwolnij miejsce; zarchiwizuj events.jsonl (scripts/sync-events.sh)"
  else ok "dysk: wolne $((100 - used))% w $DATA"; fi
  if [ -e "$DATA/events.jsonl" ]; then
    size=$(stat -c %s "$DATA/events.jsonl" 2>/dev/null) || { need_root "rozmiar events.jsonl"; return; }
    if [ "$size" -gt $((200 * 1024 * 1024)) ]; then warn "events.jsonl ma $((size / 1048576)) MB" "zarchiwizuj na inną maszynę (scripts/sync-events.sh)"
    else ok "events.jsonl: $((size / 1048576)) MB"; fi
  fi
}

check_alerts() {
  [ -e "$PROPS" ] || { fail "alarmy: brak $PROPS" "sudo ./scripts/install-server-service.sh"; return; }
  [ -r "$PROPS" ] || { need_root "alarmy e-mail ($PROPS)"; return; }
  # Czytamy tylko alert.enabled, alert.smtp.host i alert.smtp.port; hasła nie są nigdy odczytywane.
  if [ "$(prop 'alert\.enabled')" != true ]; then
    warn "alarmy e-mail wyłączone (brak alert.enabled=true)" "uzupełnij server/alert.properties i: sudo ./scripts/install-server-service.sh"; return
  fi
  local host port; host=$(prop 'alert\.smtp\.host'); port=$(prop 'alert\.smtp\.port'); port=${port:-25}
  [ -n "$host" ] || { fail "alarmy: brak alert.smtp.host" "dopisz alert.smtp.host w server/alert.properties i przeinstaluj"; return; }
  if timeout 3 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null; then ok "alarmy włączone, SMTP $host:$port osiągalny"
  else fail "alarmy: SMTP $host:$port nieosiągalny" "sprawdź serwer pocztowy (scripts/setup-mail-host.sh) i zaporę po drodze"; fi
}

check_samba() {
  local line=''
  if have testparm; then line=$(testparm -s 2>/dev/null | grep -i '^[[:space:]]*log level')
  elif [ -r "$SMB_CONF" ]; then line=$(grep -i '^[[:space:]]*log level' "$SMB_CONF")
  else warn "Samba log level: brak testparm i $SMB_CONF" "pominięto"; return; fi
  if printf '%s' "$line" | grep -q 'auth_audit'; then ok "Samba: log level zawiera auth_audit"
  else fail "Samba: brak auth_audit w log level (nieudane logowania nie będą zgłaszane)" "w [global] smb.conf: log level = 1 auth:3 auth_audit:3; potem: sudo systemctl restart smb"; fi
}

# firewall-cmd bez roota zwykle nie ma dostępu (polkit): wtedy WARN, nie FAIL.
fwcmd() { have firewall-cmd || return 2; firewall-cmd "$@" 2>/dev/null; }
check_firewall() {
  have firewall-cmd || { warn "zapora: brak firewall-cmd" "pominięto"; return; }
  local ld
  if ld=$(fwcmd --get-log-denied); then
    if [ "$ld" = all ]; then ok "zapora: log-denied=all"
    else fail "zapora: log-denied=$ld (skany nie będą wykrywane)" "sudo firewall-cmd --set-log-denied=all"; fi
  elif [ "$ROOT" = 0 ]; then need_root "zapora log-denied"
  else fail "zapora: firewall-cmd nie odpowiada" "sudo systemctl start firewalld"; fi
}

check_hidepid() {
  have findmnt || { warn "hidepid: brak findmnt" "pominięto"; return; }
  # Nowsze jądra pokazują hidepid=2 jako hidepid=invisible.
  if findmnt -no OPTIONS /proc 2>/dev/null | grep -Eq 'hidepid=(2|invisible)'; then ok "/proc: hidepid=2"
  else warn "/proc bez hidepid=2 (opcjonalne)" "sudo ./scripts/setup-realism.sh"; fi
}

# Żywy wabik (scripts/setup-lifesim.sh): sprawdzany tylko gdy zainstalowany.
check_lifesim() {
  [ -e "$LS_BIN" ] || return 0
  local t age newest
  for t in fs-housekeeping.timer fs-housekeeping-backup.timer; do
    if [ "$(systemctl is-active "$t" 2>/dev/null)" = active ]; then ok "żywy wabik: $t aktywny"
    else fail "żywy wabik: $t nieaktywny" "sudo ./scripts/setup-lifesim.sh"; fi
  done
  [ -e "$LS_STATE/disabled" ] && warn "żywy wabik: wyłączony wyłącznikiem awaryjnym (pliki się nie zmieniają)" "sudo ./scripts/setup-lifesim.sh --enable"
  if [ -r "$LS_STATE/last_run" ]; then
    age=$(( $(date +%s) - $(stat -c %Y "$LS_STATE/last_run") ))
    if [ "$age" -le 2700 ]; then ok "żywy wabik: ostatni przebieg $((age / 60)) min temu"
    else fail "żywy wabik: ostatni przebieg $((age / 60)) min temu (timer co 15 min)" "journalctl -u fs-housekeeping -n 30; sudo systemctl start fs-housekeeping.service"; fi
  elif [ "$ROOT" = 0 ]; then need_root "żywy wabik: stan"
  else warn "żywy wabik: brak jeszcze przebiegu" "poczekaj do pełnego kwadransa albo: sudo systemctl start fs-housekeeping.service"; fi
  newest=$(ls -t "$BACKUPS"/finanse-*.tar.gz 2>/dev/null | head -n1)
  if [ -n "$newest" ]; then
    age=$(( $(date +%s) - $(stat -c %Y "$newest") ))
    if [ "$age" -le 129600 ]; then ok "żywy wabik: najnowsza kopia sprzed $((age / 3600)) h"
    else warn "żywy wabik: najnowsza kopia sprzed $((age / 3600)) h (oczekiwana nocna)" "systemctl status fs-housekeeping-backup.timer"; fi
  else warn "żywy wabik: brak kopii w $BACKUPS" "pierwsza powstanie o 02:10; sprawdź: systemctl list-timers fs-housekeeping-backup.timer"; fi
  if [ "$(systemctl is-active sysstat 2>/dev/null)" = active ]; then ok "sysstat (sar) aktywny"
  else warn "sysstat nieaktywny (sar bez historii)" "sudo dnf install -y sysstat && sudo systemctl enable --now sysstat"; fi
}

check_cleanup() {
  local perm
  if perm=$(stat -c %a "$PROPS" 2>/dev/null); then
    if [ $((8#$perm & 4)) -ne 0 ]; then fail "$PROPS czytelny dla wszystkich ($perm)" "sudo chmod 640 $PROPS"
    else ok "$PROPS: uprawnienia $perm"; fi
  fi
  if id user >/dev/null 2>&1; then
    if id -nG user 2>/dev/null | grep -qw wheel; then warn "konto tymczasowe 'user' istnieje i ma sudo (grupa wheel)" "po instalacji: sudo userdel -r user (docs/WDROZENIE-OD-ZERA.md, krok 11)"
    else warn "konto tymczasowe 'user' nadal istnieje" "po instalacji: sudo userdel -r user"; fi
  else ok "konto tymczasowe 'user' usunięte"; fi
  if [ -e "$REPO/samba_structure/honeypot.conf" ]; then warn "$REPO/samba_structure/honeypot.conf istnieje (zawiera hasła)" "usuń po instalacji: shred -u $REPO/samba_structure/honeypot.conf"
  else ok "brak samba_structure/honeypot.conf w repo"; fi
}

[ "$ROOT" = 1 ] || echo "Uwaga: bez roota część sprawdzeń da WARN; pełny wynik: sudo $0"
for c in check_services check_collector check_agent check_versions check_ca check_disk \
         check_alerts check_samba check_firewall check_hidepid check_lifesim check_cleanup; do
  "$c" || true
done
echo
echo "Podsumowanie: OK=$NOK WARN=$NWARN FAIL=$NFAIL"
[ "$NFAIL" = 0 ]
