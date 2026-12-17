#!/bin/sh
# Test scripts/doctor.sh: systemctl, curl, firewall-cmd, findmnt i testparm podmienione stubami,
# ścieżki /etc/sysmon i /var/lib/sysmon przekierowane do katalogu tymczasowego.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/../doctor.sh"
TMP=$(mktemp -d /tmp/hp-doctor-test-XXXXXX)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/etc" "$TMP/data" "$TMP/anchors"
fail() { echo "FAIL: $1"; echo "$out"; exit 1; }

cat > "$TMP/bin/systemctl" <<'STUB'
#!/bin/sh
case "$2" in sys-auditd) echo failed; exit 3 ;; *) echo active ;; esac
STUB
cat > "$TMP/bin/curl" <<'STUB'
#!/bin/sh
for a in "$@"; do url=$a; done
case "$url" in
  */api/version) echo '{"server_version":"0.4.2","schema_versions":[1,2]}' ;;
  */api/agents) echo '[{"agent_id":"fs-test","status":"online","total_reports":5}]' ;;
  */api/events*) echo '[{"agent_version":"0.4.1","agent_id":"fs-test"}]' ;;
  *) exit 7 ;;
esac
STUB
cat > "$TMP/bin/firewall-cmd" <<'STUB'
#!/bin/sh
case "$1" in --get-log-denied) echo off ;; esac
STUB
printf '#!/bin/sh\necho rw,nosuid,nodev,noexec,relatime,hidepid=invisible\n' > "$TMP/bin/findmnt"
printf '#!/bin/sh\nprintf "[global]\\n\\tlog level = 1 auth:3 auth_audit:3\\n"\n' > "$TMP/bin/testparm"
chmod +x "$TMP/bin/"*

# SMTP na zamkniętym porcie lokalnym: sprawdzenie ma szybko dać FAIL, a hasło nie może wyciec.
cat > "$TMP/etc/collector.properties" <<'EOF'
data.dir=/var/lib/sysmon
alert.enabled=true
alert.smtp.host=127.0.0.1
alert.smtp.port=1
alert.smtp.user=mailer
alert.smtp.password=SekretneHaslo123
EOF
chmod 644 "$TMP/etc/collector.properties"
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -subj /CN=t -days 30 \
  -out "$TMP/anchors/sysmon-ca.crt" >/dev/null 2>&1

out=$(PATH="$TMP/bin:$PATH" HP_ETC_SYSMON="$TMP/etc" HP_DATA_DIR="$TMP/data" HP_CA_ANCHORS="$TMP/anchors" \
      HP_AGENT_ID=fs-test timeout 30 bash "$SCRIPT" 2>&1); rc=$?

has() { printf '%s\n' "$out" | grep -qF -- "$1" || fail "brak w wyjściu: $1"; }
has '[ OK ] usługa sysmon-collector: active'
has '[FAIL] usługa sys-auditd: failed'
has '[ OK ] kolektor HTTPS odpowiada (wersja serwera: 0.4.2)'
has '[ OK ] agent fs-test: online'
has '[WARN] wersje: serwer 0.4.2, agent 0.4.1'
has '[WARN] certyfikat CA wygasa za'
has '[FAIL] alarmy: SMTP 127.0.0.1:1 nieosiągalny'
has '[ OK ] Samba: log level zawiera auth_audit'
has '[FAIL] zapora: log-denied=off'
has '[ OK ] /proc: hidepid=2'
has "[FAIL] $TMP/etc/collector.properties czytelny dla wszystkich (644)"
printf '%s\n' "$out" | grep -q 'SekretneHaslo123' && fail "hasło SMTP w wyjściu"
printf '%s\n' "$out" | grep -q "$(printf '\033')" && fail "kolory mimo braku terminala"
[ "$rc" = 1 ] || fail "kod wyjścia $rc, oczekiwany 1 (są FAIL)"
n=$(printf '%s\n' "$out" | grep -c '^\[FAIL\]')
has "FAIL=$n"

# Samba 4.24: testparm -s nie wypisuje "log level"; wtedy decyduje smb.conf (OK z auth_audit, FAIL bez).
printf '#!/bin/sh\nprintf "[global]\\n\\tworkgroup = FIRMA\\n"\n' > "$TMP/bin/testparm"
run_samba() {
  PATH="$TMP/bin:$PATH" HP_ETC_SYSMON="$TMP/etc" HP_DATA_DIR="$TMP/data" HP_CA_ANCHORS="$TMP/anchors" \
    HP_SMB_CONF="$TMP/smb.conf" HP_AGENT_ID=fs-test timeout 30 bash "$SCRIPT" 2>&1 | grep 'Samba'
}
printf '[global]\n   log level = 1 auth:3 auth_audit:5\n' > "$TMP/smb.conf"
out=$(run_samba); has '[ OK ] Samba: log level zawiera auth_audit'
printf '[global]\n   log level = 1\n' > "$TMP/smb.conf"
out=$(run_samba); has '[FAIL] Samba: brak auth_audit'

echo "PASS doctor"
