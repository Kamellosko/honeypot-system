#!/usr/bin/env bash
# Instaluje serwer+dashboard (na TEJ SAMEJ maszynie co agent, nasłuch tylko 127.0.0.1) jako usługę systemd na maszynie S (AlmaLinux 9.8),
# tak żeby startował automatycznie po boocie i restartował się po awarii.
# Zob. docs/WDROZENIE-OD-ZERA.md.
#
# Wymagania (zrób PRZED uruchomieniem, w katalogu server/):
#   - zbudowany jar:   target/honeypot-server.jar     (mvn -DskipTests package)
#   - certy:           certs/server-keystore.p12 i certs/ca.crt  (./scripts/gen-certs.sh IP:<S>)
#
# Uruchom jako root z katalogu repo:
#   sudo ./scripts/install-server-service.sh
#
# Zmienne (opcjonalne):
#   KEYSTORE_PASS=changeit     hasło do keystore (musi zgadzać się z gen-certs)
#   HP_ADMIN_USER, HP_SHELL_DECOY_USER   konto admina (logowanie bez alarmu) i konto-przynęta; domyślnie z
#                              samba_structure/honeypot.conf, inaczej svc-admin i backup_srv
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Uruchom jako root:  sudo $0" >&2
  exit 1
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$SCRIPT_DIR")
SERVER_DIR="$REPO/server"
# Konta do wykrywania: admin loguje się bez alarmu, każde inne udane logowanie to przejęcie.
ADMIN_USER="${HP_ADMIN_USER:-$(source "$REPO/samba_structure/honeypot.conf" 2>/dev/null; echo "${HP_ADMIN_USER:-svc-admin}")}"
DECOY_USER="${HP_SHELL_DECOY_USER:-$(source "$REPO/samba_structure/honeypot.conf" 2>/dev/null; echo "${HP_SHELL_DECOY_USER:-backup_srv}")}"
for u in "$ADMIN_USER" "$DECOY_USER"; do
  case "$u" in ''|*[!A-Za-z0-9._-]*) echo "Złe konto w konfiguracji: '$u'" >&2; exit 1 ;; esac
done
DASH_DIR="$REPO/dashboard"
KEYSTORE_PASS="${KEYSTORE_PASS:-${KEYSTORE_PASSWORD:-changeit}}"   # ta sama zmienna co w gen-certs.sh
umask 077

JAR="$SERVER_DIR/target/honeypot-server.jar"
KEYSTORE="$SERVER_DIR/certs/server-keystore.p12"

[ -f "$JAR" ] || { echo "Brak $JAR — najpierw: cd server && mvn -DskipTests package" >&2; exit 1; }
[ -f "$KEYSTORE" ] || { echo "Brak $KEYSTORE — najpierw: cd server && ./scripts/gen-certs.sh IP:<adres_S>" >&2; exit 1; }
[ -d "$DASH_DIR" ] || { echo "Brak katalogu dashboard: $DASH_DIR" >&2; exit 1; }

# Wybierz JRE 21 (na Almie 9 /usr/bin/java bywa 17).
if [ -x /usr/lib/jvm/java-21-openjdk/bin/java ]; then
  JAVA_BIN=/usr/lib/jvm/java-21-openjdk/bin/java
else
  JAVA_BIN=$(command -v java || true)
fi
[ -n "$JAVA_BIN" ] || { echo "Nie znaleziono javy — zainstaluj java-21-openjdk-headless" >&2; exit 1; }
if ! "$JAVA_BIN" -version 2>&1 | grep -q 'version "21'; then
  echo "UWAGA: $JAVA_BIN to nie Java 21 — serwer może nie wstać. Zainstaluj java-21-openjdk." >&2
fi
echo ">> JRE: $JAVA_BIN"

echo ">> Użytkownik usługi"
id sysmon >/dev/null 2>&1 || useradd --system --no-create-home --shell /sbin/nologin sysmon

echo ">> Pliki aplikacji -> /opt/sysmon"
install -d -o root -g root /opt/sysmon
install -m 644 "$JAR" /opt/sysmon/collector.jar
rm -rf /opt/sysmon/dashboard
cp -r "$DASH_DIR" /opt/sysmon/dashboard
chmod -R u=rwX,go=rX /opt/sysmon/dashboard   # umask 077 zrobiłby go nieczytelnym dla użytkownika sysmon

echo ">> Konfiguracja + keystore -> /etc/sysmon"
install -d -o root -g root /etc/sysmon
install -m 600 -o sysmon -g sysmon "$KEYSTORE" /etc/sysmon/collector.p12
# Ustawienia alarmów (alert.*): z server/alert.properties, a bez niego te już zapisane na maszynie
# (aktualizacja nie może ich skasować).
ALERT_FILE="$SERVER_DIR/alert.properties"
ALERT_LINES=""
if [ -f "$ALERT_FILE" ]; then
  ALERT_LINES="$(grep '^alert\.' "$ALERT_FILE" || true)"
  grep -q '<' <<<"$ALERT_LINES" && { echo "Uzupełnij $ALERT_FILE (zostało <...> z przykładu)" >&2; exit 1; }
elif [ -f /etc/sysmon/collector.properties ]; then
  ALERT_LINES="$(grep '^alert\.' /etc/sysmon/collector.properties || true)"
fi
# Wspolny sekret agenta i kolektora: bez niego kazdy proces z dostepem do portu moglby podrzucac zdarzenia. Plik
# powstaje raz (root:sysmon 0640); agent czyta go przez --token-file (install-agent-service.sh).
INGEST_TOKEN=/etc/sysmon/ingest.token
if [ ! -s "$INGEST_TOKEN" ]; then
  install -m 640 -o root -g sysmon /dev/null "$INGEST_TOKEN"
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$INGEST_TOKEN"
fi
chown root:sysmon "$INGEST_TOKEN"; chmod 640 "$INGEST_TOKEN"
install -m 640 -o root -g sysmon /dev/null /etc/sysmon/collector.properties
tee /etc/sysmon/collector.properties >/dev/null <<EOF
server.bind=127.0.0.1
server.port=8443
server.keystore=/etc/sysmon/collector.p12
server.keystore.password=$KEYSTORE_PASS
data.dir=/var/lib/sysmon
dashboard.dir=/opt/sysmon/dashboard
detection.trusted.accounts=$ADMIN_USER
detection.confirm.accounts=$DECOY_USER
server.ingest_token_file=$INGEST_TOKEN
EOF
if [ -n "$ALERT_LINES" ]; then
  printf '%s\n' "$ALERT_LINES" >> /etc/sysmon/collector.properties
  [ -f "$ALERT_FILE" ] && echo "   alarmy e-mail z $ALERT_FILE" || echo "   zachowano ustawienia alarmów (alert.*)"
fi
chmod 640 /etc/sysmon/collector.properties
chown root:sysmon /etc/sysmon/collector.properties

echo ">> logrotate (events.jsonl)"
tee /etc/logrotate.d/sysmon >/dev/null <<'LREOF'
/var/lib/sysmon/events.jsonl {
    size 200M
    rotate 14
    compress
    delaycompress
    copytruncate
    missingok
    notifempty
}
LREOF
chmod 644 /etc/logrotate.d/sysmon
if command -v logrotate >/dev/null 2>&1; then
  logrotate -d /etc/logrotate.d/sysmon >/dev/null 2>&1 || { echo "logrotate: błąd składni w /etc/logrotate.d/sysmon" >&2; exit 1; }
fi

echo ">> Jednostka systemd"
tee /etc/systemd/system/sysmon-collector.service >/dev/null <<EOF
[Unit]
Description=System monitor collector
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sysmon
Group=sysmon
ExecStart=$JAVA_BIN -jar /opt/sysmon/collector.jar /etc/sysmon/collector.properties
Restart=on-failure
RestartSec=5
StateDirectory=sysmon
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=true
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
EOF

echo ">> Firewall: BEZ zmian (8443 nasłuchuje tylko na 127.0.0.1, nie otwieramy portu)"

echo ">> SELinux: etykieta portu 8443 (jeśli potrzebna)"
if command -v semanage >/dev/null 2>&1; then
  semanage port -a -t http_port_t -p tcp 8443 2>/dev/null \
    || semanage port -m -t http_port_t -p tcp 8443 2>/dev/null || true
fi

chmod 644 /etc/systemd/system/sysmon-collector.service

echo ">> Start usługi"
systemctl daemon-reload
systemctl enable sysmon-collector
systemctl restart sysmon-collector   # enable --now nie restartuje działającej usługi, więc po aktualizacji ruszałby stary jar
sleep 2
systemctl --no-pager status sysmon-collector || true

echo
echo "Gotowe. Serwer wstaje automatycznie po boocie (enable) i restartuje się po awarii."
echo "Dane: /var/lib/sysmon/events.jsonl"
echo "Test:  sudo curl --cacert $SERVER_DIR/certs/ca.crt https://127.0.0.1:8443/api/stats"
echo "Dashboard z zewnątrz tylko przez tunel SSH:  ssh -L 8443:127.0.0.1:8443 <user>@<host>  ->  https://127.0.0.1:8443/"
