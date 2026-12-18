#!/usr/bin/env bash
# Pełna instalacja / aktualizacja honeypota na jednej maszynie (rodzina RHEL 9+, jądro >= 5.6), jedną komendą z katalogu repo:
#   sudo ./scripts/install-all.sh              # pierwsza instalacja albo aktualizacja
#   sudo ./scripts/install-all.sh --samba      # wymuś ponowne skonfigurowanie wabika (SSH + Samba)
#   sudo ./scripts/install-all.sh --no-samba   # pomiń wabika nawet przy pierwszej instalacji
#   sudo ./scripts/install-all.sh --no-realism # pomiń ukrywanie procesów (hidepid=2)
#
# Kolejno: pakiety (tylko brakujące) -> jar serwera (tylko gdy brak) -> certyfikaty (tylko gdy brak)
#          -> usługa serwera -> wabik Samba/SSH (tylko gdy jeszcze nie skonfigurowany) -> agent
#          -> hidepid=2 (zwykłe konta nie widzą procesów agenta i kolektora)
#          -> strażnik (zawsze): 127.0.0.1:8443 odpowiada tylko root, sysmon i adminowi, a konto-przynęta
#             nie otwiera połączeń wychodzących (także DNS).
# Każdy krok można powtarzać; aktualizacja nie rusza certyfikatów, ustawień alert.* ani wabika.
#
# Zmienne (opcjonalne):
#   AGENT_ID   identyfikator agenta; domyślnie ten z obecnej instalacji, a przy pierwszej instalacji nazwa hosta
#
# Bez internetu: pakiety muszą być już zainstalowane, a jar zbudowany na innym komputerze i skopiowany do
# server/target/honeypot-server.jar.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Uruchom jako root:  sudo $0" >&2; exit 1; }

REPO=$(cd "$(dirname "$0")/.." && pwd)
"$REPO/scripts/check-platform.sh" || exit 1
BUILD_USER="${SUDO_USER:-root}"
SAMBA=auto
REALISM=yes
for a in "$@"; do
  case "$a" in
    --samba) SAMBA=yes ;;
    --no-samba) SAMBA=no ;;
    --no-realism) REALISM=no ;;
    *) echo "Nieznana opcja: $a" >&2; exit 1 ;;
  esac
done
as_user() { runuser -u "$BUILD_USER" -- env JAVA_HOME=/usr/lib/jvm/java-21-openjdk "$@"; }
step() { echo; echo "=== $* ==="; }

# --- uzupełnianie pustych pól honeypot.conf pytaniami (czyta z terminala, działa też przy "| tail") ---
# [ -r /dev/tty ] bywa prawdą bez terminala sterującego (ssh bez -t, cron): dopiero otwarcie to rozstrzyga.
have_tty() { (: </dev/tty) 2>/dev/null; }
tty_ok() { have_tty || { echo "Puste pola w $CONF, a brak terminala do pytań: uzupełnij plik ręcznie." >&2; exit 1; }; }

# Hasło z klawiatury; Enter = losowe. Bez " $ ` \ | (psułyby plik konfiguracyjny).
ask_pass() {
  local label=$1 p
  while :; do
    printf '%s (Enter = losowe): ' "$label" >/dev/tty; read -r p </dev/tty
    [ -n "$p" ] || p="$2$(openssl rand -hex 3)!"
    case "$p" in *[\"\$\`\\\|]*) echo "  bez znaków \" \$ \` \\ |" >/dev/tty ;; *) break ;; esac
  done
  echo "  -> $p" >/dev/tty
  REPLY=$p
}

# Wpisuje wartość w pustą linię KEY="" (wartość przez ENVIRON, więc znaki specjalne nie są interpretowane).
set_var() {
  V=$2 awk -v k="$1" 'index($0, k "=\"\"") == 1 { print k "=\"" ENVIRON["V"] "\"" substr($0, length(k) + 4); next } { print }' \
    "$CONF" >"$CONF.tmp" && cat "$CONF.tmp" >"$CONF" && rm -f "$CONF.tmp"
}

# Wpisuje hasło w linię konta Samby "login|GECOS|".
set_smb() {
  V=$2 awk -v l="$1" '{ t = $0; sub(/^[ \t]+/, "", t) }
    index(t, "\"" l "|") == 1 && $0 ~ /\|"[ \t]*$/ { sub(/"[ \t]*$/, ""); print $0 ENVIRON["V"] "\""; next } { print }' \
    "$CONF" >"$CONF.tmp" && cat "$CONF.tmp" >"$CONF" && rm -f "$CONF.tmp"
}

fill_conf() {
  local key u
  # shellcheck disable=SC1090
  source "$CONF"
  if [ -z "${HP_ADMIN_PUBKEY:-}" ]; then
    tty_ok
    echo "Klucz publiczny SSH admina ($HP_ADMIN_USER). Na hoście: cat ~/.ssh/id_ed25519.pub (albo ssh-keygen -t ed25519)." >/dev/tty
    while :; do
      printf 'Wklej klucz (ssh-ed25519 ...): ' >/dev/tty; read -r key </dev/tty
      case "$key" in ssh-*|ecdsa-*) break ;; *) echo "  to nie wygląda na klucz publiczny" >/dev/tty ;; esac
    done
    set_var HP_ADMIN_PUBKEY "$key"
  fi
  if [ -z "${HP_SHELL_DECOY_PASS:-}" ]; then
    tty_ok
    ask_pass "Hasło konta-przynęty SSH $HP_SHELL_DECOY_USER" "Backup2026_"
    set_var HP_SHELL_DECOY_PASS "$REPLY"
  fi
  for u in "${HP_SAMBA_USERS[@]}"; do
    [ -z "${u##*|}" ] || continue
    tty_ok
    ask_pass "Hasło Samby dla ${u%%|*}" "Fin2026_"
    set_smb "${u%%|*}" "$REPLY"
  done
}

step "1/7 Pakiety"
PKGS=(gcc make libcurl-devel openssl-devel libtdb-devel java-21-openjdk-devel maven jq rsync)
MISSING=()
for p in "${PKGS[@]}"; do rpm -q "$p" >/dev/null 2>&1 || MISSING+=("$p"); done
if [ ${#MISSING[@]} -eq 0 ]; then
  echo "wszystkie są"
else
  echo "brakuje: ${MISSING[*]}"
  # CRB (libtdb-devel) i EPEL (wsdd) włącza się inaczej na każdej dystrybucji z rodziny RHEL.
  OS_ID=$(. /etc/os-release; echo "$ID"); OS_V=$(. /etc/os-release; echo "${VERSION_ID%%.*}")
  dnf install -y dnf-plugins-core
  case "$OS_ID" in
    rhel)
      subscription-manager repos --enable "codeready-builder-for-rhel-$OS_V-$(uname -m)-rpms"
      rpm -q epel-release >/dev/null 2>&1 \
        || dnf install -y "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$OS_V.noarch.rpm" ;;
    ol)
      dnf install -y "oracle-epel-release-el$OS_V"
      dnf config-manager --set-enabled "ol${OS_V}_codeready_builder" ;;
    *)  # AlmaLinux, Rocky, CentOS Stream
      dnf install -y epel-release
      dnf config-manager --set-enabled crb ;;
  esac
  dnf install -y "${MISSING[@]}" || { echo "dnf nie zainstalował pakietów (brak internetu?)" >&2; exit 1; }
fi

step "2/7 Serwer: jar i certyfikaty"
JAR="$REPO/server/target/honeypot-server.jar"
if [ -f "$JAR" ]; then
  echo "jar jest: $JAR ($(date -r "$JAR" '+%F %T'))"
  if [ -n "$(find "$REPO/server/src/main" -newer "$JAR" -type f -print -quit)" ]; then
    echo "UWAGA: źródła serwera są nowsze niż jar. Skopiuj świeży jar albo usuń stary, żeby zbudować go tutaj." >&2
  fi
else
  echo "brak jara, buduję (mvn)"
  as_user mvn -q -f "$REPO/server/pom.xml" -DskipTests package
fi
if [ -f "$REPO/server/certs/server-keystore.p12" ]; then
  echo "certyfikaty są"
else
  (cd "$REPO/server" && as_user ./scripts/gen-certs.sh IP:127.0.0.1)
fi

step "3/7 Usługa serwera"
"$REPO/scripts/install-server-service.sh"

step "4/7 Wabik (SSH + Samba)"
if [ "$SAMBA" = auto ]; then
  systemctl is-enabled smb >/dev/null 2>&1 && SAMBA=no || SAMBA=yes
  [ "$SAMBA" = no ] && echo "już skonfigurowany, pomijam (wymuś: --samba)"
fi
if [ "$SAMBA" = yes ]; then
  CONF="$REPO/samba_structure/honeypot.conf"
  if [ ! -f "$CONF" ]; then
    install -m 600 -o "$BUILD_USER" "$REPO/samba_structure/honeypot.conf.example" "$CONF"
    echo "utworzono $CONF z przykładu"
  fi
  fill_conf
  echo "krok SELinux trwa 1-3 min bez wypisu, nie przerywaj"
  "$REPO/samba_structure/setup-honeypot.sh"
fi
# Konto admina dostaje tylko klucz SSH; hasło jest potrzebne do sudo. Sprawdzane przy każdym uruchomieniu
# (także gdy wabik pominięty), żeby nieudane passwd nie zostawiło konta bez hasła na zawsze.
# shellcheck disable=SC1090
ADMIN=$( [ -f "$REPO/samba_structure/honeypot.conf" ] && source "$REPO/samba_structure/honeypot.conf"; echo "${HP_ADMIN_USER:-svc-admin}")
if id "$ADMIN" >/dev/null 2>&1; then
  case "$(passwd -S "$ADMIN" 2>/dev/null | awk '{print $2}')" in
    P|PS) echo "$ADMIN ma już hasło" ;;
    *) if have_tty; then
         printf '\nUstaw hasło do sudo dla %s:\n' "$ADMIN" >/dev/tty
         for _ in 1 2 3; do passwd "$ADMIN" </dev/tty >/dev/tty 2>&1 && break; echo "  spróbuj jeszcze raz" >/dev/tty; done
       fi
       case "$(passwd -S "$ADMIN" 2>/dev/null | awk '{print $2}')" in
         P|PS) ;; *) echo "UWAGA: konto $ADMIN nie ma hasła do sudo. Ustaw je:  sudo passwd $ADMIN" >&2 ;;
       esac ;;
  esac
fi

step "5/7 Agent"
OVERRIDE=/etc/systemd/system/sys-auditd.service.d/override.conf
if [ -z "${AGENT_ID:-}" ] && [ -f "$OVERRIDE" ]; then
  AGENT_ID=$(sed -n 's/.*--id \([^ ]*\).*/\1/p' "$OVERRIDE" | head -n1)
fi
AGENT_ID="${AGENT_ID:-$(hostname -s)}"
AGENT_ID="$AGENT_ID" "$REPO/scripts/install-agent-service.sh" "$REPO/agent"

step "6/7 Ukrycie procesów (hidepid)"
if [ "$REALISM" = yes ]; then
  "$REPO/scripts/setup-realism.sh"
else
  echo "pominięto (--no-realism)"
fi

# Zawsze, także z --no-realism: to bezpieczeństwo (port kolektora, brak ruchu wychodzącego z konta-przynęty), nie wygląd.
step "7/7 Strażnik: port kolektora i ruch wychodzący konta-przynęty"
ADMIN_FOR_GUARD="${HP_ADMIN_USER:-$(source "$REPO/samba_structure/honeypot.conf" 2>/dev/null; echo "${HP_ADMIN_USER:-svc-admin}")}"
DECOY_FOR_GUARD="${HP_SHELL_DECOY_USER:-$(source "$REPO/samba_structure/honeypot.conf" 2>/dev/null; echo "${HP_SHELL_DECOY_USER:-backup_srv}")}"
HP_ADMIN_USER="$ADMIN_FOR_GUARD" HP_EGRESS_USERS="$DECOY_FOR_GUARD" "$REPO/scripts/install-loopback-guard.sh" \
  || echo "UWAGA: strażnik nie został zainstalowany (np. brak konta admina przy --no-samba): port 8443 jest otwarty dla wszystkich lokalnych kont, a $DECOY_FOR_GUARD może łączyć się na zewnątrz." >&2

step "Sprawdzenie"
sleep 3
systemctl is-active sysmon-collector sys-auditd || true
journalctl -u sysmon-collector -n 50 --no-pager | grep 'alert:' | tail -n1 || echo "alerty mailowe wyłączone (brak alert.* w /etc/sysmon/collector.properties)"
echo
echo "Gotowe: agent '$AGENT_ID'. Po ok. minucie powinien być online:"
echo "  sudo curl -s --cacert $REPO/server/certs/ca.crt https://127.0.0.1:8443/api/agents"
echo "Pełna diagnostyka (po minucie, gdy agent już raportuje):  sudo HP_AGENT_ID=$AGENT_ID $REPO/scripts/doctor.sh"
