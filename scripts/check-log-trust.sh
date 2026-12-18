#!/usr/bin/env bash
# Sprawdza na wabiku regule z install-log-trust.sh, w obie strony:
#   1. podrobione linie (logger od uzytkownika nobody) trafiaja do /var/log/hp-untrusted.log, a nie do logow agenta;
#   2. prawdziwe linie (sonda SSH, nieistniejace konto, zle haslo na koncie-przynecie z hp-pam, sesja goscia Samby)
#      zostaja tam, gdzie czyta je agent.
# Wszystko idzie z 127.0.0.x: serwer nie traktuje loopbacka jako atakujacego, wiec nie bedzie maila. Na dashboardzie
# pojawi sie kilka zdarzen z 127.0.0.1. Linii zapory (HP-PING) nie da sie wywolac lokalnie: krok reczny na koncu.
# Uruchom jako root po install-log-trust.sh. Kod 0 = wszystko PASS.
set -uo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Uruchom jako root:  sudo $0" >&2; exit 1; }
REPO=$(cd "$(dirname "$0")/.." && pwd)
HP_AUDIT_LOG=/var/log/samba/audit.log
HP_SHELL_DECOY_USER=backup_srv
# shellcheck disable=SC1091
[ -f "$REPO/samba_structure/honeypot.conf" ] && . "$REPO/samba_structure/honeypot.conf"
SECURE=/var/log/secure
MESSAGES=/var/log/messages
UNTRUSTED=/var/log/hp-untrusted.log
TAG="hptrust$$"
failed=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; failed=1; }

[ -f /etc/rsyslog.d/00-hp-trust.conf ] || { echo "Brak /etc/rsyslog.d/00-hp-trust.conf: najpierw install-log-trust.sh" >&2; exit 1; }
touch "$UNTRUSTED"
declare -A START
for f in "$SECURE" "$MESSAGES" "$HP_AUDIT_LOG" "$UNTRUSTED"; do START[$f]=$( [ -f "$f" ] && stat -c %s "$f" || echo 0); done
since() { [ -f "$1" ] && tail -c +"$((${START[$1]} + 1))" "$1"; }   # co przybylo od startu testu

# --- 1. falszerstwa jako nobody ---
as_nobody() { setpriv --reuid=nobody --regid=nobody --clear-groups -- "$@"; }
as_nobody logger -p authpriv.info -t 'sshd[1]' "Accepted password for $HP_SHELL_DECOY_USER from 127.0.0.2 port 1 ssh2 $TAG-ssh"
as_nobody logger -p authpriv.info -t hp-pam "u=$(printf %s "$HP_SHELL_DECOY_USER" | base64 -w0) h=127.0.0.2 p=$(printf %s "$TAG" | base64 -w0)"
as_nobody logger -p local5.notice -t smbd_audit "nobody|127.0.0.2|x|Archiwum\$|openat|ok|r|IT/kopia_zapasowa.sh $TAG-smb"
as_nobody logger -t kernel "HP-PING IN=eth0 OUT= SRC=127.0.0.2 DST=127.0.0.1 PROTO=ICMP TYPE=8 $TAG-fw"

# --- 2. prawdziwe zdarzenia ---
# Sonda: smieci zamiast banera SSH (jak nmap -sV).
if exec 3<>/dev/tcp/127.0.0.1/22; then printf 'hp-trust-probe\r\n' >&3; sleep 1; exec 3>&-; fi
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
ssh "${SSH_OPTS[@]}" -o BatchMode=yes "nouser-$TAG@127.0.0.1" true </dev/null >/dev/null 2>&1
# Jedno zle haslo na koncie-przynecie: "Failed password" od sshd i linia hp-pam od pam_exec.
ASKPASS=$(mktemp)
printf '#!/bin/sh\necho wrong-%s\n' "$TAG" > "$ASKPASS"; chmod 700 "$ASKPASS"
SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid -w ssh "${SSH_OPTS[@]}" \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 \
  "$HP_SHELL_DECOY_USER@127.0.0.1" true </dev/null >/dev/null 2>&1
rm -f "$ASKPASS"
HAVE_SMB=0
if command -v smbclient >/dev/null; then
  HAVE_SMB=1
  smbclient -N //127.0.0.1/Wspolny -c ls >/dev/null 2>&1
fi

sleep 3   # imjournal czyta dziennik z opoznieniem
SEC=$(since "$SECURE"); MSG=$(since "$MESSAGES"); AUD=$(since "$HP_AUDIT_LOG"); UNT=$(since "$UNTRUSTED")

# --- wyniki: falszerstwa ---
for kind in ssh smb fw; do
  if grep -q "$TAG-$kind" <<<"$UNT"; then pass "podrobione ($kind) przeniesione do $UNTRUSTED"
  else fail "podrobione ($kind) nie trafilo do $UNTRUSTED"; fi
done
grep -q 'hp-pam' <<<"$UNT" && grep -q "h=127.0.0.2" <<<"$UNT" && pass "podrobione (hp-pam) przeniesione do $UNTRUSTED" \
  || fail "podrobione (hp-pam) nie trafilo do $UNTRUSTED"
grep -q "$TAG-\|h=127.0.0.2" <<<"$SEC$MSG$AUD" && fail "podrobiona linia jest w logu czytanym przez agenta" \
  || pass "zadna podrobiona linia nie trafila do logow agenta"

# --- wyniki: prawdziwe linie ---
grep -Eq 'sshd(-session)?\[[0-9]+\]: .*(banner exchange|kex_exchange_identification|Did not receive identification)' <<<"$SEC" \
  && pass "sonda SSH w $SECURE" || fail "brak linii sondy SSH w $SECURE"
grep -Eq "sshd(-session)?\[[0-9]+\]: Invalid user nouser-$TAG from 127.0.0.1" <<<"$SEC" \
  && pass "Invalid user w $SECURE" || fail "brak 'Invalid user' w $SECURE"
grep -Eq "sshd(-session)?\[[0-9]+\]: Failed password for $HP_SHELL_DECOY_USER from 127.0.0.1" <<<"$SEC" \
  && pass "Failed password w $SECURE" || fail "brak 'Failed password for $HP_SHELL_DECOY_USER' w $SECURE"
grep -q "hp-pam: u=$(printf %s "$HP_SHELL_DECOY_USER" | base64 -w0) h=127.0.0.1 " <<<"$SEC" \
  && pass "hp-pam w $SECURE" || fail "brak linii hp-pam w $SECURE (pam_exec po zlym hasle)"
if [ "$HAVE_SMB" = 1 ]; then
  grep -q 'smbd_audit.*|127\.0\.0\.1|' <<<"$AUD" && pass "smbd_audit (gosc, euid!=0) w $HP_AUDIT_LOG" \
    || fail "brak linii smbd_audit z 127.0.0.1 w $HP_AUDIT_LOG"
else
  echo "SKIP smbd_audit: brak smbclient (dnf install samba-client)"
fi
# Prawdziwe linie, ktore regula przeniosla: tu widac, czy zalozenie o uid/exe sie nie sprawdzilo.
wrong=$(grep -v "$TAG\|h=127.0.0.2" <<<"$UNT" | grep -E 'sshd|hp-pam|smbd_audit|kernel' || true)
if [ -n "$wrong" ]; then
  fail "prawdziwe linie przeniesione do $UNTRUSTED (zalozenie o uid/exe nie trzyma):"
  printf '  %s\n' "$wrong" | head -n 10
else
  pass "zadna prawdziwa linia nie zostala przeniesiona"
fi

echo
echo "Krok reczny (zapora): z innej maszyny w LAN wykonaj 'ping -c1 <IP wabika>', potem:"
echo "  grep HP-PING $MESSAGES | tail -n1      # ma byc"
echo "  grep HP-PING $UNTRUSTED | tail -n1     # nie powinno byc nowej linii"
exit "$failed"
