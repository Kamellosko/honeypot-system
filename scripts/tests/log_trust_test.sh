#!/bin/sh
# Test scripts/install-log-trust.sh: tekst reguly (HP_TRUST_RENDER=1, nic nie dotyka systemu) i jej skladnia, gdy jest
# rsyslogd. Dzialanie na prawdziwym dzienniku sprawdza scripts/check-log-trust.sh na wabiku.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/../install-log-trust.sh"
fail() { echo "FAIL: $1"; exit 1; }

out=$(HP_TRUST_RENDER=1 bash "$SCRIPT") || fail "render: exit $?"
has() { printf '%s\n' "$out" | grep -qF -- "$1" || fail "render: brak '$1'"; }
has '$programname == "sshd" or $programname == "sshd-session" or $programname == "hp-pam") and $!_UID != "0"'
has '$programname == "smbd_audit" and $!_EXE != "/usr/sbin/smbd"'
has '$programname == "kernel" and $!_TRANSPORT != "kernel"'
has 'file="/var/log/hp-untrusted.log"'
has 'stop'
printf '%s\n' "$out" | grep -q 'stop' && ! printf '%s\n' "$out" | grep -q '~' || fail "render: przestarzala skladnia odrzucania"
out=$(HP_SMBD_EXE=/opt/samba/sbin/smbd HP_TRUST_RENDER=1 bash "$SCRIPT") || fail "render HP_SMBD_EXE: exit $?"
has '$!_EXE != "/opt/samba/sbin/smbd"'
HP_SMBD_EXE='smbd' HP_TRUST_RENDER=1 bash "$SCRIPT" >/dev/null 2>&1 && fail "wzgledna sciezka smbd przeszla"
HP_SMBD_EXE='/x" or 1==1 or "' HP_TRUST_RENDER=1 bash "$SCRIPT" >/dev/null 2>&1 && fail "cudzyslow w HP_SMBD_EXE przeszedl"
bash -n "$HERE/../check-log-trust.sh" || fail "check-log-trust.sh: blad skladni"

if command -v rsyslogd >/dev/null 2>&1; then
  TMP=$(mktemp -d /tmp/hp-trust-test-XXXXXX)
  trap 'rm -rf "$TMP"' EXIT
  HP_TRUST_RENDER=1 bash "$SCRIPT" > "$TMP/rsyslog.conf"
  rsyslogd -N1 -f "$TMP/rsyslog.conf" >"$TMP/out" 2>&1 || { cat "$TMP/out"; fail "rsyslogd -N1 odrzucil regule"; }
  echo "PASS log-trust (tekst reguly i skladnia rsyslog)"
else
  echo "PASS log-trust (tylko tekst reguly; brak rsyslogd do sprawdzenia skladni)"
fi
