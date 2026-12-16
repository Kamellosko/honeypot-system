#!/bin/sh
# Test scripts/setup-lan-chatter.sh: tresc jednostek systemd (HP_CHATTER_RENDER=1, nic nie dotyka systemu).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/../setup-lan-chatter.sh"
fail() { echo "FAIL: $1"; exit 1; }
render() { HP_CHATTER_RENDER=1 HP_FAKE_DB_HOST="$1" bash "$SCRIPT" 2>/dev/null; }

out=$(render db-fin01) || fail "render: exit $?"
printf '%s\n' "$out" | grep -q '^ExecStart=/usr/bin/nmblookup DB-FIN01$' || fail "nazwa z konfiguracji: $out"
printf '%s\n' "$out" | grep -q '^SuccessExitStatus=1$' || fail "brak odpowiedzi musi byc sukcesem uslugi"
out=$(render SQL-KADRY) || fail "render innej nazwy"
printf '%s\n' "$out" | grep -q 'nmblookup SQL-KADRY$' || fail "inna nazwa: $out"
printf '%s\n' "$out" | grep -q 'DB-FIN01' && fail "nazwa wpisana na stale"

# NetBIOS: najwyzej 15 znakow, litery, cyfry i myslnik; nic nie moze dopisac opcji ani linii do jednostki
for bad in "" "nazwa-dluzsza-niz-15" "-A" "db fin" "db;reboot" "db.firma.local" "db
ExecStart=/bin/sh"; do
  render "$bad" >/dev/null && fail "zla nazwa przeszla: '$bad'"
done

if command -v systemd-analyze >/dev/null 2>&1; then
  render db-fin01 | sed -n 's/^OnCalendar=//p' | while IFS= read -r c; do
    systemd-analyze calendar "$c" >/dev/null 2>&1 || { echo "FAIL: OnCalendar '$c'"; exit 1; }
  done || exit 1
fi
echo "PASS lan-chatter"
