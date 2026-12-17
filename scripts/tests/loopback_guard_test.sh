#!/bin/sh
# Test scripts/install-loopback-guard.sh: tekst reguly (HP_GUARD_RENDER=1, nic nie dotyka systemu) oraz jej dzialanie
# w osobnej przestrzeni uzytkownikow i sieci (unshare), gdzie mozna zaladowac nft bez roota.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/../install-loopback-guard.sh"
fail() { echo "FAIL: $1"; exit 1; }
render() { HP_GUARD_RENDER=1 "$@" bash "$SCRIPT"; }

# --- tekst reguly ---
out=$(env HP_GUARD_UIDS="0 995 1001" HP_GUARD_PORT=8443 HP_GUARD_RENDER=1 bash "$SCRIPT") || fail "render: exit $?"
printf '%s\n' "$out" | grep -q 'oifname "lo" tcp dport 8443' || fail "render: brak dopasowania portu na lo: $out"
printf '%s\n' "$out" | grep -q 'meta skuid != { 0, 995, 1001 }' || fail "render: lista uid: $out"
printf '%s\n' "$out" | grep -q 'reject with tcp reset' || fail "render: brak reject with tcp reset: $out"
printf '%s\n' "$out" | grep -q '^delete table inet sysmon_guard' || fail "render: regula nie jest idempotentna (brak delete table)"
out=$(env HP_GUARD_UIDS="0" HP_GUARD_PORT=9000 HP_GUARD_RENDER=1 bash "$SCRIPT") || fail "render port: exit $?"
printf '%s\n' "$out" | grep -q 'tcp dport 9000' || fail "render: port z HP_GUARD_PORT"
env HP_GUARD_UIDS="0" HP_GUARD_PORT="80; drop" HP_GUARD_RENDER=1 bash "$SCRIPT" >/dev/null 2>&1 && fail "zly port przeszedl"

# --- dzialanie w przestrzeni nazw ---
if ! command -v nft >/dev/null 2>&1 || ! command -v unshare >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1 \
   || ! unshare -Urn true >/dev/null 2>&1; then
  echo "SKIP loopback-guard: brak nft/unshare/python3 albo przestrzeni uzytkownikow (test dzialania pominiety)"
  echo "PASS loopback-guard (tylko tekst reguly)"; exit 0
fi
TMP=$(mktemp -d /tmp/hp-guard-test-XXXXXX)
trap 'rm -rf "$TMP"' EXIT
# W przestrzeni nazw nasz uzytkownik jest rootem (uid 0). Lista z uid 0 ma wpuscic, lista bez niego ma odrzucic.
cat > "$TMP/try.py" <<'PY'
import socket, sys
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 8443)); srv.listen(5)
c = socket.socket(); c.settimeout(2)
try:
    c.connect(("127.0.0.1", 8443)); print("OPEN")
except ConnectionRefusedError:
    print("REFUSED")
except Exception as e:
    print("OTHER", type(e).__name__)
PY
check() { # uids expected
  HP_GUARD_UIDS="$1" HP_GUARD_PORT=8443 HP_GUARD_RENDER=1 bash "$SCRIPT" > "$TMP/guard.nft" || fail "render dla '$1'"
  res=$(unshare -Urn sh -c "ip link set lo up && nft -f '$TMP/guard.nft' && python3 '$TMP/try.py'" 2>&1)
  [ "$res" = "$2" ] || fail "uid '$1': oczekiwano $2, jest: $res"
}
check "0 12345" OPEN        # uid 0 na liscie: polaczenie przechodzi (agent, admin, usluga)
check "12345 54321" REFUSED # uid 0 poza lista: jak zamkniety port (atakujacy na backup_srv)
echo "PASS loopback-guard"
