#!/bin/sh
# Test scripts/check-platform.sh na spreparowanych os-release i wersjach jadra (nic nie czyta z systemu).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/../check-platform.sh"
TMP=$(mktemp -d /tmp/hp-platform-test-XXXXXX)
trap 'rm -rf "$TMP"' EXIT
fail() { echo "FAIL: $1"; exit 1; }
os() { printf 'ID="%s"\nID_LIKE="%s"\nVERSION_ID="%s"\nPRETTY_NAME="%s %s"\n' "$1" "$2" "$3" "$1" "$3" > "$TMP/os"; }
expect() { # kod jadro opis
  HP_KERNEL="$2" HP_OS_RELEASE="$TMP/os" bash "$SCRIPT" 2>/dev/null; rc=$?
  [ "$rc" = "$1" ] || fail "$3: oczekiwano $1, jest $rc"
}
os almalinux "rhel centos fedora" 9.6;  expect 0 5.14.0-570.el9.x86_64 "Alma 9"
os rocky "rhel centos fedora" 10.0;     expect 0 6.12.0-55.el10.x86_64 "Rocky 10"
os rhel "fedora" 9.4;                   expect 0 5.14.0-427.el9.x86_64 "RHEL 9"
os ol "fedora" 9.5;                     expect 0 5.15.0-300.el9uek.x86_64 "Oracle 9"
os centos "rhel fedora" 9;              expect 0 5.14.0-500.el9.x86_64 "CentOS Stream 9"
os almalinux "rhel centos fedora" 8.10; expect 1 4.18.0-553.el8_10.x86_64 "Alma 8: za stare jadro"
os almalinux "rhel centos fedora" 8.10; expect 1 5.6.0 "Alma 8 z nowym jadrem: za stara wersja"
os almalinux "rhel centos fedora" 9.6;  expect 1 5.5.19 "jadro 5.5"
os almalinux "rhel centos fedora" 9.6;  expect 0 5.6.0 "jadro 5.6 dokladnie"
os debian "" 12;                        expect 1 6.1.0-28-amd64 "Debian"
os ubuntu "debian" 24.04;               expect 1 6.8.0-45-generic "Ubuntu"
os fedora "" 41;                        expect 1 6.11.4-301.fc41.x86_64 "Fedora"
os almalinux "rhel centos fedora" 9.6;  expect 1 "abc" "smieciowe jadro"
echo "PASS platform"
