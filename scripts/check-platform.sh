#!/usr/bin/env bash
# Sprawdza, czy maszyna jest wspierana: rodzina RHEL 9+ (RHEL, AlmaLinux, Rocky, Oracle Linux, CentOS Stream)
# i jadro >= 5.6. Agent otwiera pliki przez openat2 (RESOLVE_BENEATH), ktorego starsze jadra nie maja: bez niego
# agent nie otworzy zadnego pliku i bylby slepy. Kod 0 = wspierana, 1 = nie (powod na stderr).
# Do testow: HP_KERNEL (zamiast uname -r) i HP_OS_RELEASE (zamiast /etc/os-release).
set -eu
k="${HP_KERNEL:-$(uname -r)}"
IFS=.- read -r maj min _ <<<"$k"
case "$maj$min" in ''|*[!0-9]*) echo "Nie rozpoznano wersji jądra: '$k'" >&2; exit 1 ;; esac
if [ "$maj" -lt 5 ] || { [ "$maj" -eq 5 ] && [ "$min" -lt 6 ]; }; then
  echo "Jądro $k jest za stare: agent wymaga Linux >= 5.6 (openat2)." >&2; exit 1
fi
f="${HP_OS_RELEASE:-/etc/os-release}"
[ -r "$f" ] || { echo "Brak $f: nie wiadomo, jaki to system." >&2; exit 1; }
read -r id like ver name < <(. "$f"; printf '%s %s %s %s\n' "${ID:-?}" "$(echo "${ID_LIKE:-}" | tr ' ' ,)" "${VERSION_ID:-0}" "${PRETTY_NAME:-?}")
case "$id,$like," in
  rhel,*|ol,*|*,rhel,*) ;;   # Oracle Linux ma ID_LIKE="fedora", wiec rozpoznajemy go po ID
  *) echo "Nieobsługiwany system: $name. Wspierana jest rodzina RHEL 9+ (RHEL, AlmaLinux, Rocky, Oracle Linux, CentOS Stream)." >&2; exit 1 ;;
esac
v="${ver%%.*}"
case "$v" in ''|*[!0-9]*) v=0 ;; esac
[ "$v" -ge 9 ] || { echo "$name jest za stary: wymagana wersja 9 lub nowsza (jądro >= 5.6)." >&2; exit 1; }
