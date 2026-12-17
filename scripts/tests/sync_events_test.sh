#!/bin/sh
# Test scripts/sync-events.sh na lokalnym katalogu zamiast zdalnego hosta (rsync nie potrzebuje wtedy ssh).
# Chodzi o to, co sie dzieje, gdy zrodlo SIE KURCZY: serwer raz na dobe przepisuje events.jsonl bez szumu,
# a logrotate (copytruncate) obcina go po 200 MB. Kopia poza maszyna ma wtedy nadal dostawac nowe zdarzenia
# i nie moze gubic tego, co rotacja wyniosla z biezacego pliku.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/../sync-events.sh"
command -v rsync >/dev/null 2>&1 || { echo "SKIP sync-events: brak rsync"; exit 0; }
TMP=$(mktemp -d /tmp/hp-sync-test-XXXXXX)
trap 'rm -rf "$TMP"' EXIT
SRC="$TMP/src/events.jsonl"
DST="$TMP/dst"
mkdir -p "$TMP/src" "$DST"
fail() { echo "FAIL: $1"; exit 1; }
# rsync skips a file whose size and mtime match; files rewritten within one second of a test run would look unchanged,
# which real logs (hours apart) never do, so every run starts with a later mtime on the source files.
tick=0
sync() {
  tick=$((tick + 10))
  for f in "$TMP"/src/events.jsonl*; do [ -e "$f" ] && touch -d "@$((1700000000 + tick))" "$f"; done
  SRC="$SRC" REMOTE="$DST/" bash "$SCRIPT" >"$TMP/out" 2>&1 || fail "$1: exit $? ($(cat "$TMP/out"))"
}
same() { cmp -s "$SRC" "$DST/events.jsonl" || fail "$1: kopia '$(tr '\n' ' ' < "$DST/events.jsonl")' != zrodlo '$(tr '\n' ' ' < "$SRC")'"; }

# 1. brak zrodla: nic nie robi i nie jest bledem (agent jeszcze nic nie wyslal)
sync "brak zrodla"
[ -z "$(ls "$DST")" ] || fail "brak zrodla: powstaly pliki"

# 2. pierwsze kopiowanie i dopisywanie
printf 'a1\na2\na3\n' > "$SRC"; sync "pierwsze kopiowanie"; same "pierwsze kopiowanie"
printf 'a4\n' >> "$SRC"; sync "dopisanie"; same "dopisanie"

# 3. sprzatanie serwera: plik przepisany na KROTSZY (usuniety szum), atomowy rename
grep -v a2 "$SRC" > "$TMP/src/tmp" && mv "$TMP/src/tmp" "$SRC"
sync "po przepisaniu"; same "po przepisaniu na krotszy plik"

# 4. logrotate copytruncate: stara tresc idzie do events.jsonl.1, zrodlo obciete, potem nowe zdarzenie
printf 'a5\n' >> "$SRC"; sync "przed rotacja"
cp "$SRC" "$SRC.1"; : > "$SRC"; printf 'b1\n' >> "$SRC"
sync "po rotacji"; same "po rotacji (nowe zdarzenie musi dojsc mimo krotszego pliku)"
[ -f "$DST/events.jsonl.1" ] && cmp -s "$SRC.1" "$DST/events.jsonl.1" || fail "po rotacji: archiwum events.jsonl.1 nie dotarlo"

# 5. kolejna rotacja: .1 staje sie .2.gz, a nowe .1 ma nowa tresc; stare dane zostaja na kopii pod nowa nazwa
gzip -c "$SRC.1" > "$SRC.2.gz"; cp "$SRC" "$SRC.1"; : > "$SRC"; printf 'c1\n' >> "$SRC"
sync "druga rotacja"; same "druga rotacja"
[ -f "$DST/events.jsonl.2.gz" ] || fail "druga rotacja: events.jsonl.2.gz nie dotarlo"
zcat "$DST/events.jsonl.2.gz" | grep -q a5 || fail "druga rotacja: dane z pierwszej rotacji przepadly"

# 6. bez REMOTE skrypt odmawia (zamiast cichego sukcesu)
if env -u REMOTE SRC="$SRC" bash "$SCRIPT" >/dev/null 2>&1; then fail "bez REMOTE: oczekiwano bledu"; fi

echo "PASS sync-events"
