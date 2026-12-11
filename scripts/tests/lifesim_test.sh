#!/bin/sh
# Test scripts/lifesim.py (plan dnia, wykonanie na sztucznym zegarze, kopia, granice zapisu). Bez roota i bez Samby.
HERE=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$HERE" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest lifesim_test 2>&1) || { echo "FAIL lifesim"; echo "$out"; exit 1; }
echo "PASS lifesim"
