#!/usr/bin/env bash
set -euo pipefail

BIN="./build/rsa_tool"
TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

echo "=== 1. Kulcsgeneralas (128 bit) ==="
"$BIN" -g "$TMPDIR/rsa.pub" "$TMPDIR/rsa.priv" 128

echo "=== 2. Szoveges fajl (fajlba + vissza) ==="
printf "Arvizturo tukorfurogep 1234567890!\nMasodik sor.\n" > "$TMPDIR/text.txt"
"$BIN" -e "$TMPDIR/rsa.pub" "$TMPDIR/text.txt" "$TMPDIR/text.enc"
"$BIN" -d "$TMPDIR/rsa.priv" "$TMPDIR/text.enc" "$TMPDIR/text.dec"
diff -q "$TMPDIR/text.txt" "$TMPDIR/text.dec"
echo "[OK] Szoveges fajl egyezik."

echo "=== 3. Binaris fajl (null bajtokkal) ==="
head -c 256 /dev/urandom > "$TMPDIR/bin.dat"
head -c 64 /dev/zero >> "$TMPDIR/bin.dat"
printf '\x00\x00\x41\x00\xff\x00\x00' >> "$TMPDIR/bin.dat"
"$BIN" -e "$TMPDIR/rsa.pub" "$TMPDIR/bin.dat" "$TMPDIR/bin.enc"
"$BIN" -d "$TMPDIR/rsa.priv" "$TMPDIR/bin.enc" "$TMPDIR/bin.dec"
diff -q "$TMPDIR/bin.dat" "$TMPDIR/bin.dec"
echo "[OK] Binaris fajl egyezik."

echo "=== 4. Ures fajl (0 bajt) ==="
: > "$TMPDIR/empty.txt"
"$BIN" -e "$TMPDIR/rsa.pub" "$TMPDIR/empty.txt" "$TMPDIR/empty.enc"
"$BIN" -d "$TMPDIR/rsa.priv" "$TMPDIR/empty.enc" "$TMPDIR/empty.dec"
diff -q "$TMPDIR/empty.txt" "$TMPDIR/empty.dec"
echo "[OK] Ures fajl egyezik."

echo "=== 5. Stdout pipe teszt ==="
"$BIN" -e "$TMPDIR/rsa.pub" "$TMPDIR/text.txt" > "$TMPDIR/pipe.enc"
"$BIN" -d "$TMPDIR/rsa.priv" "$TMPDIR/pipe.enc" > "$TMPDIR/pipe.dec"
diff -q "$TMPDIR/text.txt" "$TMPDIR/pipe.dec"
echo "[OK] Stdout pipe egyezik."

echo "=== 6. Hibakezeles (nem letezo fajl / rossz flag) ==="
if "$BIN" -e "$TMPDIR/rsa.pub" "$TMPDIR/nincs_ilyen.txt" "$TMPDIR/out.enc" 2>/dev/null; then
    echo "[HIBA] Nem bukott el nem letezo fajlra!"
    exit 1
fi
if "$BIN" -x 2>/dev/null; then
    echo "[HIBA] Nem bukott el ismeretlen flagre!"
    exit 1
fi
echo "[OK] Hibakezeles rendben."

echo "=== MINDEN TESZT SIKERES! ==="