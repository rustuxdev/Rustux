#!/bin/bash
# verify-all.sh — dual-stack port gate (run-600, ports/dual-stack).
# Builds the C reference + the Rust port drivers, replays the
# systematic corpus through diff.py (oracle: independent Python),
# and runs the Rust unit tests. Exit 0 only when everything
# matches. Run with the build lock held (it invokes rustc).
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
echo "== build ref =="
gcc -O2 -Wall -Wextra -o ref ref.c
echo "== build port =="
rustc -O -o port port.rs
echo "== unit tests =="
rustc --test -o port-test port.rs
./port-test
echo "== diff =="
python3 diff.py --ref ./ref --port ./port
echo "== dual-stack port gate: PASS =="
