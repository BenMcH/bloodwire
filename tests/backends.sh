#!/bin/bash
set -euo pipefail
# Give both builds exactly the same fixtures, without replacing the user's binary.
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cp "${BINARY:-build/bloodwire}" "$d/bloodwire"
cp -r tests tools "$d/"
cd "$d"
for backend in ${BACKENDS:-netlink tools}; do
  export BLOODWIRE_BACKEND=$backend
  echo "Running $backend"
  python3 tests/legacy.py
  python3 tests/v15.py
  bash tests/tunnel.sh
  bash tests/dual.sh
  bash tests/admin.sh
  bash tests/scale.sh
done
