#!/bin/sh
# Fill in an installer template for one release:
#   scripts/render-install.sh packaging/install.sh.in  VERSION SERVER SHA256_AMD64 SHA256_ARM64 > dist/install.sh
#   scripts/render-install.sh packaging/install.ps1.in VERSION SERVER SHA256_AMD64 SHA256_ARM64 > dist/install.ps1
# The sums (of that OS's binaries) go INTO the script, so the script (served
# from SERVER) decides which downloads are genuine.
set -eu
[ $# -eq 5 ] || { echo "usage: $0 TEMPLATE VERSION SERVER SHA256_AMD64 SHA256_ARM64" >&2; exit 2; }
TEMPLATE=$1 VERSION=$2 SERVER=$3 AMD64=$4 ARM64=$5
[ -f "$TEMPLATE" ] || { echo "no template: $TEMPLATE" >&2; exit 2; }
echo "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "bad version: $VERSION" >&2; exit 2; }
echo "$SERVER" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]+)?$' || { echo "bad server (https://host, no path): $SERVER" >&2; exit 2; }
for s in "$AMD64" "$ARM64"; do
  echo "$s" | grep -Eq '^[0-9a-f]{64}$' || { echo "bad sha256: $s" >&2; exit 2; }
done
UNIT="$(dirname "$0")/../packaging/vigrix-agent.service"
awk -v v="$VERSION" -v s="$SERVER" -v a="$AMD64" -v r="$ARM64" -v unit="$UNIT" '
  /^@UNIT@$/ { while ((getline l < unit) > 0) print l; next }
  { gsub(/@VERSION@/, v); gsub(/@SERVER@/, s); gsub(/@SHA256_AMD64@/, a); gsub(/@SHA256_ARM64@/, r); print }
' "$TEMPLATE"
