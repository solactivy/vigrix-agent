#!/bin/sh
# Fill in an installer template for one release:
#   scripts/render-install.sh packaging/install.sh.in  VERSION SERVER LINUX_AMD64 LINUX_ARM64 DARWIN_AMD64 DARWIN_ARM64 > dist/install.sh
#   scripts/render-install.sh packaging/install.ps1.in VERSION SERVER SHA256_AMD64 SHA256_ARM64 > dist/install.ps1
# The sums (of that OS's binaries) go INTO the script, so the script (served
# from SERVER) decides which downloads are genuine. A template that names the
# macOS sums needs them.
set -eu
[ $# -eq 5 ] || [ $# -eq 7 ] || { echo "usage: $0 TEMPLATE VERSION SERVER SHA256_AMD64 SHA256_ARM64 [DARWIN_AMD64 DARWIN_ARM64]" >&2; exit 2; }
TEMPLATE=$1 VERSION=$2 SERVER=$3 AMD64=$4 ARM64=$5 DAMD64=${6:-} DARM64=${7:-}
[ -f "$TEMPLATE" ] || { echo "no template: $TEMPLATE" >&2; exit 2; }
echo "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "bad version: $VERSION" >&2; exit 2; }
echo "$SERVER" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]+)?$' || { echo "bad server (https://host, no path): $SERVER" >&2; exit 2; }
for s in "$AMD64" "$ARM64" ${DAMD64:+"$DAMD64"} ${DARM64:+"$DARM64"}; do
  echo "$s" | grep -Eq '^[0-9a-f]{64}$' || { echo "bad sha256: $s" >&2; exit 2; }
done
if grep -q '@SHA256_DARWIN_' "$TEMPLATE" && [ -z "$DAMD64" ]; then
  echo "$TEMPLATE needs the macOS sums too" >&2; exit 2
fi
DIR="$(dirname "$0")/../packaging"
awk -v v="$VERSION" -v s="$SERVER" -v a="$AMD64" -v r="$ARM64" -v da="$DAMD64" -v dr="$DARM64" \
    -v unit="$DIR/vigrix-agent.service" -v plist="$DIR/vigrix-agent.plist" '
  /^@UNIT@$/ { while ((getline l < unit) > 0) print l; next }
  /^@PLIST@$/ { while ((getline l < plist) > 0) print l; next }
  { gsub(/@VERSION@/, v); gsub(/@SERVER@/, s); gsub(/@SHA256_AMD64@/, a); gsub(/@SHA256_ARM64@/, r)
    gsub(/@SHA256_DARWIN_AMD64@/, da); gsub(/@SHA256_DARWIN_ARM64@/, dr); print }
' "$TEMPLATE"
