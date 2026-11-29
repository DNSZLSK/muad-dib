#!/bin/bash
# ══════════════════════════════════════════════════════════════
# MUAD'DIB — download, verify and install gVisor's runsc
#
# gVisor publishes runsc inside an archive: <base>/<release>/<arch>/gvisor.tar.bz2 and its
# gvisor.tar.bz2.sha512. The archive is checked against that SHA-512, then only `runsc` is
# extracted and installed. On any failure nothing is installed and an existing runsc is kept.
#
# Usage: bash scripts/gvisor-fetch-runsc.sh [dest_dir]     (default /usr/local/bin)
#   MUADDIB_GVISOR_RELEASE   release directory (default: latest; e.g. 20261123.2 to pin)
#   MUADDIB_GVISOR_ARCH      architecture (default: uname -m)
#   MUADDIB_GVISOR_BASE_URL  release root (default: https://storage.googleapis.com/gvisor/releases/release)
# ══════════════════════════════════════════════════════════════
set -euo pipefail

DEST="${1:-/usr/local/bin}"
RELEASE="${MUADDIB_GVISOR_RELEASE:-latest}"
ARCH="${MUADDIB_GVISOR_ARCH:-$(uname -m)}"
BASE="${MUADDIB_GVISOR_BASE_URL:-https://storage.googleapis.com/gvisor/releases/release}"
URL="${BASE}/${RELEASE}/${ARCH}"

# HTTPS only, except a local release tree given explicitly (file://).
PROTO="=https"
case "$BASE" in file://*) PROTO="=file" ;; esac

if [ ! -d "$DEST" ]; then
  echo "ERROR: destination directory not found: $DEST" >&2
  exit 1
fi
for tool in curl tar bzip2 sha512sum; do
  command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: $tool is required" >&2; exit 1; }
done

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"   # relative names below: GNU tar reads 'C:/...' as a remote host on Windows

echo "[gVisor] Downloading ${URL}/gvisor.tar.bz2..."
curl -fsSL --proto "$PROTO" --max-time 300 -o gvisor.tar.bz2 "${URL}/gvisor.tar.bz2"
curl -fsSL --proto "$PROTO" --max-time 30 -o gvisor.tar.bz2.sha512 "${URL}/gvisor.tar.bz2.sha512"

# A checksum file naming another file fails too: only the archive is in this directory.
echo "[gVisor] Verifying SHA-512 checksum..."
sha512sum -c gvisor.tar.bz2.sha512

tar xjf gvisor.tar.bz2 runsc   # fails (set -e) when the archive has no runsc

install -m 0755 runsc "$DEST/runsc.new"
mv -f "$DEST/runsc.new" "$DEST/runsc"
echo "[gVisor] runsc installed in ${DEST} (release ${RELEASE}, ${ARCH})"
