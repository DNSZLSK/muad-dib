#!/bin/bash
# MUAD'DIB — Deploy script for VPS
# Usage: bash scripts/deploy.sh
#
# Configurable via environment:
#   MUADDIB_DIR       Checkout (must resolve to /opt/muaddib on the VPS)
#   MUADDIB_SERVICE   Systemd service name (default: muaddib-monitor)

set -euo pipefail

MUADDIB_DIR="${MUADDIB_DIR:-/opt/muaddib}"
SERVICE="${MUADDIB_SERVICE:-muaddib-monitor}"
umask 027

cd "$MUADDIB_DIR"

echo "[deploy] Deploying MUAD'DIB from $(pwd)"

# Record pre-pull HEAD for accurate diff
PRE_PULL_HEAD=$(git rev-parse HEAD)

# Pull as owning user (NOT sudo — avoids permission clobber)
git pull --ff-only

POST_PULL_HEAD=$(git rev-parse HEAD)

if [ "$PRE_PULL_HEAD" = "$POST_PULL_HEAD" ]; then
  sudo bash scripts/fix-permissions.sh "$PWD"
  sudo bash deploy/install-launcher.sh update
  echo "[deploy] Already up to date."
  exit 0
fi

COMMITS=$(git log --oneline "$PRE_PULL_HEAD".."$POST_PULL_HEAD" | wc -l)
echo "[deploy] Pulled ${COMMITS} commit(s)"

# Reconcile the complete installed tree before refreshing the image.
if ! git diff --quiet "$PRE_PULL_HEAD" "$POST_PULL_HEAD" -- package-lock.json; then
  npm ci --omit=dev --ignore-scripts
fi
sudo bash scripts/fix-permissions.sh "$PWD"

# Sandbox image: same build path as auto-update. Rebuilt when docker/ differs from the image
# label (or the image has no label); the replaced image is kept as muaddib-sandbox:previous.
# A failed build stops the deploy before the restart, so new host code never runs with an
# image built from an older docker/.
# The log goes through a pipe, not a temp file: with fs.protected_regular (Ubuntu default)
# root cannot write a /tmp file created by the deploy user, which lost the log and failed
# every rebuild (the build output redirect failed).
set +e
sudo bash deploy/refresh-sandbox-image.sh "$MUADDIB_DIR" /dev/stdout 2>&1 | sed 's/^/[deploy] /'
IMAGE_RC=${PIPESTATUS[0]}
set -e
if [ "$IMAGE_RC" -ne 0 ]; then
  echo "[deploy] ERROR: sandbox image build failed - current image kept, monitor not restarted"
  exit 1
fi

# Re-deploy the systemd unit file when its repo copy changed. setup.sh does
# this on first install ; deploy.sh would otherwise keep restarting against
# the stale /etc/systemd/system/ copy when only the unit file changes (e.g.
# new Environment= entries added for the FPR plan flags). Skip cleanly when
# unit file is unchanged so most deploys remain a one-line restart.
if git diff "$PRE_PULL_HEAD" --name-only | grep -q "^deploy/muaddib-monitor\.service$"; then
  echo "[deploy] systemd unit file changed, copying to /etc/systemd/system/..."
  sudo cp deploy/muaddib-monitor.service /etc/systemd/system/
  sudo systemctl daemon-reload
fi

# Restart monitor
sudo bash deploy/install-launcher.sh update
sudo systemctl restart "$SERVICE"

VERSION=$(node -e "console.log(require('./package.json').version)")
echo "[deploy] Deployed v${VERSION}"

# Verify the service started
sleep 2
if sudo systemctl is-active --quiet "$SERVICE"; then
  echo "[deploy] Monitor running OK"
else
  echo "[deploy] WARNING: Monitor not active — check: journalctl -u $SERVICE --since '30 sec ago'"
  exit 1
fi
