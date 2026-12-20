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

# Fetch only (as the owning user, NOT sudo - avoids permission clobber): the code is pulled once
# the sandbox image of the target commit is built, so a failed build changes nothing.
git fetch --quiet
TARGET=$(git rev-parse '@{u}')

if [ "$PRE_PULL_HEAD" = "$TARGET" ]; then
  sudo bash scripts/fix-permissions.sh "$PWD"
  sudo bash deploy/install-launcher.sh update
  echo "[deploy] Already up to date."
  exit 0
fi
if ! git merge-base --is-ancestor "$PRE_PULL_HEAD" "$TARGET"; then
  echo "[deploy] ERROR: ${TARGET:0:8} is not a fast-forward of HEAD - nothing changed"
  exit 1
fi

# Sandbox image, same path as auto-update (deploy/refresh-sandbox-image.sh): the candidate is
# built from the docker/ tree of the target commit BEFORE the code is pulled, and promoted (image
# tag and launcher pin) right before the restart. Never a monitor on new code with an image built
# from an older docker/, nor the reverse.
# The log goes through a pipe, not a temp file: with fs.protected_regular (Ubuntu default)
# root cannot write a /tmp file created by the deploy user, which lost the log and failed
# every rebuild (the build output redirect failed).
sandbox_image() {
  set +e
  sudo bash deploy/refresh-sandbox-image.sh "$MUADDIB_DIR" /dev/stdout "$@" 2>&1 | sed 's/^/[deploy] /'
  local rc=${PIPESTATUS[0]}
  set -e
  return "$rc"
}
if ! sandbox_image build "$TARGET"; then
  echo "[deploy] ERROR: sandbox image build failed for ${TARGET:0:8} - nothing changed (code not pulled, current image kept)"
  exit 1
fi

git merge --ff-only --quiet "$TARGET"
POST_PULL_HEAD=$(git rev-parse HEAD)

COMMITS=$(git log --oneline "$PRE_PULL_HEAD".."$POST_PULL_HEAD" | wc -l)
echo "[deploy] Pulled ${COMMITS} commit(s)"

# Reconcile the complete installed tree before promoting the image.
LOCK_CHANGED=0
if ! git diff --quiet "$PRE_PULL_HEAD" "$POST_PULL_HEAD" -- package-lock.json; then
  LOCK_CHANGED=1
  npm ci --omit=dev --ignore-scripts
fi
sudo bash scripts/fix-permissions.sh "$PWD"

if ! sandbox_image promote; then
  echo "[deploy] ERROR: sandbox image promotion failed - code put back to ${PRE_PULL_HEAD:0:8}, current image kept, monitor not restarted"
  git reset --quiet --keep "$PRE_PULL_HEAD"
  if [ "$LOCK_CHANGED" = 1 ]; then npm ci --omit=dev --ignore-scripts; fi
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
