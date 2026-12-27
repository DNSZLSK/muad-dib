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

# Any stop before the end says at which step, and what to do: `set -e` alone exits without a word.
STEP="reading the checkout"
RESTARTED=0
on_exit() {
  local rc=$?
  if [ "$rc" = 0 ]; then return; fi
  echo "[deploy] STOPPED during: $STEP (exit $rc)"
  if [ "$RESTARTED" = 0 ]; then
    echo "[deploy] The monitor was not restarted. Code on disk: $(git rev-parse --short=8 HEAD 2>/dev/null || echo unknown)."
    echo "[deploy] Once the cause is fixed, run this script again: it resumes what is left."
  fi
}
trap on_exit EXIT

# Commit on disk when the monitor started, from the reflog. Empty when it cannot be known.
running_commit() {
  local started
  started=$(systemctl show -p ExecMainStartTimestamp --value --timestamp=unix "$SERVICE" 2>/dev/null) || return 0
  [[ $started =~ ^@([0-9]+)$ ]] || return 0
  git rev-parse --verify --quiet "HEAD@{${BASH_REMATCH[1]}}" 2>/dev/null || true
}

# The update needs a moment without any sandbox (exit 75: none within the wait of
# install-launcher.sh, 150 s). Any other failure is final.
LAUNCHER_TRIES=6
update_launcher() {
  STEP="launcher update"
  local try rc
  for ((try = 1; try <= LAUNCHER_TRIES; try++)); do
    rc=0
    sudo bash deploy/install-launcher.sh update || rc=$?
    if [ "$rc" != 75 ]; then return "$rc"; fi
    echo "[deploy] launcher busy (try $try of $LAUNCHER_TRIES)"
  done
  return 75
}

# Record pre-pull HEAD for accurate diff
PRE_PULL_HEAD=$(git rev-parse HEAD)

# Fetch only (as the owning user, NOT sudo - avoids permission clobber): the code is pulled once
# the sandbox image of the target commit is built, so a failed build changes nothing.
STEP="git fetch"
git fetch --quiet
TARGET=$(git rev-parse '@{u}')

RUNNING=$(running_commit)
# Written before the pull and removed at the end: the commits that a deployment not finished yet
# started from, and the one it was installing. The commit the monitor runs is not enough: it may
# have been restarted meanwhile.
PENDING=$(git rev-parse --git-path muaddib-deploy-pending)
RESUMED=0
if [ -e "$PENDING" ]; then
  RESUMED=1
  # Lost in a power cut, for example: a name that is not a commit makes every file count as changed.
  grep -aqE '^[0-9a-f]{40}$' "$PENDING" || printf '\nunknown\n' >> "$PENDING"
  echo "[deploy] An earlier deployment stopped before its end ($SERVICE runs ${RUNNING:0:8}): running every step again"
elif [ "$PRE_PULL_HEAD" = "$TARGET" ]; then
  ACTIVE=1
  sudo systemctl is-active --quiet "$SERVICE" || ACTIVE=0
  if [ "$ACTIVE" = 0 ] || [ -z "$RUNNING" ] || [ "$RUNNING" = "$TARGET" ]; then
    STEP="permissions"
    sudo bash scripts/fix-permissions.sh "$PWD"
    update_launcher
    STEP="monitor check"
    if [ "$ACTIVE" = 0 ]; then
      echo "[deploy] ERROR: $SERVICE is not active - check: journalctl -u $SERVICE"
      exit 1
    fi
    if [ -z "$RUNNING" ]; then
      echo "[deploy] ERROR: cannot tell which code $SERVICE runs - check: systemctl status $SERVICE"
      exit 1
    fi
    echo "[deploy] Already up to date."
    exit 0
  fi
  # An earlier deployment stopped after the pull: run every step again, up to the restart.
  echo "[deploy] ${TARGET:0:8} is on disk but $SERVICE still runs ${RUNNING:0:8}: finishing the deployment"
fi
# Files changed by this pull, since the code in service, or since a deployment not finished.
# A commit that cannot be compared counts as a change.
changed() {
  local from
  for from in "$PRE_PULL_HEAD" $RUNNING $(tr -d '\0' < "$PENDING"); do
    git diff --quiet "$from" "$TARGET" -- "$1" 2>/dev/null || return 0
  done
  return 1
}
STEP="fast-forward check"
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
STEP="sandbox image build"
if ! sandbox_image build "$TARGET"; then
  echo "[deploy] ERROR: sandbox image build failed for ${TARGET:0:8} - nothing changed (code not pulled, current image kept)"
  exit 1
fi

STEP="git merge"
printf '%s\n' "$PRE_PULL_HEAD" "$TARGET" $RUNNING >> "$PENDING"
sync "$PENDING"
git merge --ff-only --quiet "$TARGET"
POST_PULL_HEAD=$(git rev-parse HEAD)

COMMITS=$(git log --oneline "$PRE_PULL_HEAD".."$POST_PULL_HEAD" | wc -l)
echo "[deploy] Pulled ${COMMITS} commit(s)"

# Reconcile the complete installed tree before promoting the image.
LOCK_CHANGED=0
if changed package-lock.json; then
  STEP="npm ci"
  LOCK_CHANGED=1
  npm ci --omit=dev --ignore-scripts
fi
STEP="permissions"
sudo bash scripts/fix-permissions.sh "$PWD"

STEP="sandbox image promotion"
if ! sandbox_image promote; then
  echo "[deploy] ERROR: sandbox image promotion failed - code put back to ${PRE_PULL_HEAD:0:8}, current image kept, monitor not restarted"
  git reset --quiet --keep "$PRE_PULL_HEAD"
  if [ "$LOCK_CHANGED" = 1 ]; then npm ci --omit=dev --ignore-scripts; fi
  # Everything is back as it was, unless this run was itself finishing another one.
  if [ "$RESUMED" = 0 ] && [ "$RUNNING" = "$PRE_PULL_HEAD" ]; then rm -f "$PENDING"; fi
  exit 1
fi

# Re-deploy the systemd unit file when its repo copy changed. setup.sh does
# this on first install ; deploy.sh would otherwise keep restarting against
# the stale /etc/systemd/system/ copy when only the unit file changes (e.g.
# new Environment= entries added for the FPR plan flags). Skip cleanly when
# unit file is unchanged so most deploys remain a one-line restart.
if changed deploy/muaddib-monitor.service; then
  STEP="systemd unit"
  echo "[deploy] systemd unit file changed, copying to /etc/systemd/system/..."
  sudo cp deploy/muaddib-monitor.service /etc/systemd/system/
  sudo systemctl daemon-reload
fi

# Restart monitor
update_launcher
STEP="monitor restart"
sudo systemctl restart "$SERVICE"
RESTARTED=1

VERSION=$(node -e "console.log(require('./package.json').version)")
echo "[deploy] Deployed v${VERSION}"

# Verify the service started
sleep 2
if sudo systemctl is-active --quiet "$SERVICE"; then
  rm -f "$PENDING"
  echo "[deploy] Monitor running OK"
else
  echo "[deploy] WARNING: Monitor not active — check: journalctl -u $SERVICE --since '30 sec ago'"
  exit 1
fi
