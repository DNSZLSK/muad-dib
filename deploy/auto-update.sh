#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${MUADDIB_DIR:-/opt/muaddib}"
LOG_FILE="${MUADDIB_UPDATE_LOG:-/var/log/muaddib-update.log}"
BRANCH="master"

log() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') $1" >> "$LOG_FILE"
}

cd "$INSTALL_DIR"
umask 027
as_owner() { runuser -u ubuntu -- "$@"; }

as_owner git fetch origin "$BRANCH" 2>/dev/null

LOCAL_SHA=$(as_owner git rev-parse HEAD)
REMOTE_SHA=$(as_owner git rev-parse "origin/$BRANCH")

if [ "$LOCAL_SHA" = "$REMOTE_SHA" ]; then
  bash scripts/fix-permissions.sh >> "$LOG_FILE" 2>&1
  bash deploy/install-launcher.sh update >> "$LOG_FILE" 2>&1
  log "No update available (SHA: ${LOCAL_SHA:0:8})"
  exit 0
fi

# INTEGRITY (E1): apply only fast-forward updates. A non-fast-forward origin means the branch
# history was rewritten / force-pushed — a repo/account-compromise signal. Refuse.
if ! as_owner git merge-base --is-ancestor "$LOCAL_SHA" "$REMOTE_SHA"; then
  log "REFUSED: origin/$BRANCH is not a fast-forward of HEAD (possible history rewrite)"
  exit 1
fi

# INTEGRITY (E1, opt-in): require a valid trusted signature on the target commit. Requires
# GPG/SSH commit signing + the trusted key in ubuntu's keyring; left OFF by default so updates
# don't break where signing isn't configured yet. Enable with MUADDIB_VERIFY_SIGNATURE=1.
if [ "${MUADDIB_VERIFY_SIGNATURE:-0}" = "1" ] && ! as_owner git verify-commit "$REMOTE_SHA" >>"$LOG_FILE" 2>&1; then
  log "REFUSED: $REMOTE_SHA has no valid trusted signature"
  exit 1
fi

log "Update found: ${LOCAL_SHA:0:8} -> ${REMOTE_SHA:0:8}"

# Sandbox image: the candidate is built from the docker/ tree of the target commit BEFORE the
# code is pulled; a failed build stops the update with nothing changed (code, image, monitor).
# It is promoted (image tag and launcher pin) right before the restart. Never a monitor on new
# code with an image built from an older docker/.
if ! bash "$INSTALL_DIR/deploy/refresh-sandbox-image.sh" "$INSTALL_DIR" "$LOG_FILE" build "$REMOTE_SHA"; then
  log "REFUSED: sandbox image build failed for ${REMOTE_SHA:0:8} - nothing changed (code not pulled, current image kept)"
  exit 1
fi

# Fast-forward only (the fetch already ran above); never create a merge commit on the prod checkout.
as_owner git merge --ff-only "$REMOTE_SHA" >> "$LOG_FILE" 2>&1
# --ignore-scripts: NEVER run dependency lifecycle scripts (pre/postinstall) as root during an
# unattended update — the core E1 RCE vector. This project vendors its native asset (tree-sitter
# WASM) so no dep needs a build step; re-verify on the VPS if the dependency set changes.
as_owner npm ci --omit=dev --ignore-scripts >> "$LOG_FILE" 2>&1

bash scripts/fix-permissions.sh >> "$LOG_FILE" 2>&1

if ! bash "$INSTALL_DIR/deploy/refresh-sandbox-image.sh" "$INSTALL_DIR" "$LOG_FILE" promote; then
  log "ERROR: sandbox image promotion failed - code put back to ${LOCAL_SHA:0:8}, current image kept, monitor not restarted"
  as_owner git reset --quiet --keep "$LOCAL_SHA" >> "$LOG_FILE" 2>&1
  as_owner npm ci --omit=dev --ignore-scripts >> "$LOG_FILE" 2>&1
  exit 1
fi

bash deploy/install-launcher.sh update >> "$LOG_FILE" 2>&1
systemctl restart muaddib-monitor

log "Update complete — muaddib-monitor restarted"
