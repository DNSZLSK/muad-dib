#!/usr/bin/env bash
# Rebuild the Docker sandbox image when docker/ (Dockerfile, runner, preload, mock network)
# differs from what the current image was built from.
#
#   refresh-sandbox-image.sh <install_dir> [log_file]                  build from HEAD and promote
#   refresh-sandbox-image.sh <install_dir> <log_file> build <commit>   build the candidate only
#   refresh-sandbox-image.sh <install_dir> <log_file> promote          promote the candidate only
#
# The image is labelled with the git tree hash of docker/ (muaddib.docker-tree). When a docker/
# tree differs from the image label (or the image has no label, or does not exist), the image is
# built under a temporary tag (muaddib-sandbox:candidate); only a successful build can replace
# it, and the replaced image is kept as muaddib-sandbox:previous for rollback. A failed build
# leaves the current image untouched.
#
# The update scripts split the two steps around the code update: `build <commit>` builds the
# candidate from the docker/ tree of the commit about to be deployed (git archive, the checkout
# is not touched), before the code is pulled; `promote` replaces the image (and the launcher's
# pinned image) right before the restart, after checking that the candidate was built from the
# docker/ tree now checked out. A build that fails stops the update before anything changed.
#
# Exit code: 0 up to date, built or promoted; 1 build or promotion failed; 2 usage / not a
# checkout. DOCKER overrides the docker command (tests).
set -uo pipefail

INSTALL_DIR="${1:-}"
LOG_FILE="${2:-/dev/stderr}"
PHASE="${3:-all}"
REF="${4:-HEAD}"
DOCKER="${DOCKER:-docker}"
IMAGE="muaddib-sandbox"

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') [sandbox-image] $1" >> "$LOG_FILE"; }

if [ -z "$INSTALL_DIR" ] || [ ! -d "$INSTALL_DIR/docker" ]; then
  log "usage: refresh-sandbox-image.sh <install_dir> [log_file] [build <commit>|promote] (no docker/ directory in '${INSTALL_DIR}')"
  exit 2
fi
case "$PHASE" in
  all) REF=HEAD ;;
  build) [ -n "${4:-}" ] || { log "usage: build needs a commit"; exit 2; } ;;
  promote) REF=HEAD ;;
  *) log "usage: unknown phase '$PHASE' (build <commit> or promote)"; exit 2 ;;
esac

git_cmd=(git)
if [[ $EUID == 0 && $(stat -c %U "$INSTALL_DIR") == ubuntu ]]; then
  git_cmd=(runuser -u ubuntu -- git)
fi
TREE=$("${git_cmd[@]}" -C "$INSTALL_DIR" rev-parse "$REF:docker" 2>/dev/null) || { log "not a git checkout or no docker/ in $REF: $INSTALL_DIR"; exit 2; }
label_of() { "$DOCKER" image inspect --format '{{ index .Config.Labels "muaddib.docker-tree" }}' "$1" 2>/dev/null || true; }
CURRENT=$(label_of "$IMAGE")

if [ "$CURRENT" = "$TREE" ]; then
  log "up to date (docker/ tree ${TREE:0:12})"
  exit 0
fi

build() {
  log "out of date (image: ${CURRENT:-no label or no image}, docker/ tree of $REF: ${TREE:0:12}) - building the candidate"
  local ok=0
  if [ "$PHASE" = build ]; then
    # The docker/ tree of the target commit, without touching the checkout.
    local ctx
    ctx=$(mktemp) || { log "WARNING: build FAILED (no temporary file) - keeping the current image"; return 1; }
    if "${git_cmd[@]}" -C "$INSTALL_DIR" archive --format=tar "$REF:docker" > "$ctx" 2>> "$LOG_FILE" \
      && "$DOCKER" build -q --label "muaddib.docker-tree=$TREE" -t "$IMAGE:candidate" - < "$ctx" >> "$LOG_FILE" 2>&1; then
      ok=1
    fi
    rm -f -- "$ctx"
  elif "$DOCKER" build -q --label "muaddib.docker-tree=$TREE" -t "$IMAGE:candidate" "$INSTALL_DIR/docker" >> "$LOG_FILE" 2>&1; then
    ok=1
  fi
  [ "$ok" = 1 ] || { log "WARNING: build FAILED - keeping the current image"; return 1; }
  log "candidate built (docker/ tree ${TREE:0:12})"
}

promote() {
  local cand
  cand=$(label_of "$IMAGE:candidate")
  if [ "$cand" != "$TREE" ]; then
    log "promotion FAILED: candidate built from docker/ tree ${cand:-none}, checkout has ${TREE:0:12} - keeping the current image"
    return 1
  fi
  if [[ -f /etc/muaddib-launcher/profile ]]; then
    exec 9<>/etc/muaddib-launcher/lock
    flock -x -w 150 9 || return 1
  fi
  if "$DOCKER" image inspect "$IMAGE" > /dev/null 2>&1; then
    "$DOCKER" tag "$IMAGE" "$IMAGE:previous" >> "$LOG_FILE" 2>&1
  fi
  "$DOCKER" tag "$IMAGE:candidate" "$IMAGE" >> "$LOG_FILE" 2>&1 || { log "promotion FAILED: tag - keeping the current image"; return 1; }
  if [[ -f /etc/muaddib-launcher/profile ]]; then
    pin=$("$DOCKER" image inspect --format '{{.Id}}' "$IMAGE") || return 1
    [[ $pin =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
    cp /etc/muaddib-launcher/image /etc/muaddib-launcher/image.previous || return 1
    printf '%s\n' "$pin" > /etc/muaddib-launcher/image.new || return 1
    mv -f /etc/muaddib-launcher/image.new /etc/muaddib-launcher/image || return 1
  fi
  log "rebuilt (docker/ tree ${TREE:0:12}; previous image kept as $IMAGE:previous)"
}

case "$PHASE" in
  build) build || exit 1 ;;
  promote) promote || exit 1 ;;
  all) build || exit 1; promote || exit 1 ;;
esac
exit 0
