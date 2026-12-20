#!/usr/bin/env bash
# Install the threat feed server unit (deploy/muaddib-serve.service): user muaddib, read-only,
# no Docker, no privilege, local only. The unit is installed only if the restarted server passes
# the witness; otherwise the previous unit is put back and restarted.
# Usage (root, from the checkout): bash deploy/install-serve.sh [install|rollback]
# Test overrides: SERVE_UNIT_DIR, SERVE_PROC, SERVE_REPO, SERVE_WAIT.
set -uo pipefail
action=${1:-install}
UNIT_DIR=${SERVE_UNIT_DIR:-/etc/systemd/system}
PROC=${SERVE_PROC:-/proc}
REPO=${SERVE_REPO:-/opt/muaddib}
WAIT=${SERVE_WAIT:-30}
SVC=muaddib-serve
TARGET=$UNIT_DIR/$SVC.service
BACKUP=$TARGET.previous
URL=http://127.0.0.1:3000
ROUTES='/health /feed?limit=1 /monitor/daily /monitor/window?range=7d /monitor/stats'

fail() { echo "STOP: $*"; exit 1; }
pid() { systemctl show -p MainPID --value "$SVC"; }
probe() { curl -s -o /dev/null -w '%{http_code} %{size_download}' --max-time 5 "$URL$1"; }

# Restart and wait for /health; prints the new PID.
restart() {
  local old p i
  old=$(pid)
  systemctl daemon-reload
  systemctl restart "$SVC" || return 1
  for ((i = 0; i < WAIT; i++)); do
    p=$(pid)
    if [[ $p =~ ^[1-9][0-9]*$ && $p != "$old" && $(probe /health) == 200\ * ]]; then echo "$p"; return 0; fi
    sleep 1
  done
  return 1
}

rollback() {
  [[ -f $BACKUP ]] || { echo "ROLLBACK FAILED: no previous unit ($BACKUP)"; return 1; }
  install -m 0644 "$BACKUP" "$TARGET" || { echo "ROLLBACK FAILED: copy"; return 1; }
  if restart >/dev/null; then echo "ROLLBACK OK: previous unit restored and answering"; return 0; fi
  echo "ROLLBACK FAILED: previous unit restored but not answering (systemctl status $SVC)"
  return 1
}

# The witness, on the running process: identity, groups, privileges, mounts, listening address,
# routes, journal. Prints the first failure and returns 1.
witness() {
  local p=$1 since=$2 uid gdocker gsudo g st mi opt r code size before note=', no docker group'
  st=$PROC/$p/status
  mi=$PROC/$p/mountinfo
  uid=$(id -u muaddib)
  [[ $(awk '/^Uid:/ {print $2 "/" $3}' "$st") == "$uid/$uid" ]] || { echo "process $p does not run as muaddib ($(grep '^Uid:' "$st"))"; return 1; }
  gdocker=$(getent group docker | cut -d: -f3)
  gsudo=$(getent group sudo | cut -d: -f3)
  # Until the switch to the launcher only, the muaddib user is still in the docker group: the
  # group is tolerated and shown (the socket is masked below). Once muaddib has left it, a
  # process that still carries it fails.
  for g in $(awk '/^Groups:/ {$1=""; print}' "$st"); do
    if [[ -n $gdocker && $g == "$gdocker" ]]; then
      id -nG muaddib | tr ' ' '\n' | grep -qx docker || { echo "process $p has the docker group"; return 1; }
      note=", docker group tolerated (muaddib still in it until the switch)"
    fi
    [[ -n $gsudo && $g == "$gsudo" ]] && { echo "process $p has the sudo group"; return 1; }
  done
  awk '$5 == "/run/docker.sock"' "$mi" | grep -q . || { echo "/run/docker.sock is not masked for process $p"; return 1; }
  [[ $(awk '/^NoNewPrivs:/ {print $2}' "$st") == 1 ]] || { echo "process $p without NoNewPrivs"; return 1; }
  [[ $(awk '/^CapEff:/ {print $2}' "$st") =~ ^0+$ ]] || { echo "process $p has capabilities"; return 1; }
  # The mount that holds /opt/muaddib (longest mount point prefix) must be read-only.
  opt=$(awk '{ m = $5; if ((m == "/" || index("/opt/muaddib/", m "/") == 1) && length(m) >= best) { best = length(m); o = $6 } } END { print o }' "$mi")
  [[ $opt == ro || $opt == ro,* ]] || { echo "/opt/muaddib is not read-only for process $p ($opt)"; return 1; }
  if [[ -e $REPO/.env ]]; then
    awk '$5 == "/opt/muaddib/.env"' "$mi" | grep -q . || { echo ".env is not masked for process $p"; return 1; }
  fi
  # Listening on 127.0.0.1 (or ::1) only.
  r=$(ss -ltnp 2>/dev/null | grep -E ':3000\b')
  grep -q "pid=$p," <<< "$r" || { echo "process $p does not listen on :3000"; return 1; }
  if grep -vE '(127\.0\.0\.1|\[::1\]):3000\b' <<< "$r" | grep -q .; then echo "port 3000 open beyond 127.0.0.1: $r"; return 1; fi
  for r in $ROUTES; do
    read -r code size <<< "$(probe "$r")"
    [[ $code == 200 ]] || { echo "GET $r answers $code"; return 1; }
    before=${BEFORE[$r]:-}
    if [[ $before == 200\ * ]] && (( size * 2 < ${before#* } )); then
      echo "GET $r answers $size bytes, $before before (data no longer read?)"; return 1
    fi
  done
  if journalctl -u "$SVC" --since "@$since" --no-pager -o cat 2>/dev/null | grep -F 'Invalid environment' >/dev/null; then
    echo "journal: Invalid environment assignment in the unit"; return 1
  fi
  echo "uid muaddib, no sudo group$note, NoNewPrivs 1, no capability, /opt/muaddib read-only, .env and /run/docker.sock masked, 127.0.0.1:3000 only, $(wc -w <<< "$ROUTES") routes 200"
}

[[ $(id -u) == 0 ]] || fail "run as root"
case "$action" in
  rollback) rollback; exit $? ;;
  install) ;;
  *) fail "expected install or rollback" ;;
esac
cd "$REPO" || fail "no checkout at $REPO"
NEW=deploy/$SVC.service
[[ -f $NEW && ! -L $NEW ]] || fail "missing $NEW"
id muaddib >/dev/null || fail "no muaddib user"
# The server no longer reads .env: a variable there that changes what it answers must move to
# the unit first. The list is measured on the server itself (tests/unit/install-serve.test.js):
# the data directory and the detections file (the paths its routes open), and the feed token
# (read on each request). Other MUADDIB_* names are read at load for the monitor only.
SERVE_ENV='MUADDIB_DATA_DIR MUADDIB_DETECTIONS_FILE MUADDIB_FEED_TOKEN'
if [[ -f .env ]]; then
  keys=''
  for k in $SERVE_ENV; do
    grep -qE "^[[:space:]]*(export[[:space:]]+)?$k[[:space:]]*=" .env && keys="$keys$k "
  done
  [[ -z $keys ]] || fail ".env sets $keys- move them to the unit before installing it"
fi
if command -v systemd-analyze >/dev/null; then
  systemd-analyze verify "$REPO/$NEW" || fail "systemd-analyze verify refuses $NEW"
fi

declare -A BEFORE
for r in $ROUTES; do BEFORE[$r]=$(probe "$r"); echo "before: GET $r -> ${BEFORE[$r]}"; done

if [[ -f $TARGET ]] && ! cmp -s "$TARGET" "$NEW"; then
  install -m 0600 "$TARGET" "$BACKUP" || fail "backup of $TARGET" # it may hold a secret
  echo "previous unit kept: $BACKUP"
fi
since=$(date +%s)
install -m 0644 "$NEW" "$TARGET" || fail "copy of $NEW"
if ! p=$(restart); then
  echo "STOP: $SVC does not answer after the restart"
  rollback
  exit 1
fi
if ! why=$(witness "$p" "$since"); then
  echo "STOP: $why"
  rollback
  exit 1
fi
echo "SERVE OK: $why"
echo "Rollback: sudo bash deploy/install-serve.sh rollback"
