#!/usr/bin/env bash
# First migration is an explicit maintenance operation. No automatic Docker fallback.
set -euo pipefail
cd /opt/muaddib
conf=/etc/muaddib-launcher
units=/etc/systemd/system
bin=/usr/local/libexec/muaddib-launcher
action=${1:?expected activate, deactivate, stage, unstage, install or update}
monitor=$units/muaddib-monitor.service.d/launcher.conf
pilot=$units/muaddib-monitor.service.d/launcher-pilot.conf
[[ $EUID == 0 ]]
# Every sandbox holds this lock, shared: it is free only when none runs. Exit 75: try again.
lock_or_stop() {
  if ! flock -x -w 150 9; then
    echo 'Launcher lock busy: a sandbox was running during the whole wait (150 s). The launcher was not updated, try again.' >&2
    exit 75
  fi
}
if [[ $action == update && ( ! -e $conf/profile || -e $conf/staged ) ]]; then
  [[ ! -e $monitor && ( ! -e $pilot || -f $conf/profile ) ]] || exit 1
  exit 0
fi
# A pilot changes only the monitor. Never restore Docker group membership.
if [[ -f .env ]] && grep -qE '^[[:space:]]*(export[[:space:]]+)?MUADDIB_LAUNCHER[[:space:]]*=' .env; then
  echo 'Launcher selection belongs to systemd' >&2
  exit 1
fi
activate=0
restage=0
if [[ $action == activate || $action == deactivate ]]; then
  [[ ! -e $monitor ]]
  id -nG muaddib | tr ' ' '\n' | grep -Fx docker >/dev/null
  if [[ $action == activate ]]; then
    if [[ -f $conf/profile ]]; then restage=1; fi
    activate=1
    action=stage
  else
    [[ -f $conf/staged ]]
    rm -f -- "$pilot"
    systemctl daemon-reload
    systemctl restart muaddib-monitor
    systemctl is-active --quiet muaddib-monitor
    action=unstage
  fi
fi
[[ ! -e $pilot ]]
if [[ $action == unstage ]]; then
  [[ -f $conf/staged && ! -e $monitor ]]
  exec 9<>"$conf/lock"
  lock_or_stop
  systemctl stop muaddib-launcher.socket muaddib-launcher.service
  systemctl disable muaddib-launcher.socket
  mv -f "$conf/profile" "$conf/profile.staged"
  rm -f -- "$conf/staged"
  exit 0
fi
[[ $action == install || $action == update || $action == stage ]]
if [[ $action == stage ]]; then
  [[ ! -e $monitor && ( ! -e $conf/profile || ( $activate == 1 && -f $conf/staged ) ) ]]
fi
[[ $(uname -m) == x86_64 ]]
# Operator-provisioned binary and independent digest, outside the checkout.
[[ -d $conf && ! -L $conf && $(stat -c '%u:%g:%a' "$conf") == 0:0:700 ]]
asset="$conf/muaddib-launcher-linux-amd64"
expected="$conf/launcher.sha256"
for f in "$asset" "$expected"; do
  if [[ ! -f $f || -L $f || $(stat -c '%u:%g:%a:%h' "$f") != 0:0:600:1 ]]; then
    echo "Expected a root-owned regular file (0600) at $f" >&2
    exit 1
  fi
done
digest=$(cat "$expected")
[[ $digest =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid approved digest' >&2; exit 1; }
tmp=$(mktemp -d "$conf/install.XXXXXXXX")
trap 'rm -f -- "$tmp/launcher"; rmdir -- "$tmp"' EXIT
install -o root -g root -m 0600 "$asset" "$tmp/launcher"
printf '%s  %s\n' "$digest" "$tmp/launcher" | sha256sum --check --strict --status || {
  echo 'Launcher SHA-256 mismatch' >&2
  exit 1
}
if [[ $action == install ]]; then
  # The operator must first stop timers and all processes under the old identity.
  if pgrep -u muaddib >/dev/null; then echo 'Stop all muaddib processes first' >&2; exit 1; fi
  for timer in muaddib-{scrape,scrape-light,coverage-audit}.timer; do
    if systemctl is-active --quiet "$timer"; then echo "Stop $timer first" >&2; exit 1; fi
  done
fi
if ! docker info --format '{{range $k,$v := .Runtimes}}{{println $k}}{{end}}' | grep -Fx runsc >/dev/null; then
  echo 'Register runsc before enabling the launcher. See scripts/install-gvisor.sh.' >&2
  exit 1
fi
getent group muaddib-submit >/dev/null || groupadd --system muaddib-submit
install -d -m 0755 /usr/local/libexec
install -d -m 0700 "$conf"
touch "$conf/lock"
if [[ $action == stage ]]; then touch "$conf/staged"; fi
if [[ $action != update && ! -f $conf/profile ]]; then
  # Resolve the current profile as the unprivileged operator. Do not source .env.
  dns=$(runuser -u ubuntu -- node --env-file-if-exists=.env -e '
    const s = require("./src/sandbox");
    const e = process.env;
    if (e.MUADDIB_MONITOR_CANARY?.toLowerCase() === "false" ||
        !s.resolveSandboxRuntime(e, true).useGvisor ||
        (e.MUADDIB_GVISOR_LOG_DIR || "/var/log/runsc").replace(/\/$/, "") !== "/var/log/runsc") {
      console.error("Expected gvisor, canaries enabled and /var/log/runsc");
      process.exit(1);
    }
    process.stdout.write(s.resolveSandboxUpstreamDns());
  ')
  [[ $dns =~ ^[0-9.]+$ ]]
  printf 'SLOTS=1\nUPSTREAM_DNS=%s\n' "$dns" > "$conf/profile"
fi
configure_clients() {
if id -nG muaddib | tr ' ' '\n' | grep -Fx docker >/dev/null; then
  [[ $action == install ]]
  gpasswd -d muaddib docker
fi
if id -nG muaddib | tr ' ' '\n' | grep -Ex 'docker|muaddib-submit' >/dev/null; then exit 1; fi
if runuser -u muaddib -- test -w /run/docker.sock; then echo 'Docker socket still writable' >&2; exit 1; fi
for unit in monitor scrape scrape-light coverage-audit; do
  dir="$units/muaddib-$unit.service.d"
  install -d -m 0755 "$dir"
  policy=offline
  if [[ $unit == monitor ]]; then policy=monitor; fi
  install -m 0644 "deploy/launcher-$policy.conf" "$dir/launcher.conf"
done
}
install -m 0644 deploy/muaddib-launcher.{socket,service} deploy/muaddib-sandbox.slice "$units/"
# Published traces: read by the monitor (group muaddib-submit), never a link.
[[ ! -L /var/lib/muaddib-launcher-traces ]]
install -d -o root -g muaddib-submit -m 0750 /var/lib/muaddib-launcher-traces
exec 9<>"$conf/lock"
lock_or_stop
pin=$(docker image inspect --format '{{.Id}}' muaddib-sandbox)
[[ $pin =~ ^sha256:[0-9a-f]{64}$ ]]
if [[ $action == update || ( $action == install && -e $conf/staged ) || $restage == 1 ]]; then
  [[ $(cat "$conf/image") == "$pin" ]]
fi
printf '%s\n' "$pin" > "$conf/image.new"
mv -f "$conf/image.new" "$conf/image"
if [[ ! -f $bin || -L $bin || $(stat -c '%u:%g:%a:%h' "$bin") != 0:0:755:1 ]] || ! cmp -s "$tmp/launcher" "$bin"; then
  if [[ -f $bin ]]; then cp -p "$bin" "$bin.previous"; fi
  install -o root -g root -m 0755 "$tmp/launcher" "$bin.new"
  printf '%s  %s\n' "$digest" "$bin.new" | sha256sum --check --strict --status
  mv -f "$bin.new" "$bin"
fi
if [[ $action != stage ]]; then configure_clients; fi
systemctl daemon-reload
# The slice of all the sandbox containers, with its memory limit, before the launcher starts.
systemctl enable --now muaddib-sandbox.slice
[[ $(systemctl show -p MemoryMax --value muaddib-sandbox.slice) =~ ^[0-9]+$ ]] || {
  echo 'muaddib-sandbox.slice has no numeric MemoryMax' >&2
  exit 1
}
systemctl enable --now muaddib-launcher.socket
# What the service runs, not what is on disk: a run stopped before the restart leaves the new file
# there with the old launcher still in service.
runs_approved() {
  local pid
  pid=$(systemctl show -p MainPID --value muaddib-launcher.service)
  [[ $pid =~ ^[1-9][0-9]*$ ]] && printf '%s  %s\n' "$digest" "/proc/$pid/exe" | sha256sum --check --strict --status 2>/dev/null
}
runs_approved || systemctl restart muaddib-launcher.service
systemctl is-active --quiet muaddib-launcher.socket
systemctl is-active --quiet muaddib-launcher.service
runs_approved || { echo 'muaddib-launcher.service does not run the approved launcher' >&2; exit 1; }
if [[ $action == install ]]; then rm -f -- "$conf/staged"; fi
flock -u 9
if (( activate )); then
  install -D -m 0644 deploy/launcher-monitor.conf "$pilot"
  systemctl daemon-reload
  systemctl restart muaddib-monitor
  systemctl is-active --quiet muaddib-monitor
fi
echo "Launcher ready. Verify the monitor and scheduled jobs after startup."
