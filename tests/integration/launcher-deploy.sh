#!/usr/bin/env bash
# Run only in a fresh container with the checkout mounted read-only.
set -euo pipefail
[[ -f /.dockerenv && -d /fixture/deploy && ! -e /opt/muaddib ]]
mkdir -p /opt/muaddib/{scripts,docker} /tmp/tools /etc/systemd/system
cd /opt/muaddib
cp -r /fixture/deploy .
cp /fixture/scripts/deploy.sh scripts/
echo 'echo permissions >> /tmp/calls' > scripts/fix-permissions.sh
export PATH=/tmp/tools:$PATH
cat >/tmp/tools/mock <<'EOF'
#!/usr/bin/env bash
set -eu
cmd=$(basename "$0")
echo "$cmd $*" >> /tmp/calls
case "$cmd" in
 sudo) exec "$@" ;;
 runuser) shift 3; exec "$@" ;;
 git)
  case "$1" in
   fetch|merge-base|merge|pull) : ;;
   rev-parse)
    if [[ $2 == HEAD && ! -e /tmp/pulled ]]; then echo old; else echo new; fi ;;
   diff) echo package-lock.json; exit 1 ;;
   log) echo commit ;;
   -C) echo tree ;;
   *) exit 88 ;;
  esac
  if [[ $1 == pull || $1 == merge ]]; then touch /tmp/pulled; fi ;;
 docker)
  case "$*" in
   info*) echo runsc ;;
   *docker-tree*) echo tree ;;
   'image inspect'*) printf 'sha256:%064d\n' 1 ;;
   *) exit 88 ;;
  esac ;;
 node) echo 1.1.1.1 ;;
 id) if [[ -e /tmp/migrated ]]; then echo muaddib; else echo 'muaddib docker'; fi ;;
 getent) echo muaddib-submit ;;
 systemctl)
  # The launcher service is a real process: what it runs is read in /proc, as on a host.
  bin=/usr/local/libexec/muaddib-launcher
  pid=$(cat /tmp/launcher.pid 2>/dev/null || echo 0)
  if [[ -e /tmp/stuck && "$*" == 'restart muaddib-launcher.service' ]]; then exit 0; fi
  case "$*" in
   'show -p MainPID --value muaddib-launcher.service') echo "$pid" ;;
   'enable --now muaddib-launcher.socket') if [[ -e /tmp/cut ]]; then exit 1; fi ;;
   're'*' muaddib-launcher.service'|'stop '*' muaddib-launcher.service')
    if [[ $pid != 0 ]]; then kill -9 "$pid"; echo 0 > /tmp/launcher.pid; pid=0; fi ;;
  esac
  if [[ "$*" =~ ^(re)?start\ muaddib-launcher.service$ && $pid == 0 ]]; then
    (exec "$bin" -c 'kill -STOP $$') </dev/null >/dev/null 2>&1 9>&- &
    echo $! > /tmp/launcher.pid
    until [[ $(readlink "/proc/$!/exe") == "$bin" ]]; do kill -0 $!; done
  fi
  if [[ "$*" == 'restart muaddib-monitor' && -e /tmp/restart-fail ]]; then exit 1; fi
  # The memory limit of the sandbox slice, as systemd reports it (/tmp/envelope-max overrides).
  if [[ "$*" == 'show -p MemoryMax --value muaddib-sandbox.slice' ]]; then cat /tmp/envelope-max 2>/dev/null || echo 1992294400; fi
  if [[ $1 == show && $2 == -p && $3 == ExecMainStartTimestamp ]]; then echo @1700000000; fi ;;
 npm|sleep) : ;;
 *) exit 88 ;;
esac
EOF
chmod +x /tmp/tools/mock
for cmd in sudo runuser git docker node id getent systemctl npm sleep; do ln -s mock "/tmp/tools/$cmd"; done
conf=/etc/muaddib-launcher
drop=/etc/systemd/system/muaddib-monitor.service.d/launcher-pilot.conf
launcher() { bash deploy/install-launcher.sh "$1"; }
for script in scripts/deploy.sh deploy/auto-update.sh; do
  rm -f /tmp/pulled
  for state in changed unchanged; do
    : >/tmp/calls
    bash "$script"
    grep -qx permissions /tmp/calls
    if [[ $state == changed ]]; then
      grep -qx 'systemctl restart muaddib-monitor' /tmp/calls
      grep -q '^npm ci' /tmp/calls
    elif grep -q '^systemctl restart' /tmp/calls; then exit 1; fi
    if grep -Eq '^systemctl .*launcher|^docker info|^id |^getent ' /tmp/calls; then exit 1; fi
    [[ ! -e $conf && ! -e $drop && ! -e /usr/local/libexec/muaddib-launcher ]]
    [[ ! -e /etc/systemd/system/muaddib-monitor.service.d/launcher.conf ]]
    echo "PASS inert $script $state"
  done
done
# getent is mocked (the group "exists"): create it for real, as install-launcher.sh does on a host.
groupadd --system muaddib-submit
mkdir -m 700 "$conf"
asset=$conf/muaddib-launcher-linux-amd64
cp /usr/bin/bash "$asset"
chmod 600 "$asset"
if launcher activate; then exit 1; fi
[[ ! -e $drop && ! -e $conf/profile ]]
sha256sum "$asset" | cut -d' ' -f1 > "$conf/launcher.sha256"
chmod 600 "$conf/launcher.sha256"
echo 'MUADDIB_LAUNCHER=0' > .env
if launcher activate; then exit 1; fi
rm .env
# A sandbox slice without a numeric memory limit stops the installation before the launcher
# starts: Docker would create the slice on the fly, without a limit.
echo infinity > /tmp/envelope-max
: >/tmp/calls
if launcher stage; then exit 1; fi
if grep -q 'muaddib-launcher.service' /tmp/calls; then exit 1; fi
rm -f /tmp/envelope-max "$conf/profile" "$conf/staged"
: >/tmp/calls
launcher stage
[[ -f $conf/staged && ! -e $drop ]]
# A busy lock: exit 75 with a message, nothing started or restarted.
printf '#!/usr/bin/env bash\nexit 1\n' > /tmp/tools/flock
chmod +x /tmp/tools/flock
hash -r
mv /tmp/calls /tmp/calls.stage
rm "$conf/staged"
rc=0
launcher update 2>/tmp/busy || rc=$?
[[ $rc == 75 ]]
grep -q 'Launcher lock busy' /tmp/busy
if grep -qE '^systemctl .*(start|enable)' /tmp/calls; then exit 1; fi
rm /tmp/tools/flock
hash -r
echo 'PASS busy launcher lock'
# Stopped between the new binary and the restart of the service: the next run must end with the
# new launcher in service, not only on disk. One more run restarts nothing.
approved() { cmp -s "/proc/$(cat /tmp/launcher.pid)/exe" "$asset"; }
touch /tmp/migrated
approved
echo new >> "$asset"
sha256sum "$asset" | cut -d' ' -f1 > "$conf/launcher.sha256"
touch /tmp/cut
if launcher update; then exit 1; fi
rm /tmp/cut
cmp /usr/local/libexec/muaddib-launcher "$asset"
if approved; then exit 1; fi
# A restart that leaves the old one in service is an error, never "ready".
touch /tmp/stuck
if launcher update; then exit 1; fi
rm /tmp/stuck
launcher update
approved || { echo 'FAIL the old launcher is still in service'; exit 1; }
pid=$(cat /tmp/launcher.pid)
launcher update
[[ $(cat /tmp/launcher.pid) == "$pid" ]]
echo 'PASS launcher in service after an interrupted update'
rm /tmp/migrated
rm -r /etc/systemd/system/muaddib-{monitor,scrape,scrape-light,coverage-audit}.service.d
touch "$conf/staged"
mv /tmp/calls.stage /tmp/calls
cmp /etc/systemd/system/muaddib-sandbox.slice deploy/muaddib-sandbox.slice
grep -qx 'MemoryMax=1900M' deploy/muaddib-sandbox.slice
slice=$(grep -nx 'systemctl enable --now muaddib-sandbox.slice' /tmp/calls | cut -d: -f1)
service=$(grep -nE '^systemctl (start|restart) muaddib-launcher.service$' /tmp/calls | cut -d: -f1)
[[ -n $slice && -n $service && $slice -lt $service ]]
echo 'PASS sandbox slice before the launcher'
[[ ! -L /var/lib/muaddib-launcher-traces && $(stat -c '%U:%G:%a' /var/lib/muaddib-launcher-traces) == root:muaddib-submit:750 ]]
launcher activate
cmp "$drop" deploy/launcher-monitor.conf
grep -qx 'Environment=MUADDIB_LAUNCHER=1' "$drop"
launcher update
[[ -f $drop && ! -e $(dirname "$drop")/launcher.conf ]]
if launcher unstage; then exit 1; fi
if launcher install; then exit 1; fi
[[ -e $drop ]]
: >/tmp/calls
launcher deactivate
[[ ! -e $drop && ! -e $conf/profile ]]
if grep -q '^gpasswd' /tmp/calls; then exit 1; fi
grep -qx 'systemctl restart muaddib-monitor' /tmp/calls
grep -qx 'systemctl stop muaddib-launcher.socket muaddib-launcher.service' /tmp/calls
echo 'PASS staged pilot and rollback'
: >/tmp/calls
touch /tmp/restart-fail
if launcher activate; then exit 1; fi
[[ -f $drop ]]
rm /tmp/restart-fail
launcher deactivate
launcher activate
grep -qx 'systemctl restart muaddib-monitor' /tmp/calls
[[ -f $drop ]]
launcher deactivate
mkdir -p "$(dirname "$drop")"
touch "$(dirname "$drop")/launcher.conf"
if launcher deactivate; then exit 1; fi
if launcher update; then exit 1; fi
[[ -f $(dirname "$drop")/launcher.conf ]]
echo 'PASS one-step pilot and migration guard'
