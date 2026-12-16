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
 id) echo 'muaddib docker' ;;
 getent) echo muaddib-submit ;;
 systemctl)
  if [[ "$*" == 'restart muaddib-monitor' && -e /tmp/restart-fail ]]; then exit 1; fi ;;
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
echo fixture > "$asset"
chmod 600 "$asset"
if launcher activate; then exit 1; fi
[[ ! -e $drop && ! -e $conf/profile ]]
sha256sum "$asset" | cut -d' ' -f1 > "$conf/launcher.sha256"
chmod 600 "$conf/launcher.sha256"
echo 'MUADDIB_LAUNCHER=0' > .env
if launcher activate; then exit 1; fi
rm .env
launcher stage
[[ -f $conf/staged && ! -e $drop ]]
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
