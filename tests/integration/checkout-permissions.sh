#!/bin/bash
# Run only inside a disposable Linux container with git, sudo, acl and both accounts.
set -euo pipefail
test -f /.dockerenv && test "$(id -u)" = 0 && test ! -e /opt/muaddib || exit 77
base=/opt/muaddib
mkdir -p "$base"/{scripts,deploy,docker,node_modules/.bin,src/ioc/data,.muaddib,data,logs,archive}
cp scripts/{deploy,fix-permissions}.sh "$base/scripts/"
cp deploy/{auto-update,refresh-sandbox-image,runsc-log-cleanup}.sh "$base/deploy/"
cp deploy/muaddib-runsc-cleanup.{service,timer} "$base/deploy/"
cd "$base"
git init -q
touch .git/hooks/test docker/Dockerfile node_modules/lib.js package.json data/eval-sample.key
chmod +x .git/hooks/test
ln -s ../lib.js node_modules/.bin/tool
chown -R ubuntu:muaddib .
chmod -R g+w .
setfacl -Rm u:muaddib:rwX .
setfacl -m g::rwx,u:muaddib:rwx,m::rw- package.json
setfacl -dm u:muaddib:rwx .
setfacl -dm u:muaddib:rwx .git/hooks scripts
chown muaddib data/eval-sample.key
chmod 755 data/eval-sample.key
as_service() { runuser -u muaddib -- "$@"; }
as_service test -w scripts/deploy.sh
bash scripts/fix-permissions.sh
if as_service test -w scripts/deploy.sh; then echo 'checkout still writable'; exit 1; fi
for f in . scripts scripts/deploy.sh docker package.json node_modules/lib.js; do
  as_service test -r "$f"
  ! as_service test -w "$f" || exit 1
  ! getfacl -cp "$f" | grep -q 'user:muaddib:' || exit 1
done
for f in .git .git/config .git/hooks .git/hooks/test; do
  runuser -u ubuntu -- test -w "$f"
  ! as_service test -w "$f" || exit 1
done
test -x .git/hooks/test
if test -x package.json; then echo 'file became executable'; exit 1; fi
test -L node_modules/.bin/tool
test "$(stat -c %a data/eval-sample.key)" = 600
for d in data logs archive src/ioc/data .muaddib; do
  as_service touch "$d/keep"
done
bash scripts/fix-permissions.sh
runuser -u ubuntu -- touch scripts/new-file
! as_service test -w scripts/new-file || exit 1
test -f .muaddib/keep
mkdir -p /etc/systemd/system /var/backups
cp /work/deploy/muaddib-*.service /etc/systemd/system/
cat > /usr/local/bin/systemctl <<'EOF'
#!/bin/bash
echo "$*" >> /tmp/unit-calls
case "$*" in
  *ExecStart*) echo 'argv[]=/bin/bash /usr/local/sbin/muaddib-runsc-log-cleanup.sh /var/log/runsc 30 2048 ;' ;;
  *ReadWritePaths*) echo '/opt/muaddib/data /opt/muaddib/logs' ;;
  *User*) echo muaddib ;;
  *Result*) echo success ;;
esac
EOF
chmod +x /usr/local/bin/systemctl
helper=/work/deploy/checkout-access.sh
bash "$helper" apply
test "$(stat -c '%U:%a' /usr/local/sbin/muaddib-runsc-log-cleanup.sh)" = root:755
bash "$helper" verify
test "$(grep -c '^restart ' /tmp/unit-calls)" = 4
chmod g+w scripts/deploy.sh
if bash "$helper" verify; then echo 'writable script ignored'; exit 1; fi
bash scripts/fix-permissions.sh
bash "$helper" rollback
! as_service test -w scripts/deploy.sh || exit 1
mv archive saved-archive
ln -s scripts archive
if bash scripts/fix-permissions.sh; then echo 'unexpected symlink accepted'; exit 1; fi
! as_service test -w scripts || exit 1
echo 'PASS checkout permissions'
