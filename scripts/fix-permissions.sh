#!/bin/bash
# Run as root on an already trusted checkout, including after npm ci.
set -euo pipefail
umask 027
fail() { echo "[permissions] $*" >&2; exit 1; }
cd "${1:-/opt/muaddib}"
[[ $EUID == 0 && $(pwd -P) == /opt/muaddib && -d .git ]] || fail "expected /opt/muaddib checkout"
command -v setfacl >/dev/null || fail "install the acl package"
id ubuntu >/dev/null
id muaddib >/dev/null

runtime=(data logs archive src/ioc/data .muaddib)
for d in .git src src/ioc "${runtime[@]}"; do
  [[ ! -L "$d" && ( ! -e "$d" || -d "$d" ) ]] || fail "invalid directory: $d"
done
# Do not follow links or enter any service-writable directory, including its contents.
checkout() {
  find -P . -xdev \( -path ./.git -o -path ./data -o -path ./logs -o -path ./archive \
    -o -path ./src/ioc/data -o -path ./.muaddib \) -prune -o "$@"
}
# A hard-linked inode could also belong to a different tree.
links=$(checkout -type f -links +1 -print -quit)
[[ -z "$links" ]] || fail "unexpected hard link: $links"
links=$(find .git -xdev \( -type l -o \( -type f -links +1 \) \) -print -quit)
[[ -z "$links" ]] || fail "unexpected link in .git"

# Remove access AND inherited ACLs. Setgid keeps the read group on future pulls.
checkout -type l -exec chown -h ubuntu:muaddib -- {} +
checkout \( -type f -o -type d \) -exec chown ubuntu:muaddib -- {} +
checkout \( -type f -o -type d \) -exec setfacl -b -- {} +
checkout -type d -exec setfacl -k -- {} +
checkout \( -type f -o -type d \) -exec chmod u+rwX,g=rX,o=,ug-s -- {} +
checkout -type d -exec chmod g+s -- {} +
find .git -xdev -exec chown ubuntu:ubuntu -- {} +
find .git -xdev -exec setfacl -b -- {} +
find .git -xdev -type d -exec setfacl -k -- {} +
find .git -xdev -exec chmod u+rwX,go=,ug-s -- {} +

# Keep ubuntu able to update tracked data files. Never recursively chmod runtime data.
for d in "${runtime[@]}"; do
  install -d -o muaddib -g muaddib -m 0750 "$d"
  setfacl -b -k -- "$d"
  chmod 0750 "$d"
  setfacl -m u:ubuntu:rwx "$d"
  runuser -u muaddib -- test -w "$d" || fail "not writable: $d"
done
# The workstation pull runs as ubuntu and removes an archive day once it has copied it: that
# needs write access to the day directories, existing (set here) and future (default ACL).
# Run as their owner, on real directories only: root never follows a service-writable path.
runuser -u muaddib -- setfacl -d -m u:ubuntu:rwx archive
runuser -u muaddib -- find -P archive -mindepth 1 -maxdepth 1 -type d \
  -exec setfacl -m u:ubuntu:rwx -- {} +
runuser -u muaddib -- mkdir -p data/daily-stats logs/alerts logs/daily-reports
if [[ -f data/eval-sample.key ]]; then
  runuser -u muaddib -- setfacl -b data/eval-sample.key
  runuser -u muaddib -- chmod 0600 data/eval-sample.key
fi
echo '[permissions] checkout and runtime directories ready'
