#!/bin/bash
# One-time Ubuntu migration. Run from a separately verified copy of the release.
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || exit 1
release=$(cd "$(dirname "$0")/.." && pwd -P)
base=/opt/muaddib
backup=/var/backups/muaddib-access
units=/etc/systemd/system
cleanup=/usr/local/sbin/muaddib-runsc-log-cleanup.sh
services=(muaddib-monitor muaddib-scrape-light muaddib-scrape muaddib-coverage-audit)
cd "$base"
[[ $(pwd -P) == "$base" ]] || exit 1

case "${1:-}" in
  apply)
    # Never overwrite the pre-migration snapshot with an already migrated one.
    command -v getfacl >/dev/null
    mkdir -m 0700 "$backup"
    for d in data logs archive src/ioc/data .muaddib; do
      [[ ! -L "$d" && -d "$d" ]]
      getfacl -p "$d" >> "$backup/runtime.acl"
    done
    for s in "${services[@]}"; do
      cp -p "$units/$s.service" "$backup/"
    done
    touch "$backup/ready"
    bash "$release/scripts/fix-permissions.sh"
    # The cleanup timer uses an installed copy, never the checkout.
    if [[ -e "$units/muaddib-runsc-cleanup.service" ]]; then
      install -o root -g root -m 0755 "$release/deploy/runsc-log-cleanup.sh" "$cleanup"
      install -o root -g root -m 0644 "$release/deploy/muaddib-runsc-cleanup.service" "$units/"
    fi
    for s in "${services[@]}"; do
      install -o root -g root -m 0644 "$release/deploy/$s.service" "$units/"
    done
    systemctl daemon-reload
    if [[ -e "$units/muaddib-runsc-cleanup.service" ]]; then
      execstart=$(systemctl show -p ExecStart --value muaddib-runsc-cleanup.service)
      [[ "$execstart" == *"/bin/bash $cleanup /var/log/runsc 30 2048 "* ]]
      for f in /usr/local /usr/local/sbin "$cleanup" "$units/muaddib-runsc-cleanup.service"; do
        [[ ! -L "$f" && $(stat -c %u "$f") == 0 ]]
        runuser -u muaddib -- test ! -w "$f"
      done
    fi
    ;;
  verify)
    # .git is inaccessible to the service. Check every inode separately as root.
    bad=$(find .git \( ! -user ubuntu -o -perm /0077 \) -print -quit)
    [[ -z "$bad" ]] || { echo "unexpected Git permissions: $bad"; exit 1; }
    bad=$(runuser -u muaddib -- find . \( -path ./.git -o -path ./data -o -path ./logs \
      -o -path ./archive -o -path ./src/ioc/data -o -path ./.muaddib \) -prune -o \
      ! -type l \( -writable -o -user muaddib \) -print -quit)
    [[ -z "$bad" ]] || { echo "unexpected writable path: $bad"; exit 1; }
    # Temporary probes execute with the actual unit identity and mount restrictions.
    probes=()
    clear_probes() {
      for f in "${probes[@]}"; do rm -f -- "$f"; done
      systemctl daemon-reload
    }
    trap clear_probes EXIT
    for s in "${services[@]}"; do
      [[ $(systemctl show "$s" -p User --value) == muaddib ]]
      dir=/run/systemd/system/$s.service.d
      mkdir -p "$dir"
      probe=$(mktemp --suffix=.conf "$dir/90-write-XXXXXXXX")
      probes+=("$probe")
      echo '[Service]' > "$probe"
      paths=$(systemctl show "$s" -p ReadWritePaths --value)
      [[ -n "$paths" ]]
      for d in $paths; do
        case "$d" in
          "$base/data"|"$base/logs"|"$base/archive"|"$base/src/ioc/data"|"$base/.muaddib") ;;
          *) echo "unexpected ReadWritePaths: $d"; exit 1 ;;
        esac
        printf "ExecStartPre=/bin/sh -ec 'p=\$\$(mktemp %s/.check-XXXXXXXX) && rm -- \"\$\$p\"'\n" "$d" >> "$probe"
      done
    done
    systemctl daemon-reload
    for s in "${services[@]}"; do
      systemctl restart "$s"
      [[ $(systemctl show "$s" -p Result --value) == success ]]
      echo "$s: OK"
    done
    systemctl is-active --quiet muaddib-monitor
    ;;
  rollback)
    # Keep the protected checkout, Git metadata and root-owned cleanup copy.
    [[ -f "$backup/ready" ]]
    setfacl --restore="$backup/runtime.acl"
    for s in "${services[@]}"; do
      install -o root -g root -m 0644 "$backup/$s.service" "$units/"
    done
    systemctl daemon-reload
    systemctl restart muaddib-monitor
    ;;
  *) echo 'usage: checkout-access.sh apply|verify|rollback' >&2; exit 2 ;;
esac
