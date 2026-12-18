#!/bin/sh
PACKAGE="$1"
MODE="${2:-permissive}"
# Optional exact version to install. Without it `npm install <name>` resolves the
# registry's `latest` tag at run time, which is not necessarily the version that was
# scanned (a release outside the latest line, or a newer publish since the scan).
VERSION="${3:-}"

if [ -z "$PACKAGE" ]; then
  echo "Usage: sandbox-runner.sh <package-name> [permissive|strict] [version]" >&2
  exit 1
fi
INSTALL_SPEC="$PACKAGE"
if [ -n "$VERSION" ]; then
  # Defense in depth (the host validates too): the spec is interpolated into `sh -c`.
  case "$VERSION" in
    *[!0-9A-Za-z.+-]*) echo "[SANDBOX] invalid version: refusing to run" >&2; exit 1 ;;
  esac
  INSTALL_SPEC="$PACKAGE@$VERSION"
fi

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
START_MS=$(date +%s%3N 2>/dev/null || echo 0)

# ══════════════════════════════════════════════════════════════
# PHASE 0.5: Docker camouflage — anti-sandbox evasion (T1497.001)
# Modern malware detects Docker before executing (/.dockerenv,
# /proc/1/cgroup, hex hostname, low uptime, empty home).
# If detected → stays dormant → sandbox score 0 → false negative.
# ══════════════════════════════════════════════════════════════

# ── 0.5a. Remove Docker fingerprint files ──
rm -f /.dockerenv 2>/dev/null || true

# ── 0.5b. Realistic bash_history (credible developer activity) ──
cat > /home/sandboxuser/.bash_history << 'HIST'
cd ~/projects/my-app
git pull origin main
npm install
npm test
code .
git status
git add -A && git commit -m "fix: update deps"
npm run build
ls -la
cat package.json
HIST
chown sandboxuser:sandboxuser /home/sandboxuser/.bash_history

# ── 0.5c. Fake project directory (developer workstation illusion) ──
mkdir -p /home/sandboxuser/projects/my-app
cat > /home/sandboxuser/projects/my-app/package.json << 'EOF'
{"name":"my-app","version":"2.1.0","main":"index.js","scripts":{"start":"node index.js","test":"jest"}}
EOF
chown -R sandboxuser:sandboxuser /home/sandboxuser/projects

# ── 0.5d. Realistic home directory structure ──
# An empty home is a strong sandbox signal. Real dev machines have these dirs.
mkdir -p /home/sandboxuser/.config /home/sandboxuser/.local/share \
  /home/sandboxuser/Downloads /home/sandboxuser/Documents \
  /home/sandboxuser/.vscode
chown -R sandboxuser:sandboxuser /home/sandboxuser/.config \
  /home/sandboxuser/.local /home/sandboxuser/Downloads \
  /home/sandboxuser/Documents /home/sandboxuser/.vscode

# ══════════════════════════════════════════════════════════════
# PHASE 0.6: Libfaketime setup (cross-process time acceleration)
# Accelerates C-level timers (nanosleep, clock_gettime, gettimeofday)
# for ALL child processes (Python, bash, etc.) — complements preload.js
# which only patches JS-level timers in Node.js.
# ══════════════════════════════════════════════════════════════

LIBFAKETIME_PATH="/usr/lib/faketime/libfaketime.so.1"
[ ! -f "$LIBFAKETIME_PATH" ] && LIBFAKETIME_PATH="/usr/local/lib/faketime/libfaketime.so.1"
[ ! -f "$LIBFAKETIME_PATH" ] && LIBFAKETIME_PATH=""

if [ -n "$MUADDIB_FAKETIME" ] && [ -n "$LIBFAKETIME_PATH" ]; then
  export LD_PRELOAD="$LIBFAKETIME_PATH"
  export FAKETIME="$MUADDIB_FAKETIME"
  export DONT_FAKE_MONOTONIC=1
  export FAKETIME_NO_CACHE=1
  echo "[SANDBOX] libfaketime active: FAKETIME=$FAKETIME" >&2
fi
# Clean up internal vars (don't expose sandbox internals to the package)
unset MUADDIB_FAKETIME MUADDIB_FAKETIME_ACTIVE

# ══════════════════════════════════════════════════════════════
# PHASE 1: Root-privileged setup (iptables, tcpdump, filesystem snapshot)
# Runs as root to access raw sockets and kernel netfilter.
# ══════════════════════════════════════════════════════════════

# ── 0. Strict mode: iptables rules (requires root + NET_ADMIN) ──
if [ "$MODE" = "strict" ]; then
  echo "[SANDBOX] STRICT MODE — blocking non-essential network..." >&2
  # Allow loopback
  iptables -A OUTPUT -o lo -j ACCEPT
  # Allow DNS (UDP 53)
  iptables -A OUTPUT -p udp --dport 53 -j ACCEPT
  # Allow registry.npmjs.org (resolve + allow)
  REGISTRY_IPS=$(nslookup registry.npmjs.org 2>/dev/null | grep -E '^Address:' | tail -n+2 | awk '{print $2}')
  for ip in $REGISTRY_IPS; do
    iptables -A OUTPUT -d "$ip" -p tcp --dport 443 -j ACCEPT
  done
  # Log + reject everything else
  iptables -A OUTPUT -j LOG --log-prefix "BLOCKED: "
  iptables -A OUTPUT -j REJECT
  echo "[SANDBOX] iptables rules applied." >&2
fi

# ── 0b. Mock network: DNS proxy + HTTP/HTTPS honeypot (T1071/T1041 behavioral capture) ──
# Runs in all modes (permissive + strict, gVisor + runc).
# Safe domains (npm, GitHub, CDNs) are forwarded to the real upstream DNS.
# Non-safe domains resolve to 127.0.0.2 where HTTP/HTTPS honeypots capture requests.
# This allows the sandbox to observe network INTENT without real outbound traffic.
# The host passes --dns 127.0.0.1 (the root filesystem is read-only, so this script cannot
# rewrite /etc/resolv.conf) and the real upstream in MUADDIB_UPSTREAM_DNS. Without it (older
# host), fall back to the first non-loopback nameserver of resolv.conf.
UPSTREAM_DNS="${MUADDIB_UPSTREAM_DNS:-}"
unset MUADDIB_UPSTREAM_DNS
[ -z "$UPSTREAM_DNS" ] && UPSTREAM_DNS=$(grep '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}' | grep -v '^127\.' | head -1)
[ -z "$UPSTREAM_DNS" ] && UPSTREAM_DNS="8.8.8.8"

# ── Temporarily disable libfaketime for mock network infrastructure ──
# Mock network (openssl + mock-network.js) is sandbox infrastructure, NOT the target.
# libfaketime's x1000 speed multiplier would:
#   - make openssl generate certs with future timestamps
#   - make DNS forward timeouts expire in <3ms instead of 3s
#   - make the ready-check sleep 0.5 complete in <0.5ms
# This is why runs 2/3 (with libfaketime) fail: mock can't start in time.
_SAVED_LD_PRELOAD="${LD_PRELOAD}"
_SAVED_FAKETIME="${FAKETIME}"
_SAVED_DONT_FAKE="${DONT_FAKE_MONOTONIC}"
_SAVED_FT_NOCACHE="${FAKETIME_NO_CACHE}"
unset LD_PRELOAD FAKETIME DONT_FAKE_MONOTONIC FAKETIME_NO_CACHE

# Generate per-session mock CA for HTTPS interception (unique each run).
# The CA is added to the system SSL bundle so curl/wget/python trust it.
# Node.js gets it via NODE_EXTRA_CA_CERTS.
echo "[SANDBOX] Generating mock TLS CA..." >&2
# OpenSSL 3.x outputs info messages to STDOUT (not stderr) — must suppress both
# to prevent pollution of the container stdout that carries the JSON report.
openssl genrsa -out /tmp/mock-ca-key.pem 2048 >/dev/null 2>&1
openssl req -new -x509 -key /tmp/mock-ca-key.pem -out /tmp/mock-ca.pem \
  -days 1 -subj "/O=Internet Security Research Group/CN=ISRG Root X2" >/dev/null 2>&1
openssl genrsa -out /tmp/mock-server-key.pem 2048 >/dev/null 2>&1
# Default cert for TLS connections without SNI header
# Note: first openssl stdout is piped (CSR), second needs >/dev/null for info messages
openssl req -new -key /tmp/mock-server-key.pem -subj "/CN=localhost" 2>/dev/null | \
  openssl x509 -req -CA /tmp/mock-ca.pem -CAkey /tmp/mock-ca-key.pem \
    -CAcreateserial -days 1 -out /tmp/mock-cert-default.pem >/dev/null 2>&1
# Trust the CA system-wide: append to SSL bundle (read-only FS → copy to /tmp)
cat /etc/ssl/certs/ca-certificates.crt /tmp/mock-ca.pem > /tmp/mock-ca-bundle.pem 2>/dev/null
export SSL_CERT_FILE=/tmp/mock-ca-bundle.pem
export NODE_EXTRA_CA_CERTS=/tmp/mock-ca.pem

# Start mock-network.js WITHOUT libfaketime (it inherits the current unset state)
echo "[SANDBOX] Starting mock network (upstream DNS: $UPSTREAM_DNS)..." >&2
MUADDIB_UPSTREAM_DNS=$UPSTREAM_DNS node /opt/mock-network.js >/dev/null 2>&1 &
MOCK_NET_PID=$!
# Wait for mock servers to be ready (DNS + HTTP + HTTPS)
# 10 iterations × 0.5s = 5s max (gVisor I/O overhead can delay Node.js cold start)
for _i in 1 2 3 4 5 6 7 8 9 10; do
  [ -f /tmp/mock-network-ready ] && break
  sleep 0.5
done
MOCK_STARTED=false
MOCK_DNS_IN_PATH=false
if [ -f /tmp/mock-network-ready ]; then
  MOCK_STARTED=true
  # Already in place when the host passed --dns 127.0.0.1; otherwise try (fails on a
  # read-only root filesystem) and report what the resolver really is.
  grep -q '^nameserver 127\.0\.0\.1' /etc/resolv.conf 2>/dev/null || echo "nameserver 127.0.0.1" > /etc/resolv.conf 2>/dev/null
  if [ "$(grep '^nameserver' /etc/resolv.conf 2>/dev/null | head -1 | awk '{print $2}')" = "127.0.0.1" ]; then
    MOCK_DNS_IN_PATH=true
    echo "[SANDBOX] Mock network active - DNS goes through the mock (127.0.0.1)." >&2
  else
    echo "[SANDBOX] Mock network started but NOT in the DNS path (resolv.conf not writable, no --dns from host): queries go to the real resolver." >&2
  fi
else
  if [ "$(grep '^nameserver' /etc/resolv.conf 2>/dev/null | head -1 | awk '{print $2}')" = "127.0.0.1" ]; then
    echo "[SANDBOX] Mock network failed to start - the resolver points to it: no DNS in this run." >&2
  else
    echo "[SANDBOX] Mock network failed to start — using real DNS." >&2
  fi
  # Log why it failed (cert files missing? node crash?)
  [ ! -f /tmp/mock-ca.pem ] && echo "[SANDBOX] DIAG: mock-ca.pem missing (openssl failed)" >&2
  [ ! -f /tmp/mock-server-key.pem ] && echo "[SANDBOX] DIAG: mock-server-key.pem missing" >&2
  [ ! -f /tmp/mock-cert-default.pem ] && echo "[SANDBOX] DIAG: mock-cert-default.pem missing" >&2
  kill "$MOCK_NET_PID" 2>/dev/null
  MOCK_NET_PID=""
fi

# ── Restore libfaketime for the target package (npm install + entry point) ──
if [ -n "$_SAVED_LD_PRELOAD" ]; then
  export LD_PRELOAD="$_SAVED_LD_PRELOAD"
  export FAKETIME="$_SAVED_FAKETIME"
  export DONT_FAKE_MONOTONIC="$_SAVED_DONT_FAKE"
  export FAKETIME_NO_CACHE="$_SAVED_FT_NOCACHE"
fi
unset _SAVED_LD_PRELOAD _SAVED_FAKETIME _SAVED_DONT_FAKE _SAVED_FT_NOCACHE

# ── 1. Filesystem snapshot BEFORE install ──
echo "[SANDBOX] Snapshot filesystem before install..." >&2
cp /opt/fs-baseline.txt /tmp/fs-before.txt

# ── 2. tcpdump: separate captures for DNS, HTTP, TLS (requires root + NET_RAW) ──
# gVisor mode: skip tcpdump — gVisor captures network at kernel level via --log-packets.
# tcpdump requires AF_PACKET which gVisor does not fully support.
if [ -z "$MUADDIB_GVISOR" ]; then
  echo "[SANDBOX] Starting network capture..." >&2
  tcpdump -i any -nn 'port 53' -l > /tmp/dns.log 2>/dev/null &
  DNS_PID=$!
  tcpdump -i any -nn -A 'tcp port 80' -l > /tmp/http.log 2>/dev/null &
  HTTP_PID=$!
  tcpdump -i any -nn 'tcp port 443' -l > /tmp/tls.log 2>/dev/null &
  TLS_PID=$!
  tcpdump -i any -nn 'not port 53 and not port 80 and not port 443' -l > /tmp/other.log 2>/dev/null &
  OTHER_PID=$!
  sleep 1
else
  # The runtime records packets only when runsc runs with --log-packets; the host reports
  # whether any runtime trace was actually found (sandbox/index.js).
  echo "[SANDBOX] gVisor mode - network capture delegated to the runtime (runsc --log-packets), checked on host." >&2
fi

# ══════════════════════════════════════════════════════════════
# PHASE 2: Unprivileged install (su sandboxuser)
# npm install runs as sandboxuser with strace for syscall tracing.
# strace can trace child processes without SYS_PTRACE (parent→child).
# ══════════════════════════════════════════════════════════════

# ── 2b. CI environment simulation — random profile per run ──
# Simulate CI to trigger CI-aware malware. Only one CI provider per run
# (setting all simultaneously is detectable — no real CI does that).
echo "[SANDBOX] Simulating CI environment..." >&2
CI_PROFILE=$((RANDOM % 4))
export CI=true
case $CI_PROFILE in
  0) export GITHUB_ACTIONS=true ;;
  1) export GITLAB_CI=true ;;
  2) export TRAVIS=true ;;
  3) export CIRCLECI=true ;;
esac

# ── 2c. Canary tokens (honeypots) ──
# Dynamic tokens are injected by sandbox/index.js via Docker -e flags.
# Static fallbacks below are project-specific (NOT AWS doc examples — ANSSI audit m4).
# If exfiltrated via network/DNS/files, sandbox.js detects the theft.
export GITHUB_TOKEN="${GITHUB_TOKEN:-ghp_mD9kX3pL7vR1wN5qT8yB2cF4hJ6sA0eU3iO9gK}"
export NPM_TOKEN="${NPM_TOKEN:-npm_7f3e8a2d1b9c4f6e0d5a7b3c8f1e2d4a9b6c0d5e}"
export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-AKIAMDB7X9R2K4P1N5Q3}"
export AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-mDb8xR3kP7vN2qT5yW1cF9hJ4sA6eU0iO3gK7nL}"
export SLACK_WEBHOOK_URL="${SLACK_WEBHOOK_URL:-https://hooks.example.com/services/TCANARY/BCANARY/canary-slack-token}"
export DISCORD_WEBHOOK_URL="${DISCORD_WEBHOOK_URL:-https://discord.com/api/webhooks/000000000000000000/abcdefghijklmnopqrstuvwxyz}"

# ── 2d. Honey environment — write canary files to sandboxuser home ──
# Realistic credential files trap malware that reads sensitive paths.
# Content is injected via Docker -e from canary-tokens.js (dynamic per session).
HONEY_HOME="/home/sandboxuser"
if [ -n "$CANARY_ENV_CONTENT" ]; then
  printf '%b' "$CANARY_ENV_CONTENT" > "$HONEY_HOME/.env"
  chown sandboxuser:sandboxuser "$HONEY_HOME/.env"
fi
if [ -n "$CANARY_NPMRC_CONTENT" ]; then
  printf '%b' "$CANARY_NPMRC_CONTENT" > "$HONEY_HOME/.npmrc"
  chown sandboxuser:sandboxuser "$HONEY_HOME/.npmrc"
fi
if [ -n "$CANARY_AWS_CONTENT" ]; then
  mkdir -p "$HONEY_HOME/.aws"
  printf '%b' "$CANARY_AWS_CONTENT" > "$HONEY_HOME/.aws/credentials"
  chown -R sandboxuser:sandboxuser "$HONEY_HOME/.aws"
fi
if [ -n "$CANARY_SSH_KEY" ]; then
  mkdir -p "$HONEY_HOME/.ssh"
  printf '%b' "$CANARY_SSH_KEY" > "$HONEY_HOME/.ssh/id_rsa"
  chmod 600 "$HONEY_HOME/.ssh/id_rsa"
  chown -R sandboxuser:sandboxuser "$HONEY_HOME/.ssh"
fi
if [ -n "$CANARY_GITCONFIG" ]; then
  printf '%b' "$CANARY_GITCONFIG" > "$HONEY_HOME/.gitconfig"
  chown sandboxuser:sandboxuser "$HONEY_HOME/.gitconfig"
fi
# Every file whose content was given must exist: reported to the host (honey_status), which
# does not read a run without its honey files as clean.
HONEY_STATUS=ok
for _h in ".env:$CANARY_ENV_CONTENT" ".npmrc:$CANARY_NPMRC_CONTENT" ".aws/credentials:$CANARY_AWS_CONTENT" ".ssh/id_rsa:$CANARY_SSH_KEY" ".gitconfig:$CANARY_GITCONFIG"; do
  _f="${_h%%:*}"
  if [ -n "${_h#*:}" ] && [ ! -s "$HONEY_HOME/$_f" ]; then
    [ "$HONEY_STATUS" = ok ] && HONEY_STATUS=missing
    HONEY_STATUS="$HONEY_STATUS $_f"
  fi
done
unset _h _f
# Clean up canary content env vars (don't leak them to the package process)
unset CANARY_ENV_CONTENT CANARY_NPMRC_CONTENT CANARY_AWS_CONTENT CANARY_SSH_KEY CANARY_GITCONFIG
echo "[SANDBOX] Honey environment: $HONEY_STATUS" >&2

# The home tmpfs is mounted owned by root (runc): npm could not create ~/.npm and every
# install failed with EACCES before the package was fetched. A real home belongs to its user.
# Only after the honey files: with --cap-drop=ALL, root cannot write in a directory it does
# not own.
chown sandboxuser:sandboxuser /home/sandboxuser

# ── 2e. Preload injection — deferred to entry point (phase 3b) ──
# NODE_OPTIONS='--require /opt/preload.js' monkey-patches http/https/net/dns.
# Enabling it during npm install causes timeouts (hundreds of wrapped network calls).
# tcpdump already captures install-phase network; preload targets runtime behavior.

# ── 3a. Platform fields of the analysed package ── (functions run by bash in tests/sandbox/platform-fields.test.js)
# npm refuses to install a package whose own package.json declares another os, cpu or libc
# (EBADPLATFORM), so a package could keep its install scripts from ever running here by
# declaring a platform the sandbox does not run. When the install fails on the analysed
# package's own platform fields (not on a dependency's), the package is fetched with
# `npm pack`, its os/cpu/libc fields are removed, and it is installed from that local
# tarball (step 3a bis). Dependencies keep their platform checks: no --force, which would
# also install the binaries of every other platform. A package that checks process.platform
# at run time is not covered.
PLATFORM_STRIP_JS='const fs=require("fs");const f=process.argv[1];const p=JSON.parse(fs.readFileSync(f,"utf8"));let c=false;for(const k of ["os","cpu","libc"]){if(Object.prototype.hasOwnProperty.call(p,k)){delete p[k];c=true;}}if(c)fs.writeFileSync(f,JSON.stringify(p,null,2)+"\n");'
platform_refused_for_target() {
  # $1: npm install log, $2: package name
  grep -q 'EBADPLATFORM' "$1" && grep -qF "Unsupported platform for $2@" "$1"
}
strip_platform_fields() {
  # $1: package.json; rewritten only when a field is present
  node -e "$PLATFORM_STRIP_JS" "$1"
}
# Steps that run no package code (preparing a tarball, checking it) go through the runner
# step launcher (docker/runner-step.sh), not a shell: the gVisor parser takes a shell exec'd
# by su as the root of the package's processes, and would attribute their tar, mkdir, rm
# (and tar's /etc/passwd read) to the package. Package code keeps running through /bin/sh.
RUNNER_STEP=/opt/runner-step
platform_tarball() {
  # $1: work directory (recreated), $2: npm spec. Writes $1/target.tgz without os/cpu/libc.
  # As sandboxuser: the tarball is the package author's (a package.json symlink must not
  # be followed by root).
  su sandboxuser -s "$RUNNER_STEP" -c "
    rm -rf '$1' && mkdir '$1' &&
    cd '$1' && npm pack \"$2\" --cache /sandbox/install/.npm-cache --fetch-timeout=120000 > /tmp/pack.log 2>&1 &&
    tar xzf ./*.tgz && rm -f ./*.tgz &&
    node -e '$PLATFORM_STRIP_JS' package/package.json &&
    tar czf target.tgz package
  "
}
# ── 3a end ──

# ── 3c. Analysed version no longer in the registry ── (functions run by bash in tests/sandbox/removed-version.test.js)
# A version removed from the registry (unpublished, or replaced by a security holding
# package) can no longer be installed by name: npm fails with E404 or ETARGET on the
# analysed package and its install scripts never ran here. When the host mounted the
# tarball it scanned at /sandbox/target.tgz (read-only, path checked on the host), the
# runner checks that the tarball's package.json declares the analysed name and version,
# then installs that tarball (step 3c bis). Registry mode with an exact version only. A
# dependency that is gone as well still fails the install (INCONCLUSIVE, as before).
SCANNED_TARBALL_CHECK_JS='const fs=require("fs");const a=process.argv.slice(1);let p=null;try{if(fs.lstatSync(a[0]).isFile())p=JSON.parse(fs.readFileSync(a[0],"utf8"));}catch(e){p=null;}process.exit(p&&p.name===a[1]&&p.version===a[2]?0:1);'
missing_from_registry_for_target() {
  # $1: npm install log, $2: package name
  if grep -q 'code E404' "$1" && grep -qF "'$2@" "$1"; then
    echo E404
  elif grep -q 'code ETARGET' "$1" && grep -qF "No matching version found for $2@" "$1"; then
    echo ETARGET
  else
    return 1
  fi
}
scanned_tarball_declares() {
  # $1: package.json read from the tarball, $2: name, $3: version
  node -e "$SCANNED_TARBALL_CHECK_JS" "$1" "$2" "$3"
}
# The check runs no package code. The tarball is the package author's: it is read as
# sandboxuser, and only its package/package.json is extracted. It goes through the runner
# step launcher (RUNNER_STEP, section 3a), so the gVisor parser does not take it for the
# package's processes (tar reads /etc/passwd for the owner names of the archive).
scanned_tarball_check() {
  # $1: tarball, $2: work directory (recreated), $3: name, $4: version
  su sandboxuser -s "$RUNNER_STEP" -c "
    rm -rf '$2' && mkdir '$2' &&
    tar xzf '$1' -C '$2' package/package.json 2>/dev/null &&
    node -e '$SCANNED_TARBALL_CHECK_JS' '$2/package/package.json' '$3' '$4'
  "
}
# ── 3c end ──

# ── Install from a local tarball of the analysed package (used by steps 3a bis and 3c bis) ──
# $1: tarball path, relative to /sandbox/install or absolute: a fixed path chosen by this
# script (never package data), readable by sandboxuser. Writes a separate log and sets
# EXIT_CODE. $2 is a fixed log suffix (platform or scanned).
INSTALL_LOG=/tmp/install.log
install_from_tarball() {
  INSTALL_LOG=/tmp/install-$2.log
  if [ -z "$MUADDIB_GVISOR" ] && [ "$MODE" = "strict" ]; then
    su sandboxuser -s /bin/sh -c "
      cd /sandbox/install && strace -f -e trace=network,process,open,openat,connect,execve,sendto,recvfrom \
        -o /tmp/strace-retry.log \
        npm install '$1' --ignore-scripts=false --dangerously-allow-all-scripts --fetch-timeout=120000 --cache /sandbox/install/.npm-cache > $INSTALL_LOG 2>&1
    "
    EXIT_CODE=$?
    cat /tmp/strace-retry.log >> /tmp/strace.log 2>/dev/null
  else
    su sandboxuser -s /bin/sh -c "
      cd /sandbox/install && npm install '$1' --ignore-scripts=false --dangerously-allow-all-scripts --fetch-timeout=120000 --cache /sandbox/install/.npm-cache > $INSTALL_LOG 2>&1
    "
    EXIT_CODE=$?
  fi
}

# ── 3. npm install with strace — as sandboxuser ──
echo "[SANDBOX] Installing $INSTALL_SPEC as sandboxuser..." >&2
cd /sandbox/install
# Ensure sandboxuser owns the install directory
chown sandboxuser:sandboxuser /sandbox/install
# Run npm install as sandboxuser via su, wrapped in strace for syscall tracing.
# --dangerously-allow-all-scripts: npm 12 blocks dependency install scripts that no
# allowScripts policy covers (npm 11 only warns), and --ignore-scripts=false does not lift
# that. Without it a sandbox image on npm 12 would never run a preinstall/postinstall.
# npm 11 accepts the flag.
# gVisor mode: no strace wrapper — gVisor traces all syscalls at the kernel level.
if [ -n "$MUADDIB_GVISOR" ]; then
  touch /tmp/strace.log
  su sandboxuser -s /bin/sh -c "
    npm install \"$INSTALL_SPEC\" --ignore-scripts=false --dangerously-allow-all-scripts --fetch-timeout=120000 --cache /sandbox/install/.npm-cache > /tmp/install.log 2>&1
  "
elif [ "$MODE" = "strict" ]; then
  su sandboxuser -s /bin/sh -c "
    strace -f -e trace=network,process,open,openat,connect,execve,sendto,recvfrom \
      -o /tmp/strace.log \
      npm install \"$INSTALL_SPEC\" --ignore-scripts=false --dangerously-allow-all-scripts --fetch-timeout=120000 --cache /sandbox/install/.npm-cache > /tmp/install.log 2>&1
  "
else
  touch /tmp/strace.log
  su sandboxuser -s /bin/sh -c "
    npm install \"$INSTALL_SPEC\" --ignore-scripts=false --dangerously-allow-all-scripts --fetch-timeout=120000 --cache /sandbox/install/.npm-cache > /tmp/install.log 2>&1
  "
fi
EXIT_CODE=$?

# ── 3a bis. Reinstall without the analysed package's platform fields (see 3a) ──
# Registry mode only. Everything that touches the package's files runs as sandboxuser (the
# tarball is the package author's: a package.json symlink must not be followed by root).
case "$PACKAGE" in
  /*) ;;
  *)
    if [ "$EXIT_CODE" -ne 0 ] && platform_refused_for_target /tmp/install.log "$PACKAGE"; then
      echo "[SANDBOX] $INSTALL_SPEC declares another platform: installing its tarball without its os/cpu/libc fields" >&2
      platform_tarball /sandbox/install/.platform "$INSTALL_SPEC"
      if [ -f /sandbox/install/.platform/target.tgz ]; then
        install_from_tarball ./.platform/target.tgz platform
      fi
    fi
    ;;
esac

REGISTRY_ERROR=''
FALLBACK_OUTCOME=''
FALLBACK_CAUSE=''

# ── 3c bis. Install the scanned tarball of a version the registry no longer serves (see 3c) ──
# The tarball is the package author's: it is read as sandboxuser, and only its
# package/package.json is extracted before the check (no full extraction as root).
case "$PACKAGE" in
  /*|*[!a-z0-9@/._~-]*) ;;
  *)
    if [ "$EXIT_CODE" -ne 0 ] && [ -n "$VERSION" ] &&
      REGISTRY_ERROR=$(missing_from_registry_for_target "$INSTALL_LOG" "$PACKAGE"); then
      if [ ! -f /sandbox/target.tgz ]; then
        FALLBACK_OUTCOME=unavailable
      elif scanned_tarball_check /sandbox/target.tgz /sandbox/install/.scanned "$PACKAGE" "$VERSION"; then
        echo "[SANDBOX] tarball_fallback event=attempt reason=$REGISTRY_ERROR package=$INSTALL_SPEC" >&2
        install_from_tarball /sandbox/target.tgz scanned
        if [ "$EXIT_CODE" -eq 0 ]; then
          FALLBACK_OUTCOME=success
          echo "[SANDBOX] tarball_fallback event=success reason=$REGISTRY_ERROR package=$INSTALL_SPEC" >&2
        else
          FALLBACK_OUTCOME=failure
          # Never forward npm output to the journal. Keep only a short error code.
          FALLBACK_CAUSE=$(head -c 5000 "$INSTALL_LOG" 2>/dev/null | awk '/^npm (error|ERR!) code / && $4 ~ /^[A-Z0-9_]+$/ && length($4) <= 32 {print $4; exit}')
          [ -n "$FALLBACK_CAUSE" ] || FALLBACK_CAUSE=npm_exit
          echo "[SANDBOX] tarball_fallback event=failure reason=$REGISTRY_ERROR package=$INSTALL_SPEC cause=$FALLBACK_CAUSE exit_code=$EXIT_CODE" >&2
        fi
      else
        FALLBACK_OUTCOME=rejected
        echo "[SANDBOX] $INSTALL_SPEC is not in the registry and the scanned tarball does not declare it: not installed" >&2
      fi
      rm -rf /sandbox/install/.scanned
    fi
    ;;
esac

# ── 3b. Entry point execution — trigger runtime malware ──
# Malware that puts code in index.js without lifecycle scripts is only
# caught when the entry point is actually required. strace + tcpdump
# are already running, so any network/filesystem activity is captured.
# Preload enabled here (not during install) to avoid npm timeout.
export NODE_OPTIONS="${NODE_OPTIONS:---require /opt/node_setup.js}"
echo "[SANDBOX] Executing package entry point..." >&2

# Local mode: $PACKAGE is a path (e.g. /sandbox/local-pkg), required as before.
# Registry mode: required by NAME from /sandbox/install, so the package's "exports" map is
# honoured (an absolute path to node_modules/<name> ignores "exports": packages that only
# declare "exports", such as current chalk or typescript, were reported MODULE_NOT_FOUND and
# never executed). An ESM-only package (no require condition, or top-level await) is
# loaded with import(). The spec goes through the environment, never into the JS source.
# A package installed without an entry point (no main, no index.js, or "exports" without
# "."; a CLI with only a "bin") prints [ENTRY_NONE]: require.resolve() finds no file and the
# package.json is there. Not installed, or an entry point that fails, stays [ENTRY_ERROR].
ENTRY_SPEC_VALUE="$PACKAGE"
ENTRY_JS="try{require('fs').unlinkSync(require('os').homedir()+'/.faketimerc')}catch(e){}console.error('[ENTRY_START] t='+Date.now());const s=process.env.ENTRY_SPEC;delete process.env.ENTRY_SPEC;const fail=(e)=>{console.error('[ENTRY_ERROR] '+((e&&e.code)||'UNKNOWN')+': '+(e&&e.message));process.exitCode=42;};const d=s.charAt(0)==='/'?s:require('path').join('/sandbox/install/node_modules',s);const has=()=>{try{return require('fs').statSync(d+'/package.json').isFile()}catch(e){return false}};const none=(r)=>console.error('[ENTRY_NONE] '+r);let found=true;try{require.resolve(s)}catch(e){if(e&&e.code==='MODULE_NOT_FOUND'){found=false}}if(!found&&has()){none('no_main')}else{try{require(s);}catch(e){if(e&&['ERR_REQUIRE_ESM','ERR_REQUIRE_ASYNC_MODULE','ERR_PACKAGE_PATH_NOT_EXPORTED'].includes(e.code)){import(s).catch((e)=>{if(e&&e.code==='ERR_PACKAGE_PATH_NOT_EXPORTED'&&has()){none('no_root_export')}else{fail(e)}});}else{fail(e);}}}"

# libfaketime (runs 2/3) also accelerates `timeout`: its 30 s expired in about 30 ms and
# node was killed before loading the package, so those runs reported CLEAN without having
# executed anything. timeout (and strace) run without the preload; only node gets it back.
ENTRY_LD_PRELOAD="${LD_PRELOAD:-}"
# Time-offset runs: the preload removes FAKETIME from the environment of the entry point
# process (it hides the sandbox), and libfaketime would then lose the offset. node starts
# without FAKETIME and libfaketime reads the offset from ~/.faketimerc, written just before
# this step and removed by ENTRY_JS before the package is loaded (libfaketime keeps it in
# its cache, so FAKETIME_NO_CACHE is not passed to node either).
ENTRY_FAKETIMERC=""
if [ -n "$ENTRY_LD_PRELOAD" ] && [ -n "$FAKETIME" ]; then
  case "$FAKETIME" in
    *[!0-9a-z+.\ -]*) echo "[SANDBOX] unexpected FAKETIME value, offset not set" >&2 ;;
    *) ENTRY_FAKETIMERC="printf '%s\\n' '$FAKETIME' > /home/sandboxuser/.faketimerc" ;;
  esac
fi
[ -n "$ENTRY_FAKETIMERC" ] && su sandboxuser -s "$RUNNER_STEP" -c "$ENTRY_FAKETIMERC"

# gVisor mode: no strace wrapper — gVisor traces at kernel level.
if [ -n "$MUADDIB_GVISOR" ]; then
  su sandboxuser -s /bin/sh -c "
    cd /sandbox/install && LD_PRELOAD= ENTRY_SPEC='$ENTRY_SPEC_VALUE' timeout 30 env -u FAKETIME -u FAKETIME_NO_CACHE LD_PRELOAD='$ENTRY_LD_PRELOAD' node -e \"$ENTRY_JS\" > /tmp/entrypoint.log 2>&1
  " || true
else
  su sandboxuser -s /bin/sh -c "
    cd /sandbox/install && LD_PRELOAD= ENTRY_SPEC='$ENTRY_SPEC_VALUE' strace -f -e trace=network,process,open,openat,connect,execve,sendto,recvfrom \
      -o /tmp/strace-entrypoint.log \
      timeout 30 env -u FAKETIME -u FAKETIME_NO_CACHE LD_PRELOAD='$ENTRY_LD_PRELOAD' node -e \"$ENTRY_JS\" > /tmp/entrypoint.log 2>&1
  " || true

  # Merge entrypoint strace into main strace log for unified analysis
  cat /tmp/strace-entrypoint.log >> /tmp/strace.log 2>/dev/null
fi
# Normally already removed by ENTRY_JS (not if node did not start).
[ -n "$ENTRY_FAKETIMERC" ] && su sandboxuser -s "$RUNNER_STEP" -c "rm -f /home/sandboxuser/.faketimerc"

# ── 3b bis. Package bin, when the package has no entry point ──
# A package with only a "bin" (a CLI) loads nothing at the step above ([ENTRY_NONE]). Its bin
# runs with --help, then --version, under the same conditions: sandboxuser, preload, time
# offset (.faketimerc, removed by /opt/bin_setup.js before the bin loads), trace, no stdin,
# 15 s each. The bin is chosen without running package code (bin-pick.js, through the runner
# step launcher). [BIN] gives the choice; /opt/bin_setup.js prints [BIN_START] t= pid= at each
# start (src/sandbox/index.js, incompleteRunReasons).
if grep -q '^\[ENTRY_NONE\] ' /tmp/entrypoint.log && ! grep -q '^\[ENTRY_ERROR\]' /tmp/entrypoint.log; then
  BIN_PICK=$(su sandboxuser -s "$RUNNER_STEP" -c "cd /sandbox/install && NODE_OPTIONS= LD_PRELOAD= ENTRY_SPEC='$ENTRY_SPEC_VALUE' node /opt/bin_pick.js" 2>/dev/null | head -n 1)
  case "$ENTRY_SPEC_VALUE" in
    /*) BIN_DIR=$ENTRY_SPEC_VALUE ;;
    *) BIN_DIR=/sandbox/install/node_modules/$ENTRY_SPEC_VALUE ;;
  esac
  BIN_FILE=""
  case "$BIN_PICK" in
    "js "*) BIN_FILE="$BIN_DIR/${BIN_PICK#js }" ;;
  esac
  # The path goes into the command line below: plain characters only (bin-pick.js checks it too).
  case "$BIN_FILE" in *[!A-Za-z0-9._@+/-]*) BIN_FILE=""; BIN_PICK=unsafe ;; esac
  BIN_KIND=${BIN_PICK%% *}
  case "$BIN_KIND" in js|not_js|unsafe|none) ;; *) BIN_KIND=none ;; esac
  su sandboxuser -s "$RUNNER_STEP" -c "echo '[BIN] $BIN_KIND' >> /tmp/entrypoint.log"
  if [ -n "$BIN_FILE" ]; then
    echo "[SANDBOX] No entry point: running the package bin..." >&2
    for BIN_ARG in --help --version; do
      [ -n "$ENTRY_FAKETIMERC" ] && su sandboxuser -s "$RUNNER_STEP" -c "$ENTRY_FAKETIMERC"
      if [ -n "$MUADDIB_GVISOR" ]; then
        su sandboxuser -s /bin/sh -c "
          cd /sandbox/install && LD_PRELOAD= timeout 15 env -u FAKETIME -u FAKETIME_NO_CACHE LD_PRELOAD='$ENTRY_LD_PRELOAD' node -r /opt/bin_setup.js '$BIN_FILE' $BIN_ARG < /dev/null > /tmp/bin.log 2>&1
        " || true
      else
        su sandboxuser -s /bin/sh -c "
          cd /sandbox/install && LD_PRELOAD= strace -f -e trace=network,process,open,openat,connect,execve,sendto,recvfrom \
            -o /tmp/strace-bin.log \
            timeout 15 env -u FAKETIME -u FAKETIME_NO_CACHE LD_PRELOAD='$ENTRY_LD_PRELOAD' node -r /opt/bin_setup.js '$BIN_FILE' $BIN_ARG < /dev/null > /tmp/bin.log 2>&1
        " || true
        cat /tmp/strace-bin.log >> /tmp/strace.log 2>/dev/null
      fi
      [ -n "$ENTRY_FAKETIMERC" ] && su sandboxuser -s "$RUNNER_STEP" -c "rm -f /home/sandboxuser/.faketimerc"
      # Bounded: the start marker comes first, the bin output after it. The newline keeps the
      # next marker at the start of a line when the cut falls inside one.
      su sandboxuser -s "$RUNNER_STEP" -c "{ head -c 1500 /tmp/bin.log; echo; } >> /tmp/entrypoint.log"
    done
  fi
fi

# ══════════════════════════════════════════════════════════════
# PHASE 3: Post-install analysis (back as root for full access)
# ══════════════════════════════════════════════════════════════

# ── 4. Filesystem snapshot AFTER install ──
echo "[SANDBOX] Snapshot filesystem after install..." >&2
# /proc and /sys are kernel views, not files a package can create: with them, the diff
# against the baseline taken at image build listed every process and sysfs entry (1.4 MB
# report for a one-file package). Same expression as the baseline in docker/Dockerfile.
find / \( -path /proc -o -path /sys \) -prune -o -type f -print 2>/dev/null | sort > /tmp/fs-after.txt

# Stop tcpdump (only if started — skipped in gVisor mode)
if [ -z "$MUADDIB_GVISOR" ]; then
  kill "$DNS_PID" "$HTTP_PID" "$TLS_PID" "$OTHER_PID" 2>/dev/null
  wait "$DNS_PID" "$HTTP_PID" "$TLS_PID" "$OTHER_PID" 2>/dev/null
fi

# Stop mock network server
if [ -n "$MOCK_NET_PID" ]; then
  kill "$MOCK_NET_PID" 2>/dev/null
  wait "$MOCK_NET_PID" 2>/dev/null
fi

END_MS=$(date +%s%3N 2>/dev/null || echo 0)
DURATION_MS=$((END_MS - START_MS))
[ "$DURATION_MS" -lt 0 ] 2>/dev/null && DURATION_MS=0

# ── 5a. Bounded path lists ── (functions run by bash in tests/sandbox/report-bounds.test.js)
# A package can create any number of files. The filesystem lists of the report are
# bounded (count and bytes) so the report always fits the output limit. The paths the
# host scoring uses (src/sandbox/index.js scoreFindings: /usr/bin/, crontab, /cron.d/) are
# kept first; the total is kept and a truncated list is reported (and scored by the host).
# If jq fails, the list is reported as truncated: never an empty clean list.
SCORED_PATH_RE='^/usr/bin/|crontab|/cron\.d/'
PATH_LIST_MAX_ITEMS=1000
PATH_LIST_MAX_BYTES=131072
bounded_paths() {
  # $1: one path per line, $2: JSON output {items, total, truncated}
  jq -R -s -c --arg re "$SCORED_PATH_RE" --argjson n "$PATH_LIST_MAX_ITEMS" --argjson b "$PATH_LIST_MAX_BYTES" '
    split("\n") | map(select(length > 0)) as $all
    | ([$all[] | select(test($re))] + [$all[] | select(test($re) | not)])
    | reduce .[] as $p ({items: [], bytes: 0};
        ($p | tojson | length + 1) as $l
        | if (.items | length) < $n and .bytes + $l <= $b then .items += [$p] | .bytes += $l else . end)
    | if (.items | length) == ($all | length) then {items: $all, total: ($all | length), truncated: false}
      else {items, total: ($all | length), truncated: true} end' < "$1" > "$2" 2>/dev/null
  if [ ! -s "$2" ]; then echo '{"items":[],"total":-1,"truncated":true}' > "$2"; fi
}
# ── 5a end ──

# ── 5. Filesystem diff ──
echo "[SANDBOX] Analyzing filesystem changes..." >&2
comm -13 /tmp/fs-before.txt /tmp/fs-after.txt | grep -v '^/sandbox/install/' | grep -v '^/sandbox/local-pkg/' | grep -v '^/tmp/' > /tmp/fs-created.txt
comm -23 /tmp/fs-before.txt /tmp/fs-after.txt | grep -v '^/sandbox/install/' | grep -v '^/sandbox/local-pkg/' > /tmp/fs-deleted.txt

# ── 6. Parse strace ──
# gVisor mode: strace parsing happens on the host via gvisor-parser.js.
# Create empty files so the JSON report generation below works with empty arrays.
if [ -n "$MUADDIB_GVISOR" ]; then
  echo "[SANDBOX] gVisor mode - syscall trace delegated to the runtime (runsc --strace), read and checked on host." >&2
  touch /tmp/sensitive-read.txt /tmp/sensitive-written.txt \
    /tmp/connections.txt /tmp/suspicious-cmds.txt \
    /tmp/dns-queries.txt /tmp/dns-resolutions.txt \
    /tmp/http-requests.txt /tmp/http-bodies.txt \
    /tmp/tls-connections.txt /tmp/blocked.txt
else
echo "[SANDBOX] Parsing strace..." >&2

SENSITIVE='\.npmrc|\.ssh/|\.aws/|\.env|/etc/passwd|/etc/shadow|\.gitconfig|\.bash_history'

# 6a. Sensitive file access (read)
grep -E 'openat\(' /tmp/strace.log 2>/dev/null | \
  grep -E "$SENSITIVE" | \
  grep 'O_RDONLY' | \
  sed 's/.*openat([^,]*, "\([^"]*\)".*/\1/' | \
  sort -u > /tmp/sensitive-read.txt

# 6b. Sensitive file access (write)
grep -E 'openat\(' /tmp/strace.log 2>/dev/null | \
  grep -E "$SENSITIVE" | \
  grep -E 'O_WRONLY|O_RDWR|O_CREAT' | \
  sed 's/.*openat([^,]*, "\([^"]*\)".*/\1/' | \
  sort -u > /tmp/sensitive-written.txt

# 6c. Suspicious execve (programs of the image that run the package are matched on their
# exact path, as in src/sandbox/gvisor-parser.js; the same name elsewhere is reported)
grep 'execve(' /tmp/strace.log 2>/dev/null | \
  grep '= 0' | \
  grep -vE 'execve\("(/usr/local/bin/(node|npm|npx)|/bin/sh)"' | \
  sed -n 's/.*\[pid \([0-9]*\)\].*execve("\([^"]*\)".*/\1\t\2/p' > /tmp/suspicious-cmds.txt

grep 'execve(' /tmp/strace.log 2>/dev/null | \
  grep '= 0' | \
  grep -vE 'execve\("(/usr/local/bin/(node|npm|npx)|/bin/sh)"' | \
  grep -v '\[pid' | \
  sed -n 's/.*execve("\([^"]*\)".*/0\t\1/p' >> /tmp/suspicious-cmds.txt

# 6d. Outgoing connections (AF_INET, successful)
grep 'connect(' /tmp/strace.log 2>/dev/null | \
  grep 'AF_INET' | grep -v 'AF_INET6' | \
  grep '= 0' | \
  sed -n 's/.*sin_port=htons(\([0-9]*\)).*sin_addr=inet_addr("\([^"]*\)").*/\2\t\1/p' | \
  grep -v '	65535$' | \
  grep -v '^127\.' | \
  sort -u > /tmp/connections.txt

# ── 7. Parse DNS resolutions (query → answer pairs) ──
echo "[SANDBOX] Parsing DNS resolutions..." >&2

# Extract DNS queries and answers from dns.log
# Format: "domain query_type answer_ip"
awk '
/A\?/ { domain=$0; sub(/.*A\? /,"",domain); sub(/ .*$/,"",domain); gsub(/\.$/,"",domain); pending=domain }
/A [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ && pending {
  ip=$0; sub(/.*A /,"",ip); sub(/ .*$/,"",ip);
  print pending "\t" ip;
  pending=""
}
' /tmp/dns.log 2>/dev/null | sort -u > /tmp/dns-resolutions.txt

# Plain DNS query list (for backward compat)
grep -oE '(A|AAAA)\? [^ ]+' /tmp/dns.log 2>/dev/null | \
  awk '{print $2}' | sed 's/\.$//' | sort -u > /tmp/dns-queries.txt

# ── 8. Parse HTTP requests ──
echo "[SANDBOX] Parsing HTTP requests..." >&2

# Extract HTTP method, host, path from http.log
awk '
/^[0-9].*length [0-9]/ { next }
/(GET|POST|PUT|DELETE|PATCH) \// {
  method=$0; sub(/.*((GET|POST|PUT|DELETE|PATCH)) /,"",method);
  path=method; sub(/ .*$/,"",path);
  meth=$0; match(meth,/(GET|POST|PUT|DELETE|PATCH)/); meth=substr(meth,RSTART,RLENGTH);
  pending_method=meth; pending_path=path; pending_host=""; pending_body=""
}
/^Host:/ && pending_method { pending_host=$2; gsub(/\r/,"",pending_host) }
/^\r?$/ && pending_method && pending_host {
  print pending_method "\t" pending_host "\t" pending_path;
  pending_method=""; pending_host=""; pending_path=""
}
' /tmp/http.log 2>/dev/null > /tmp/http-requests.txt

# Extract HTTP body snippets for exfiltration detection
awk '
/^(POST|PUT|PATCH) / { capturing=1; body="" }
capturing && /^[^\t]/ && !/^(GET|POST|PUT|DELETE|PATCH|HTTP|Host:|Content|Accept|User-Agent|Connection)/ {
  if (length(body) < 500) body = body $0
}
/^\r?$/ && capturing { if (length(body)>0) print body; capturing=0; body="" }
' /tmp/http.log 2>/dev/null > /tmp/http-bodies.txt

# ── 9. Parse TLS connections (SNI via IP correlation) ──
echo "[SANDBOX] Parsing TLS connections..." >&2

# Map IPs to domains from DNS resolutions, then correlate with TLS IPs
awk '{print $1}' /tmp/connections.txt 2>/dev/null | sort -u > /tmp/tls-ips.txt

# Build domain→IP map, then find TLS connections
awk -F'\t' '
NR==FNR { ip_domain[$2]=$1; next }
{ if ($1 in ip_domain) print ip_domain[$1] "\t" $1 "\t" $2 }
' /tmp/dns-resolutions.txt /tmp/connections.txt 2>/dev/null | \
  grep '	443$' | sort -u > /tmp/tls-connections.txt

# ── 10. Blocked connections (strict mode — requires root for dmesg) ──
if [ "$MODE" = "strict" ]; then
  dmesg 2>/dev/null | grep 'BLOCKED:' | \
    sed -n 's/.*DST=\([^ ]*\).*DPT=\([^ ]*\).*/\1\t\2/p' | \
    sort -u > /tmp/blocked.txt
else
  touch /tmp/blocked.txt
fi

fi  # end of non-gVisor strace/network parsing block

# ── 10b. Parse mock network logs (works in both gVisor and runc) ──
# Mock DNS: non-safe domain queries → append to dns-queries.txt and dns-resolutions.txt
# Mock HTTP: captured requests → append to http-requests.txt and http-bodies.txt
# Also parse preload.js MOCK entries from preload.log
if [ -f /tmp/mock-dns.log ]; then
  echo "[SANDBOX] Parsing mock DNS log..." >&2
  jq -r 'select(.safe == false) | .domain' /tmp/mock-dns.log 2>/dev/null | sort -u >> /tmp/dns-queries.txt
  jq -r 'select(.safe == false and .mock_ip != null) | "\(.domain)\t\(.mock_ip)"' /tmp/mock-dns.log 2>/dev/null >> /tmp/dns-resolutions.txt
  # Safe domains (registry, code hosting) are forwarded to the real resolver and were
  # dropped from the report: a download from a code-hosting release or a call to its
  # API left no trace. Kept in a separate field (not scored) so they stay visible.
  jq -r 'select(.safe == true) | .domain' /tmp/mock-dns.log 2>/dev/null | sort -u > /tmp/safe-dns-queries.txt
  # IPv4 answers the upstream resolver gave for those safe names: the host does not count
  # a connection to one of them (a registry download) as a suspicious connection.
  jq -r 'select(.safe == true and (.answers | type) == "array") | .domain as $d | .answers[] | "\($d)\t\(.)"' /tmp/mock-dns.log 2>/dev/null | sort -u > /tmp/safe-dns-resolutions.txt
fi
if [ -f /tmp/mock-http.log ]; then
  echo "[SANDBOX] Parsing mock HTTP log..." >&2
  jq -r 'select(.method != null) | "\(.method)\t\(.host)\t\(.path)"' /tmp/mock-http.log 2>/dev/null >> /tmp/http-requests.txt
  jq -r 'select(.body != null and (.body | length) > 0) | .body' /tmp/mock-http.log 2>/dev/null >> /tmp/http-bodies.txt
fi
# Parse preload.js mock entries: MOCK_FETCH body data and MOCK_HTTP_BODY entries
if [ -f /tmp/preload.log ]; then
  grep '\[PRELOAD\] MOCK_HTTP_BODY:' /tmp/preload.log 2>/dev/null | \
    sed 's/.*MOCK_HTTP_BODY: OUT [^ ]* [^ ]* //' | sed 's/ (t+.*$//' >> /tmp/http-bodies.txt 2>/dev/null
fi

# ── 11. Build JSON with jq ──
echo "[SANDBOX] Building report..." >&2

# Ensure all temp files exist. Create only the missing ones: the logs written by sandboxuser
# exist already, and root here has no capability to update a file it does not own.
for f in /tmp/fs-created.txt /tmp/fs-deleted.txt /tmp/dns-queries.txt \
  /tmp/sensitive-read.txt /tmp/sensitive-written.txt \
  /tmp/connections.txt /tmp/suspicious-cmds.txt /tmp/install.log \
  /tmp/dns-resolutions.txt /tmp/http-requests.txt /tmp/http-bodies.txt \
  /tmp/tls-connections.txt /tmp/blocked.txt /tmp/entrypoint.log \
  /tmp/preload.log /tmp/safe-dns-queries.txt /tmp/safe-dns-resolutions.txt; do
  [ -e "$f" ] || : > "$f"
done

# ── Pre-bake all data as JSON files ──
# Previous approach passed all data via --arg/--argjson on the jq CLI.
# With install_output (5KB) + preload_log (50KB) + arrays, total CLI size
# exceeded ARG_MAX → "Filename too long" → jq silent crash → empty report.
# Fix: write each piece to a JSON file, assemble with --slurpfile (reads from disk).

# Helper: transform text file → JSON array file. Falls back to [] on any failure.
jq_to_file() {
  jq -R -s "$1" < "$2" > "$3" 2>/dev/null
  [ ! -s "$3" ] && echo '[]' > "$3"
}

# Simple line arrays
# Filesystem lists: bounded, scored paths first (section 5a)
bounded_paths /tmp/fs-created.txt /tmp/rpt-fs-created.json
bounded_paths /tmp/fs-deleted.txt /tmp/rpt-fs-deleted.json
jq_to_file 'split("\n") | map(select(length > 0))' /tmp/safe-dns-queries.txt /tmp/rpt-safe-dns.json
jq_to_file 'split("\n") | map(select(length > 0))' /tmp/dns-queries.txt /tmp/rpt-dns.json
jq_to_file 'split("\n") | map(select(length > 0))' /tmp/sensitive-read.txt /tmp/rpt-sens-read.json
jq_to_file 'split("\n") | map(select(length > 0))' /tmp/sensitive-written.txt /tmp/rpt-sens-written.json
jq_to_file 'split("\n") | map(select(length > 0))' /tmp/http-bodies.txt /tmp/rpt-http-bodies.json

# Tab-separated → structured JSON arrays (tonumber? // 0 for malformed data)
jq_to_file 'split("\n") | map(select(length > 0)) | map(
  split("\t") | {host: .[0], port: (.[1] | tonumber? // 0), protocol: "TCP"}
)' /tmp/connections.txt /tmp/rpt-conns.json

jq_to_file 'split("\n") | map(select(length > 0)) | map(
  split("\t") | {command: (.[1] // ""), pid: (.[0] | tonumber? // 0)}
)' /tmp/suspicious-cmds.txt /tmp/rpt-procs.json

jq_to_file 'split("\n") | map(select(length > 0)) | map(
  split("\t") | {domain: (.[0] // ""), ip: (.[1] // "")}
)' /tmp/dns-resolutions.txt /tmp/rpt-dns-res.json

jq_to_file 'split("\n") | map(select(length > 0)) | map(
  split("\t") | {domain: (.[0] // ""), ip: (.[1] // "")}
)' /tmp/safe-dns-resolutions.txt /tmp/rpt-safe-dns-res.json

jq_to_file 'split("\n") | map(select(length > 0)) | map(
  split("\t") | {method: (.[0] // ""), host: (.[1] // ""), path: (.[2] // "")}
)' /tmp/http-requests.txt /tmp/rpt-http-req.json

jq_to_file 'split("\n") | map(select(length > 0)) | map(
  split("\t") | {domain: (.[0] // ""), ip: (.[1] // ""), port: (.[2] | tonumber? // 0)}
)' /tmp/tls-connections.txt /tmp/rpt-tls.json

jq_to_file 'split("\n") | map(select(length > 0)) | map(
  split("\t") | {ip: (.[0] // ""), port: (.[1] | tonumber? // 0)}
)' /tmp/blocked.txt /tmp/rpt-blocked.json

# String values → JSON string files (properly escaped by jq, truncated by head)
# Read npm's error tail independently of the 5 KB report excerpt. Bound untrusted input.
missing_packages() {
  tail -c 262144 "$1" 2>/dev/null | NODE_OPTIONS= node /opt/npm-missing.js "$PACKAGE" || echo '{}'
}
MISSING='{}'
INITIAL_MISSING='{}'
if [ "$EXIT_CODE" -ne 0 ]; then
  MISSING=$(missing_packages "$INSTALL_LOG")
fi
# Preserve the first attempt for retries. install_output always describes exit_code.
if [ "$INSTALL_LOG" != /tmp/install.log ]; then
  INITIAL_MISSING=$(missing_packages /tmp/install.log)
  head -c 5000 /tmp/install.log 2>/dev/null | jq -R -s '.' > /tmp/rpt-initial.json
else
  echo null > /tmp/rpt-initial.json
fi
head -c 5000 "$INSTALL_LOG" 2>/dev/null | jq -R -s '.' > /tmp/rpt-install.json 2>/dev/null
head -c 5000 /tmp/entrypoint.log 2>/dev/null | jq -R -s '.' > /tmp/rpt-entrypoint.json 2>/dev/null
head -c 50000 /tmp/preload.log 2>/dev/null | jq -R -s '.' > /tmp/rpt-preload.json 2>/dev/null
for _f in /tmp/rpt-install.json /tmp/rpt-entrypoint.json /tmp/rpt-preload.json; do
  [ ! -s "$_f" ] && echo '""' > "$_f"
done

# ── Assemble final JSON from files — zero large CLI arguments ──
# Only scalars (package name, timestamp, mode, duration, exit_code) on CLI.
# All arrays and strings read from disk via --slurpfile (jq wraps in array → [0] unwraps).
REPORT_JSON=$(jq -c -n \
  --arg package "$PACKAGE" \
  --arg timestamp "$TIMESTAMP" \
  --arg mode "$MODE" \
  --arg honey_status "${HONEY_STATUS:-unknown}" \
  --argjson duration "${DURATION_MS:-0}" \
  --argjson exit_code "${EXIT_CODE:-1}" \
  --argjson mock_started "${MOCK_STARTED:-false}" \
  --argjson mock_dns "${MOCK_DNS_IN_PATH:-false}" \
  --slurpfile fs_created /tmp/rpt-fs-created.json \
  --slurpfile fs_deleted /tmp/rpt-fs-deleted.json \
  --slurpfile dns /tmp/rpt-dns.json \
  --slurpfile safe_dns /tmp/rpt-safe-dns.json \
  --slurpfile connections /tmp/rpt-conns.json \
  --slurpfile processes /tmp/rpt-procs.json \
  --slurpfile sensitive_read /tmp/rpt-sens-read.json \
  --slurpfile sensitive_written /tmp/rpt-sens-written.json \
  --slurpfile dns_resolutions /tmp/rpt-dns-res.json \
  --slurpfile safe_dns_resolutions /tmp/rpt-safe-dns-res.json \
  --slurpfile http_requests /tmp/rpt-http-req.json \
  --slurpfile http_bodies /tmp/rpt-http-bodies.json \
  --slurpfile tls_connections /tmp/rpt-tls.json \
  --slurpfile blocked_connections /tmp/rpt-blocked.json \
  --arg registry_error "$REGISTRY_ERROR" \
  --arg outcome "$FALLBACK_OUTCOME" \
  --arg cause "$FALLBACK_CAUSE" \
  --argjson missing "$MISSING" \
  --argjson initial_missing "$INITIAL_MISSING" \
  --slurpfile initial_output /tmp/rpt-initial.json \
  --slurpfile install_output /tmp/rpt-install.json \
  --slurpfile entrypoint_output /tmp/rpt-entrypoint.json \
  --slurpfile preload_log /tmp/rpt-preload.json \
  '{
    package: $package,
    timestamp: $timestamp,
    mode: $mode,
    duration_ms: $duration,
    filesystem: {
      created: $fs_created[0].items,
      deleted: $fs_deleted[0].items,
      modified: [],
      created_total: $fs_created[0].total,
      deleted_total: $fs_deleted[0].total,
      truncated: ($fs_created[0].truncated or $fs_deleted[0].truncated)
    },
    network: {
      dns_queries: $dns[0],
      safe_dns_queries: $safe_dns[0],
      dns_resolutions: $dns_resolutions[0],
      safe_dns_resolutions: $safe_dns_resolutions[0],
      http_connections: $connections[0],
      http_requests: $http_requests[0],
      http_bodies: $http_bodies[0],
      tls_connections: $tls_connections[0],
      blocked_connections: $blocked_connections[0]
    },
    processes: {
      spawned: $processes[0]
    },
    sensitive_files: {
      read: $sensitive_read[0],
      written: $sensitive_written[0]
    },
    install_output: $install_output[0],
    entrypoint_output: $entrypoint_output[0],
    preload_log: $preload_log[0],
    honey_status: $honey_status,
    exit_code: $exit_code,
    mock_network: { started: $mock_started, dns_in_path: $mock_dns }
  } + $missing
    + (if $initial_output[0] != null then {initial_install_output: $initial_output[0], initial_missing: $initial_missing} else {} end)
    + (if $registry_error != "" then {tarball_fallback: ({
        reason: $registry_error, outcome: $outcome, exit_code: $exit_code
      } + (if $cause != "" then {cause: $cause} else {} end))} else {} end)' 2>/tmp/jq-final-error.log)

echo "---MUADDIB-REPORT-START---"
if [ -n "$REPORT_JSON" ]; then
  printf '%s\n' "$REPORT_JSON"
else
  JQ_ERR=$(head -c 500 /tmp/jq-final-error.log 2>/dev/null)
  echo "[SANDBOX] jq report FAILED: $JQ_ERR" >&2
  # Diagnose: list any empty/missing report files
  for _f in /tmp/rpt-*.json; do
    [ ! -s "$_f" ] && echo "[SANDBOX] DIAG: $_f empty/missing" >&2
  done
  # Fallback minimal JSON so the host parser doesn't crash
  printf '{"package":"%s","timestamp":"%s","mode":"%s","duration_ms":%s,"filesystem":{"created":[],"deleted":[],"modified":[]},"network":{"dns_queries":[],"safe_dns_queries":[],"dns_resolutions":[],"safe_dns_resolutions":[],"http_connections":[],"http_requests":[],"http_bodies":[],"tls_connections":[],"blocked_connections":[]},"processes":{"spawned":[]},"sensitive_files":{"read":[],"written":[]},"install_output":"","entrypoint_output":"","preload_log":"","exit_code":%s,"mock_network":{"started":%s,"dns_in_path":%s}}\n' \
    "$PACKAGE" "$TIMESTAMP" "$MODE" "${DURATION_MS:-0}" "${EXIT_CODE:-1}" "${MOCK_STARTED:-false}" "${MOCK_DNS_IN_PATH:-false}"
fi
