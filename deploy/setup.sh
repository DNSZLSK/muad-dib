#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# MUAD'DIB Monitor — VPS Setup Script
# Tested on: Ubuntu 24.04 LTS
# =============================================================================

REPO_URL="https://github.com/DNSZLSK/muad-dib.git"
INSTALL_DIR="/opt/muaddib"
SERVICE_USER="muaddib"
SERVICE_FILE="muaddib-monitor.service"
SCRAPE_SERVICE="muaddib-scrape.service"
SCRAPE_TIMER="muaddib-scrape.timer"
SCRAPE_LIGHT_SERVICE="muaddib-scrape-light.service"
SCRAPE_LIGHT_TIMER="muaddib-scrape-light.timer"

echo "============================================"
echo "  MUAD'DIB Monitor — Automated Setup"
echo "============================================"
echo ""

# --- Root check ---
if [ "$(id -u)" -ne 0 ]; then
  echo "[ERROR] This script must be run as root (sudo)."
  exit 1
fi

# --- 1. Install Node.js 24 ---
echo "[1/6] Installing Node.js 24..."
if command -v node &>/dev/null && node -v | grep -q "^v2[0-9]"; then
  echo "  Node.js $(node -v) already installed, skipping."
else
  # NodeSource publishes no checksum/signature for setup_24.x, so the piped-to-bash
  # installer cannot be integrity-verified. Instead we configure NodeSource's APT repo
  # directly, pinned to their GPG key — APT then verifies every package (incl. nodejs)
  # against that key. Same keyring pattern as the Docker repo block below.
  # (Scorecard: downloadThenRun not pinned by hash.)
  apt-get update -y
  apt-get install -y ca-certificates curl gnupg
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
    | gpg --dearmor --batch --yes -o /etc/apt/keyrings/nodesource.gpg
  chmod a+r /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_24.x nodistro main" \
    > /etc/apt/sources.list.d/nodesource.list
  apt-get update -y
  apt-get install -y nodejs
  echo "  Installed Node.js $(node -v)"
fi

# --- 2. Install Docker ---
echo "[2/6] Installing Docker..."
if command -v docker &>/dev/null; then
  echo "  Docker already installed, skipping."
else
  apt-get update -y
  apt-get install -y ca-certificates curl gnupg
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg
  echo \
    "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
    https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io
  systemctl enable docker
  systemctl start docker
  echo "  Docker installed."
fi

# --- 3. Create service user ---
echo "[3/6] Creating user '${SERVICE_USER}'..."
if id "$SERVICE_USER" &>/dev/null; then
  echo "  User '${SERVICE_USER}' already exists, skipping."
else
  useradd --system --shell /usr/sbin/nologin --home-dir "$INSTALL_DIR" "$SERVICE_USER"
  echo "  User '${SERVICE_USER}' created."
fi
# SECURITY (E2) — root-equivalence warning. Membership of the `docker` group is equivalent to
# root: any member can `docker run -v /:/host …` and read/write the host root FS. The monitor
# needs to launch the analysis sandbox (`docker run`), which is why this is here — but it means
# a compromise of the muaddib process (e.g. a parser/scanner exploit on a hostile package)
# escalates to host root. There is no safe one-line fix:
#   - Proper remediation: run the sandbox under ROOTLESS Docker or Podman as muaddib (containers
#     in a user namespace cannot map host root). Needs subuid/subgid, linger, DOCKER_HOST rewrite,
#     and re-testing the sandbox (gVisor/runsc, canaries, network).
#   - Interim: a docker authz plugin (e.g. opa-docker-authz) denying host bind-mounts.
# Until one of those is set up and TESTED on the VPS, this line stays (removing it breaks the
# sandbox). Tracked as infra tech debt — do NOT silently drop it.
usermod -aG docker "$SERVICE_USER"

# --- 4. Clone repository ---
id ubuntu >/dev/null
apt-get install -y acl
umask 027
echo "[4/6] Cloning repository to ${INSTALL_DIR}..."
if [ -d "$INSTALL_DIR/.git" ]; then
  echo "  Repository already exists, pulling latest..."
  bash "$(dirname "$0")/../scripts/fix-permissions.sh" "$INSTALL_DIR"
  cd "$INSTALL_DIR"
  runuser -u ubuntu -- git pull --ff-only
else
  install -d -o ubuntu -g muaddib -m 2750 "$INSTALL_DIR"
  runuser -u ubuntu -- git clone "$REPO_URL" "$INSTALL_DIR"
  cd "$INSTALL_DIR"
fi
runuser -u ubuntu -- npm ci --omit=dev --ignore-scripts
bash scripts/fix-permissions.sh

# --- 5. Build Docker sandbox image ---
echo "[5/6] Building Docker sandbox image..."
if [ -d "$INSTALL_DIR/docker" ]; then
  # Same path as the auto-update: labels the image with the docker/ tree it was built from.
  bash "$INSTALL_DIR/deploy/refresh-sandbox-image.sh" "$INSTALL_DIR" /dev/stdout
  echo "  Sandbox image built."
else
  echo "  No docker/ directory found, skipping sandbox image build."
fi

# --- 6. Install and start systemd service ---
echo "[6/6] Installing systemd service + IOC scrape timers..."
cp "$INSTALL_DIR/deploy/${SERVICE_FILE}" /etc/systemd/system/
cp "$INSTALL_DIR/deploy/${SCRAPE_SERVICE}" /etc/systemd/system/
cp "$INSTALL_DIR/deploy/${SCRAPE_TIMER}" /etc/systemd/system/
cp "$INSTALL_DIR/deploy/${SCRAPE_LIGHT_SERVICE}" /etc/systemd/system/
cp "$INSTALL_DIR/deploy/${SCRAPE_LIGHT_TIMER}" /etc/systemd/system/
systemctl daemon-reload
systemctl enable "$SERVICE_FILE"
systemctl start "$SERVICE_FILE"
# Two timers drive IOC refresh:
#   - muaddib-scrape-light.timer (every 15min): light feeds incl. OSM, Shai-Hulud, Datadog, OSV-API
#   - muaddib-scrape.timer (every 6h): deep refresh incl. OSV zip dumps, OSSF, Aikido, GitHub Advisory
# We enable the .timer units (not the .service units) so systemd schedules them.
systemctl enable "$SCRAPE_LIGHT_TIMER"
systemctl start "$SCRAPE_LIGHT_TIMER"
systemctl enable "$SCRAPE_TIMER"
systemctl start "$SCRAPE_TIMER"

echo ""
echo "============================================"
echo "  Setup complete!"
echo "============================================"
echo ""
echo "  Monitor status:    systemctl status muaddib-monitor"
echo "  Light scrape:      systemctl list-timers muaddib-scrape-light"
echo "  Full scrape:       systemctl list-timers muaddib-scrape"
echo "  View logs:         journalctl -u muaddib-monitor -f"
echo "                     journalctl -u muaddib-scrape-light -f"
echo "                     journalctl -u muaddib-scrape -f"
echo "  Configuration:   /opt/muaddib/.env"
echo ""
echo "  Create /opt/muaddib/.env with:"
echo "    MUADDIB_MONITOR_SANDBOX=true"
echo "    MUADDIB_WEBHOOK_URL=https://hooks.slack.com/services/..."
echo "    # Optional: real-time push of alerts to muad-api dashboard"
echo "    MUADDIB_API_URL=https://api.muaddib.example.com"
echo "    MUADDIB_INGEST_TOKEN=<must match muad-api INGEST_TOKEN>"
echo "    # Optional: OpenSourceMalware.com community feed (60 req/min free tier)"
echo "    OSM_API_TOKEN=osm_<your-token-from-opensourcemalware.com>"
echo ""
