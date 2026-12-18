# Base image pinned by digest (Scorecard: pinned-dependencies). node:24-alpine @ 2026-07-03.
# To bump: update tag AND digest together — re-verify with `docker buildx imagetools inspect node:24-alpine`.
FROM node:24-alpine@sha256:a0b9bf06e4e6193cf7a0f58816cc935ff8c2a908f81e6f1a95432d679c54fbfd

# Outils de monitoring
RUN apk add --no-cache strace curl tcpdump coreutils findutils jq iptables libfaketime openssl

# Non-root user for npm install (privilege drop via su in sandbox-runner.sh)
RUN adduser -D sandboxuser

# Dossier de travail avec bonnes permissions
WORKDIR /sandbox
RUN chown sandboxuser:sandboxuser /sandbox

# Script d'analyse (sed strips Windows CRLF line endings)
COPY sandbox-runner.sh /sandbox/
COPY npm-missing.js /opt/npm-missing.js
# Runner steps that execute no package code (su -s /opt/runner-step, see the script)
COPY runner-step.sh /opt/runner-step
RUN sed -i 's/\r$//' /sandbox/sandbox-runner.sh /opt/runner-step && chmod +x /sandbox/sandbox-runner.sh && chmod 0555 /opt/runner-step

# Preload script for runtime monkey-patching (time acceleration, API logging)
# Copied as node_setup.js to avoid revealing tool identity in /proc/self/cmdline
COPY preload.js /opt/node_setup.js

# Mock network server: DNS proxy + HTTP honeypot for behavioral capture
COPY mock-network.js /opt/mock-network.js

# Package bin step (sandbox-runner.sh, 3b bis): bin choice, and the start marker loaded before the bin
COPY bin-pick.js /opt/bin_pick.js
COPY bin-start.js /opt/bin_setup.js

# COPY keeps the modes of the build context, which may deny "other": set them explicitly
# (sandboxuser loads node_setup.js at the entry point step, bin_pick.js and bin_setup.js at the bin step).
RUN chmod 0755 /sandbox/sandbox-runner.sh && chmod 0444 /opt/node_setup.js /opt/mock-network.js /opt/npm-missing.js /opt/bin_pick.js /opt/bin_setup.js

# Pre-create install directory with correct ownership
RUN mkdir -p /sandbox/install && chown sandboxuser:sandboxuser /sandbox/install

# Pre-bake filesystem baseline for diff (avoids find / at runtime)
# Same expression as the snapshot after install in sandbox-runner.sh (/proc and /sys are
# kernel views, not files a package creates).
RUN find / \( -path /proc -o -path /sys \) -prune -o -type f -print 2>/dev/null | sort > /opt/fs-baseline.txt

# Entrypoint runs as root for iptables/tcpdump/dmesg access.
# npm install is dropped to sandboxuser via su in sandbox-runner.sh.
# --security-opt no-new-privileges is set by the Docker run args in sandbox.js.
ENTRYPOINT ["/sandbox/sandbox-runner.sh"]
