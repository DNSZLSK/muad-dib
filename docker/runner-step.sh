#!/bin/sh
# Runs one runner step that executes no package code, as sandboxuser:
#   su sandboxuser -s /opt/runner-step -c "<command>"
# su execs this program, not a shell. The gVisor trace parser takes a shell exec'd by su
# as the root of the package's processes (src/sandbox/gvisor-parser.js), so what this step
# runs (tar, mkdir, rm...) is not attributed to the package. Commands that run package
# code (npm install, the entry point) keep using su -s /bin/sh.
[ "$#" -eq 2 ] && [ "$1" = -c ] || { echo 'runner-step: expected -c <command>' >&2; exit 64; }
eval "$2"
