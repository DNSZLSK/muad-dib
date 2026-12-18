'use strict';
// Loaded with -r before a package bin (sandbox-runner.sh, 3b): marks the start of the bin
// with the date it sees and its PID (matched with the preload INIT line), then removes the
// libfaketime setting file before the bin loads, as the entry point step does.
try { require('fs').unlinkSync(require('os').homedir() + '/.faketimerc'); } catch { /* not set */ }
process.stderr.write('[BIN_START] t=' + Date.now() + ' pid=' + process.pid + '\n');
