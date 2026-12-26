/*
 * MUAD'DIB — Supply-chain threat detection for npm & PyPI
 * Copyright (C) 2026 DNSZLSK
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License version 3,
 * as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

const https = require('https');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const AdmZip = require('adm-zip');
const { MAX_TARBALL_SIZE, DOWNLOAD_TIMEOUT, MAX_EXTRACTED_SIZE } = require('./constants.js');
const { registryAuthHeaders } = require('./registry-auth.js');
const { auditTarGz } = require('./tar-audit.js');

// Allowed redirect domains for tarball downloads (SSRF protection)
const ALLOWED_DOWNLOAD_DOMAINS = [
  'registry.npmjs.org',
  'registry.yarnpkg.com',
  'pypi.org',
  'files.pythonhosted.org'
];

// Private IP ranges — block redirects to internal networks
const PRIVATE_IP_PATTERNS = [
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2[0-9]|3[0-1])\./,
  /^192\.168\./,
  /^0\./,
  /^169\.254\./,
  /^::1$/,
  /^::ffff:127\./,
  /^fc00:/,
  /^fe80:/,
  /^ff/i,                      // IPv6 multicast (RFC 4291 ff00::/8)
  /^2001:0?db8:/i,             // IPv6 documentation (RFC 3849 2001:db8::/32)
  /^100:/,                     // IPv6 discard (RFC 6666 100::/64)
  /^64:ff9b:/i                 // IPv6 NAT64 well-known (RFC 6052 64:ff9b::/96)
];

/**
 * Normalize a hostname by unwrapping IPv6-mapped IPv4 addresses
 * and converting decimal IP notation to dotted notation.
 * @param {string} hostname - Raw hostname from URL
 * @returns {string} Normalized hostname for SSRF validation
 */
function normalizeHostname(hostname) {
  hostname = hostname.toLowerCase();
  // Unwrap IPv6-mapped IPv4: ::ffff:192.168.1.1 → 192.168.1.1
  if (hostname.startsWith('::ffff:')) {
    const ipv4Part = hostname.slice(7);
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(ipv4Part)) {
      return ipv4Part;
    }
  }
  // Convert integer IP notation (decimal or hex): 2130706433 or 0x7f000001 → 127.0.0.1
  if (/^(0x[\da-f]+|\d+)$/i.test(hostname)) {
    const num = hostname.startsWith('0x') ? parseInt(hostname, 16) : parseInt(hostname, 10);
    if (num > 0 && num < 4294967296) {
      return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join('.');
    }
  }
  // Convert dotted IP with octal/hex octets: 0177.0.0.01 or 0x7f.0.0.1 → 127.0.0.1
  if (/^[\da-fox.]+$/i.test(hostname)) {
    const parts = hostname.split('.');
    if (parts.length === 4) {
      const octets = parts.map(p => {
        if (/^0x[\da-f]+$/i.test(p)) return parseInt(p, 16);
        if (/^0\d+$/.test(p)) return parseInt(p, 8);
        return parseInt(p, 10);
      });
      if (octets.every(o => !isNaN(o) && o >= 0 && o <= 255)) {
        return octets.join('.');
      }
    }
  }
  return hostname;
}

/**
 * Validates that a redirect URL is allowed (SSRF protection).
 * Only HTTPS to whitelisted domains is permitted.
 * Normalizes IPv6-mapped IPv4 and decimal IP notation before validation.
 * @param {string} redirectUrl - The redirect target URL
 * @returns {{allowed: boolean, error?: string}}
 */
function isAllowedDownloadRedirect(redirectUrl) {
  try {
    const urlObj = new URL(redirectUrl);
    if (urlObj.protocol !== 'https:') {
      return { allowed: false, error: `Redirect blocked: non-HTTPS protocol ${urlObj.protocol}` };
    }
    const rawHostname = urlObj.hostname.toLowerCase();
    const hostname = normalizeHostname(rawHostname);
    // Block private IP addresses (check both raw and normalized)
    if (PRIVATE_IP_PATTERNS.some(p => p.test(hostname) || p.test(rawHostname))) {
      return { allowed: false, error: `Redirect blocked: private IP ${rawHostname}` };
    }
    const domainAllowed = ALLOWED_DOWNLOAD_DOMAINS.some(domain =>
      hostname === domain || hostname.endsWith('.' + domain)
    );
    if (!domainAllowed) {
      return { allowed: false, error: `Redirect blocked: domain ${hostname} not in allowlist` };
    }
    return { allowed: true };
  } catch {
    return { allowed: false, error: `Redirect blocked: invalid URL ${redirectUrl}` };
  }
}

/**
 * Check if an IP address is private/internal.
 */
function isPrivateIP(ip) {
  const normalized = normalizeHostname(ip);
  return PRIVATE_IP_PATTERNS.some(p => p.test(normalized));
}

/**
 * Resolve hostname to IP and validate it's not a private address.
 * Prevents DNS rebinding attacks where a domain initially resolves to
 * a public IP but later rebinds to a private IP.
 */
async function safeDnsResolve(hostname) {
  // Skip for IP addresses (already validated in isAllowedDownloadRedirect)
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
    if (isPrivateIP(hostname)) throw new Error(`DNS rebinding blocked: ${hostname} is private`);
    return hostname;
  }
  const dns = require('dns');
  const [v4, v6] = await Promise.allSettled([
    dns.promises.resolve4(hostname),
    dns.promises.resolve6(hostname),
  ]);
  const addresses = [
    ...(v4.status === 'fulfilled' ? v4.value : []),
    ...(v6.status === 'fulfilled' ? v6.value : []),
  ];
  if (addresses.length === 0) {
    throw new Error(`DNS resolution failed for ${hostname}`);
  }
  for (const addr of addresses) {
    if (isPrivateIP(addr)) {
      throw new Error(`DNS rebinding blocked: ${hostname} resolved to private IP ${addr}`);
    }
  }
  return addresses[0];
}

/**
 * Download a file from HTTPS URL to disk, with SSRF-safe redirect handling.
 * @param {string} url - Source URL (must be HTTPS)
 * @param {string} destPath - Local file path to write to
 * @param {number} [timeoutMs] - Download timeout in ms (default: DOWNLOAD_TIMEOUT)
 * @returns {Promise<number>} Number of bytes downloaded
 */
const MAX_REDIRECTS = 5;

/* eslint-disable security/detect-non-literal-fs-filename -- reviewed 2026-11-14 (zip-slip audit):
   from here to extractArchive, every fs path is either a destination chosen by an internal caller
   (a temp dir it created: destPath, destDir, tgzPath) or derived from it with path.join on a
   constant ("package") or on a name already listed in destDir after extraction. Names coming from
   inside an archive never reach fs here: zip entries are resolved and refused if they escape destDir
   before extractAllTo, and tar refuses ".." members by default (GNU tar and bsdtar). */
function downloadToFile(url, destPath, timeoutMs = DOWNLOAD_TIMEOUT) {
  // DNS rebinding protection: validate hostname before connecting
  const parsedUrl = new URL(url);
  return safeDnsResolve(parsedUrl.hostname).then(() => {
    return new Promise((resolve, reject) => {
      const doRequest = (requestUrl, redirectCount) => {
        if (redirectCount === undefined) redirectCount = 0;
        if (redirectCount >= MAX_REDIRECTS) {
          return reject(new Error(`Too many redirects (${MAX_REDIRECTS}) for ${url}`));
        }
        const req = https.get(requestUrl, { timeout: timeoutMs, headers: registryAuthHeaders(requestUrl) }, (res) => {
          if (res.statusCode === 301 || res.statusCode === 302) {
            res.resume();
            const location = res.headers.location;
            if (!location) return reject(new Error(`Redirect without Location for ${requestUrl}`));
            // Resolve relative redirects against the request URL
            const absoluteLocation = new URL(location, requestUrl).href;
            const check = isAllowedDownloadRedirect(absoluteLocation);
            if (!check.allowed) {
              return reject(new Error(check.error));
            }
            return doRequest(absoluteLocation, redirectCount + 1);
          }
          if (res.statusCode === 429) {
            res.resume();
            // Signal the host's brain to back off (escalating pause). Host is
            // URL-derived: this path downloads npm tarballs AND pypi wheels.
            try { const lim = require('./http-limiter.js'); lim.signal429(lim.hostForUrl(requestUrl)); } catch {}
            return reject(new Error(`HTTP 429 rate limited for ${requestUrl}`));
          }
          if (res.statusCode < 200 || res.statusCode >= 300) {
            res.resume();
            return reject(new Error(`HTTP ${res.statusCode} for ${requestUrl}`));
          }
          const contentLength = parseInt(res.headers['content-length'], 10);
          if (contentLength && contentLength > MAX_TARBALL_SIZE) {
            res.resume();
            return reject(new Error(`Package too large: ${contentLength} bytes (max ${MAX_TARBALL_SIZE})`));
          }
          const fileStream = fs.createWriteStream(destPath);
          let downloadedBytes = 0;
          res.on('data', (chunk) => {
            downloadedBytes += chunk.length;
            if (downloadedBytes > MAX_TARBALL_SIZE) {
              res.destroy();
              fileStream.destroy();
              try { fs.unlinkSync(destPath); } catch {}
              reject(new Error(`Package too large: ${downloadedBytes}+ bytes (max ${MAX_TARBALL_SIZE})`));
            }
          });
          res.pipe(fileStream);
          fileStream.on('finish', () => resolve(downloadedBytes));
          fileStream.on('error', (err) => {
            try { fs.unlinkSync(destPath); } catch {}
            reject(err);
          });
          res.on('error', (err) => {
            fileStream.destroy();
            try { fs.unlinkSync(destPath); } catch {}
            reject(err);
          });
        });
        req.on('error', reject);
        req.on('timeout', () => {
          req.destroy();
          reject(new Error(`Timeout downloading ${requestUrl}`));
        });
      };
      doRequest(url);
    });
  });
}

/**
 * Detect archive format from a path/URL extension.
 * URL-derived names are reliable enough here: PyPI's `urls[].packagetype`
 * + filename are authoritative, npm tarballs are always `.tgz`. Returns
 * 'targz', 'zip', or 'unknown'. Callers either pass an `options.format`
 * override or trust this detection.
 *
 * @param {string} archivePath - Path or URL ending in the archive filename
 * @returns {'targz'|'zip'|'unknown'}
 */
function detectArchiveFormat(archivePath) {
  if (typeof archivePath !== 'string') return 'unknown';
  const lower = archivePath.toLowerCase();
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) return 'targz';
  if (lower.endsWith('.whl') || lower.endsWith('.zip')) return 'zip';
  return 'unknown';
}

// SECURITY (M4 — audit 2026-07): PARTIAL tar-bomb mitigation.
// Reads the gzip ISIZE trailer (last 4 bytes = uncompressed size mod 2^32) in O(1) memory,
// synchronously, so _extractTarGzImpl can reject a declared-oversize archive BEFORE spawning
// `tar` (rejecting pre-spawn matters: worker.terminate() can orphan a running tar child that
// keeps writing to disk). LIMITATION — this is a PARTIAL mitigation, NOT a hard cap: because
// ISIZE is mod 2^32, a bomb forged to a multiple of 4GB + (<1GB) wraps under the cap and evades
// this hint; that narrow residual falls back to the 60s tar timeout. A complete cap requires
// streaming decompression, which would make extraction async and ripple to all sync callers —
// tracked as separate tech debt, deliberately not done here.
function readGzipUncompressedHint(tgzPath) {
  let fd;
  try {
    fd = fs.openSync(tgzPath, 'r');
    const { size } = fs.fstatSync(fd);
    if (size < 18) return null; // too small to be a valid gzip member
    const magic = Buffer.alloc(2);
    fs.readSync(fd, magic, 0, 2, 0);
    if (magic[0] !== 0x1f || magic[1] !== 0x8b) return null; // not gzip — let tar error naturally
    const isize = Buffer.alloc(4);
    fs.readSync(fd, isize, 0, 4, size - 4);
    return isize.readUInt32LE(0);
  } catch {
    return null; // unreadable hint — never block extraction on a hint failure
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* ignore */ } }
  }
}

/**
 * Extract a tar.gz tarball with the system `tar` binary. Used for npm
 * tarballs and PyPI sdists. Internal implementation — call extractArchive
 * for new code; extractTarGz remains as a thin wrapper for the existing
 * scanner/temporal-ast-diff.js callsite.
 */
function _extractTarGzImpl(tgzPath, destDir) {
  // SECURITY (M4): reject a declared-oversize gzip before `tar` ever runs. PARTIAL mitigation
  // (bypassable by a 4GB-multiple + <1GB forged bomb) — see readGzipUncompressedHint.
  const uncompressedHint = readGzipUncompressedHint(tgzPath);
  if (uncompressedHint !== null && uncompressedHint > MAX_EXTRACTED_SIZE) {
    throw new Error(
      `Tar extract refused: declared uncompressed size ${uncompressedHint} exceeds ${MAX_EXTRACTED_SIZE} (possible decompression bomb)`
    );
  }
  // Use cwd + relative paths so C: never appears in tar arguments
  // (GNU tar treats C: as remote host, bsdtar doesn't support --force-local)
  const tgzDir = path.dirname(path.resolve(tgzPath));
  const tgzName = path.basename(tgzPath);
  const relDest = path.relative(tgzDir, path.resolve(destDir)) || '.';
  let tarError = null;
  try {
    execFileSync('tar', ['xzf', tgzName, '-C', relDest, '--no-same-owner'], { cwd: tgzDir, timeout: 60_000, stdio: 'pipe' });
  } catch (err) {
    // SECURITY (partial-extraction evasion, 2026-11-14): GNU tar and bsdtar extract every
    // member they accept and exit non-zero on the ones they refuse ('..' names, writes through
    // a symlink). npm skips such entries and installs the rest (verified 2026-11-14 with a
    // real npm install: npm 10.9.0 Linux and 11.14.1 Windows exit 0 and require() loads the
    // package), so throwing here left an installable malicious package unscanned. Keep what was extracted and report it.
    // Still thrown: timeout/signal (status null), tar missing, or nothing extracted at all.
    if (typeof err.status !== 'number' || !_hasAnyEntry(destDir)) throw err;
    const stderr = err.stderr ? err.stderr.toString('utf8') : '';
    tarError = (stderr.trim() || err.message || 'tar exited non-zero').slice(0, 500);
  }
  const dir = _tarPackageRoot(destDir);
  if (tarError === null) return { dir, partial: false };
  const audit = auditTarGz(tgzPath);
  return {
    dir,
    partial: true,
    tarError,
    hostileMembers: audit.hostileMembers,
    auditTruncated: audit.truncated,
    auditError: audit.error || null
  };
}

/** The same report on the files npm would install (npm-layout.js). */
function _asInstalledByNpm(report, archivePath, destDir) {
  const { dir, problem } = require('./npm-layout.js').npmLayout(archivePath, destDir);
  const seen = dir ? { ...report, dir } : report;
  return problem && !seen.partial ? { ...seen, partial: true, tarError: problem, hostileMembers: [] } : seen;
}

function _hasAnyEntry(dir) {
  try { return fs.readdirSync(dir).length > 0; } catch { return false; }
}

function _tarPackageRoot(destDir) {
  // npm tarballs extract into a package/ subdirectory; detect it
  const packageSubdir = path.join(destDir, 'package');
  try {
    const stat = fs.lstatSync(packageSubdir);
    if (!stat.isSymbolicLink() && stat.isDirectory()) {
      return packageSubdir;
    }
  } catch {
    // packageSubdir doesn't exist or is a broken symlink — continue
  }
  // Otherwise return destDir itself (PyPI sdists vary)
  const entries = fs.readdirSync(destDir);
  if (entries.length === 1) {
    const single = path.join(destDir, entries[0]);
    try {
      const stat = fs.lstatSync(single);
      if (!stat.isSymbolicLink() && stat.isDirectory()) return single;
    } catch {
      // broken symlink or permission denied — skip
    }
  }
  return destDir;
}

/**
 * Extract a ZIP archive (PyPI wheels, generic zips) to a directory.
 * adm-zip is already a runtime dependency (used by src/ioc/scraper.js).
 *
 * Two hardening layers before extraction touches disk:
 *  1. zip-slip: resolve each entry path against destDir and reject anything
 *     that escapes. path.resolve normalizes ../, mixed separators, and
 *     absolute paths in a single pass.
 *  2. size cap: sum of uncompressed entry sizes must stay below
 *     MAX_TARBALL_SIZE — defends against zip bombs that pass tarball
 *     size checks but expand into multi-GB on disk.
 */
function _extractZipImpl(zipPath, destDir) {
  const zip = new AdmZip(zipPath);
  const entries = zip.getEntries();
  const resolvedDest = path.resolve(destDir);
  let totalUncompressed = 0;
  for (const entry of entries) {
    totalUncompressed += (entry.header && entry.header.size) || 0;
    if (totalUncompressed > MAX_TARBALL_SIZE) {
      throw new Error(
        `Zip extract refused: total uncompressed size ${totalUncompressed} exceeds ${MAX_TARBALL_SIZE}`
      );
    }
    const target = path.resolve(destDir, entry.entryName);
    if (target !== resolvedDest && !target.startsWith(resolvedDest + path.sep)) {
      throw new Error(`Unsafe zip entry escapes destDir: ${entry.entryName}`);
    }
  }
  zip.extractAllTo(destDir, /* overwrite */ true);
  // Wheels carry a flat layout (no leading `package/`); collapse into the
  // single top-level dir if there is exactly one (matches sdist behavior so
  // the scanner pipeline can treat the result uniformly).
  try {
    const top = fs.readdirSync(destDir);
    if (top.length === 1) {
      const single = path.join(destDir, top[0]);
      const stat = fs.lstatSync(single);
      if (!stat.isSymbolicLink() && stat.isDirectory()) return single;
    }
  } catch { /* ignore — fall back to destDir */ }
  return destDir;
}
/* eslint-enable security/detect-non-literal-fs-filename */

/**
 * Extract an archive to a directory, dispatching on file extension.
 * Supports `.tar.gz` / `.tgz` (tar) and `.whl` / `.zip` (adm-zip).
 *
 * @param {string} archivePath - Path to the archive on disk
 * @param {string} destDir - Destination directory (must exist)
 * @param {Object} [options]
 * @param {'targz'|'zip'} [options.format] - override auto-detection
 * @returns {string} Path to extracted package root
 * @throws {Error} when the format is unknown or extraction fails
 */
function extractArchive(archivePath, destDir, options = {}) {
  return extractArchiveDetailed(archivePath, destDir, options).dir;
}

/**
 * Same as extractArchive, but returns the extraction report so the caller can scan a
 * partial extraction and attach its findings (see extractionFindings).
 * With `options.ecosystem` 'npm', `dir` holds the files npm installs (npm-layout.js).
 * Zip archives keep the all-or-nothing refusal: pip refuses to install a wheel with an
 * escaping entry, so a refused wheel is not an installable evasion.
 *
 * @returns {{ dir: string, partial: boolean, tarError?: string,
 *   hostileMembers?: Array<{name: string, reason: string, via?: string}>,
 *   auditTruncated?: boolean, auditError?: string|null }}
 */
function extractArchiveDetailed(archivePath, destDir, options = {}) {
  const format = options.format || detectArchiveFormat(archivePath);
  if (format === 'targz') {
    const report = _extractTarGzImpl(archivePath, destDir);
    return options.ecosystem === 'npm' ? _asInstalledByNpm(report, archivePath, destDir) : report;
  }
  if (format === 'zip') return { dir: _extractZipImpl(archivePath, destDir), partial: false };
  throw new Error(`Unsupported archive format for ${path.basename(archivePath)}`);
}

/**
 * Threats describing an extraction report, injected into the scan through the
 * `extractionFindings` option. Empty for a complete extraction.
 * @param {Object} report - extractArchiveDetailed result
 * @returns {Array<Object>}
 */
function extractionFindings(report) {
  if (!report || !report.partial) return [];
  const threats = [];
  const hostile = Array.isArray(report.hostileMembers) ? report.hostileMembers : [];
  for (const m of hostile) {
    threats.push({
      type: 'archive_hostile_member',
      severity: 'HIGH',
      message: `Archive member refused by the extractor (${m.reason}${m.via ? ' via ' + m.via : ''}): ${m.name}. Packers (npm pack, python -m build) never produce such a member; tar refuses it and exits non-zero, which hides the package from scanners that abort on a tar failure, while npm skips the entry and installs the rest.`,
      file: 'package.json'
    });
  }
  threats.push({
    type: 'archive_partial_extraction',
    severity: 'LOW',
    message: `Partial extraction: tar refused part of the archive, only the extracted members were scanned (${report.tarError || 'tar exited non-zero'})${report.auditError ? '; member audit failed: ' + report.auditError : ''}.`,
    file: 'package.json'
  });
  return threats;
}

// Hard cap for off-thread extraction (OOM fix). Large legit packages can take
// 10-30s; 120s leaves headroom while still bounding a pathological extraction
// (the worker is terminated past this so a runaway cannot pin RSS forever).
const EXTRACT_OFFTHREAD_TIMEOUT_MS = parseInt(process.env.MUADDIB_EXTRACT_OFFTHREAD_TIMEOUT_MS, 10) || 120_000;

/**
 * Off-main-thread variant of extractArchive: runs the SAME synchronous extractor
 * in a worker thread (src/shared/extract-worker.js) so the caller's event loop
 * stays responsive during extraction. See extract-worker.js header for why this
 * is the OOM fix. Same return contract as extractArchive (resolves to the
 * extracted package root); rejects on extraction error, worker crash, or timeout.
 * Callers gate on archive size — small archives extract inline (cheaper than a
 * worker spawn), large ones offload here.
 *
 * @param {string} archivePath
 * @param {string} destDir   - must already exist
 * @param {Object} [options]
 * @param {'targz'|'zip'} [options.format] - override auto-detection
 * @param {number} [options.timeoutMs]     - hard cap; worker terminated past it
 * @returns {Promise<string>} extracted package root
 */
function extractArchiveOffThread(archivePath, destDir, options = {}) {
  const { Worker } = require('worker_threads');
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : EXTRACT_OFFTHREAD_TIMEOUT_MS;
  return new Promise((resolve, reject) => {
    let settled = false;
    const worker = new Worker(path.join(__dirname, 'extract-worker.js'), {
      workerData: { archivePath, destDir, format: options.format || null }
    });
    const finish = (fn) => { if (settled) return; settled = true; clearTimeout(timer); fn(); };
    const timer = setTimeout(() => finish(() => {
      worker.terminate().finally(() =>
        reject(new Error(`extractArchiveOffThread timeout after ${timeoutMs}ms: ${path.basename(archivePath)}`)));
    }), timeoutMs);
    if (timer && typeof timer.unref === 'function') timer.unref();
    worker.once('message', (msg) => finish(() => {
      worker.terminate();
      if (msg && msg.ok) resolve(msg.dir);
      else reject(new Error((msg && msg.error) || 'extractArchiveOffThread: worker reported failure'));
    }));
    worker.once('error', (err) => finish(() => { worker.terminate(); reject(err); }));
    worker.once('exit', (code) => finish(() =>
      reject(new Error(`extractArchiveOffThread: worker exited (${code}) without a result`))));
  });
}

/**
 * Backwards-compatible wrapper for the original tar.gz-only extractor.
 * Kept because src/scanner/temporal-ast-diff.js and existing tests still
 * import it by name. New code should call extractArchive instead.
 */
function extractTarGz(tgzPath, destDir) {
  return extractArchiveDetailed(tgzPath, destDir, { format: 'targz', ecosystem: 'npm' }).dir;
}

/**
 * Sanitize a package name for use in temporary directory names.
 * Removes path traversal sequences, slashes, and @ symbols.
 * @param {string} packageName - Raw package name
 * @returns {string} Safe string for directory names
 */
function sanitizePackageName(packageName) {
  return packageName
    .normalize('NFC')
    .replace(/[^\x20-\x7E]/g, '')   // Strip non-ASCII (Unicode confusables)
    .replace(/\.\./g, '')
    .replace(/[/\\]/g, '_')          // Both slash types → _
    .replace(/[@:]/g, '')            // @ and : (Windows drive letter)
    // eslint-disable-next-line no-control-regex -- intentional control-char strip (filename safety net)
    .replace(/[\x00-\x1F]/g, '');   // Control chars (safety net)
}

module.exports = {
  downloadToFile,
  extractTarGz,
  extractArchive,
  extractArchiveDetailed,
  extractionFindings,
  extractArchiveOffThread,
  detectArchiveFormat,
  _readGzipUncompressedHint: readGzipUncompressedHint,
  sanitizePackageName,
  isAllowedDownloadRedirect,
  normalizeHostname,
  isPrivateIP,
  safeDnsResolve,
  ALLOWED_DOWNLOAD_DOMAINS,
  PRIVATE_IP_PATTERNS,
  MAX_REDIRECTS
};
