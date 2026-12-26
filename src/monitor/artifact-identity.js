'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { parseManifest } = require('../shared/package-manifest.js');

function failure(reason) {
  const err = new Error('Artifact identity: ' + reason);
  err.code = 'ARTIFACT_IDENTITY';
  err.reason = reason;
  return err;
}

function hexDigest(algorithm, value, length) {
  if (typeof value !== 'string' || value.length !== length || /[^a-f0-9]/i.test(value)) return null;
  return algorithm + '-' + Buffer.from(value, 'hex').toString('base64');
}

function npmIntegrity(dist) {
  if (dist?.integrity != null) return dist.integrity;
  return hexDigest('sha1', dist?.shasum, 40);
}

function pypiIntegrity(file) {
  return hexDigest('sha256', file?.digests?.sha256, 64);
}

// Use the strongest published SRI algorithm. A weaker match cannot override it.
async function verifyBytes(file, integrity) {
  if (typeof integrity !== 'string' || !integrity.trim()) throw failure('integrity_missing');
  const entries = integrity.trim().split(/\s+/);
  const algorithm = ['sha512', 'sha384', 'sha256', 'sha1'].find(a => entries.some(s => s.startsWith(a + '-')));
  if (!algorithm) throw failure('integrity_invalid');
  const hash = crypto.createHash(algorithm);
  for await (const chunk of fs.createReadStream(file)) hash.update(chunk);
  if (!entries.includes(algorithm + '-' + hash.digest('base64'))) throw failure('integrity_mismatch');
}

function metadataFile(file) {
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.size > 4 * 1024 * 1024) throw failure('manifest_invalid');
  return fs.readFileSync(file, 'utf8');
}

function pythonMetadata(dir) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const wheels = entries.filter(e => e.name.endsWith('.dist-info'));
  const sdist = entries.some(e => e.name === 'PKG-INFO');
  // The download sits beside the extracted sdist in the private scan directory.
  if (!sdist && !wheels.length) {
    const roots = entries.filter(e => e.isDirectory());
    if (roots.length === 1 && fs.existsSync(path.join(dir, roots[0].name, 'PKG-INFO'))) {
      return pythonMetadata(path.join(dir, roots[0].name));
    }
  }
  if (wheels.length + Number(sdist) !== 1 || (wheels.length && !wheels[0].isDirectory())) {
    throw failure('manifest_ambiguous_or_missing');
  }
  const file = sdist ? path.join(dir, 'PKG-INFO') : path.join(dir, wheels[0].name, 'METADATA');
  const headers = metadataFile(file).split(/\r?\n\r?\n/, 1)[0].split(/\r?\n/);
  function field(key) {
    const matches = headers.filter(line => line.toLowerCase().startsWith(key + ':'));
    if (matches.length !== 1) throw failure('manifest_invalid');
    return matches[0].slice(key.length + 1).trim();
  }
  return { name: field('name'), version: field('version') };
}

// The registries publish a normalized version while the archive keeps the author's spelling.
const PRE_RELEASE = { alpha: 'a', beta: 'b', c: 'rc', pre: 'rc', preview: 'rc' };
const digits = value => value.replace(/^0+(?=\d)/, '');
const identifiers = value => value.split(/[-_.]/).map(id => /^\d+$/.test(id) ? digits(id) : id).join('.');

function canonicalNpm(version) {
  const m = /^(\d+)\.(\d+)\.(\d+)([0-9a-z.-]*)$/i.exec(version.trim().replace(/^[\s=v]+/, '').split('+', 1)[0]);
  if (!m) return null;
  let patch = m[3];
  let pre = m[4];
  // npm's loose parser reads "0.1.11.1" as 0.1.1-1.1.
  if (pre.startsWith('.') && patch.length > 1) {
    pre = patch.slice(-1) + pre;
    patch = patch.slice(0, -1);
  }
  const ids = pre.replace(/^-(?=.)/, '').split('.');
  if (pre && ids.includes('')) return null;
  pre = ids.map(id => /^\d+$/.test(id) ? digits(id) : id).join('.');
  return [m[1], m[2], patch].map(digits).join('.') + (pre && '-' + pre);
}

// PEP 440: [epoch!]release[pre][post][dev][+local]
function canonicalPypi(version) {
  const [publicPart, local, extra] = version.trim().toLowerCase().replace(/^v/, '').split('+');
  let rest = publicPart;
  const take = pattern => {
    const m = pattern.exec(rest);
    if (m) rest = rest.slice(m[0].length);
    return m;
  };
  const epoch = take(/^(\d+)!/);
  const release = take(/^\d[\d.]*/);
  if (!release || extra !== undefined || local === '') return null;
  const numbers = release[0].split('.');
  if (numbers.at(-1) === '' && rest) numbers.pop(); // the dot of ".dev1" / ".post1"
  if (numbers.includes('')) return null;
  while (numbers.length > 1 && digits(numbers.at(-1)) === '0') numbers.pop();
  const pre = take(/^[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*)/);
  const post = take(/^-()(\d+)/) || take(/^[-_.]?(post|rev|r)[-_.]?(\d*)/);
  const dev = take(/^[-_.]?(dev)[-_.]?(\d*)/);
  if (rest) return null;
  return digits(epoch ? epoch[1] : '0') + '!' + numbers.map(digits).join('.')
    + (pre ? (PRE_RELEASE[pre[1]] || pre[1]) + digits(pre[2] || '0') : '')
    + (post ? '.post' + digits(post[2] || '0') : '')
    + (dev ? '.dev' + digits(dev[2] || '0') : '')
    + (local ? '+' + identifiers(local) : '');
}

function canonicalVersion(ecosystem, version) {
  if (typeof version !== 'string' || version.length > 256) return null;
  return ecosystem === 'pypi' ? canonicalPypi(version) : canonicalNpm(version);
}

function sameVersion(ecosystem, a, b) {
  const canonical = canonicalVersion(ecosystem, a);
  return canonical !== null && canonical === canonicalVersion(ecosystem, b);
}

function verifyManifest(dir, ecosystem, name, version) {
  const normalize = value => ecosystem === 'pypi' ? value.toLowerCase().replace(/[-_.]+/g, '-') : value;
  try {
    const manifest = ecosystem === 'pypi' ? pythonMetadata(dir)
      : parseManifest(metadataFile(path.join(dir, 'package.json')));
    if (!name || !version || normalize(manifest.name) !== normalize(name) || !sameVersion(ecosystem, manifest.version, version)) {
      throw failure('manifest_mismatch');
    }
  } catch (err) {
    if (err.code === 'ARTIFACT_IDENTITY') throw err;
    throw failure('manifest_invalid');
  }
}

module.exports = { npmIntegrity, pypiIntegrity, verifyBytes, verifyManifest, sameVersion };
