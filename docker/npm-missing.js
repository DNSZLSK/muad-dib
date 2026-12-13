'use strict';

// Diagnostic only. Never use package-controlled output to select a retry.
async function extract(input, target) {
  const found = new Map();
  const lines = require('readline').createInterface({ input, crlfDelay: Infinity });
  for await (const line of lines) {
    if (line.length > 2048) continue;
    const body = line.match(/^npm (?:error|ERR!)\s+(.+)$/)?.[1];
    if (!body) continue;
    const spec = body.match(/^404\s+(?:The requested resource )?'([^']+)' (?:could not be found|is not in this registry)/)?.[1]
      || body.match(/^notarget No matching version found for (.+?)\.?$/)?.[1];
    let name, version;
    if (spec) {
      const at = spec.lastIndexOf('@');
      if (at < 1) continue;
      name = spec.slice(0, at);
      version = spec.slice(at + 1);
      if (!/^[\w.*^~+<>=| -]{1,128}$/.test(version)) continue;
      version = version.replace(/ /g, '%20').replace(/\|/g, '%7C');
    } else {
      const url = body.match(/^404 Not Found - GET (https?:\/\/\S+)/)?.[1];
      if (!url) continue;
      try {
        name = decodeURIComponent(new URL(url).pathname.slice(1)).split('/-/')[0];
      } catch { continue; }
    }
    if (name.length > 214 || !/^(?:@[\w.-]+\/)?[\w-][\w.-]*$/.test(name)) continue;
    if (!found.has(name) && found.size >= 8) continue;
    if (!found.has(name)) found.set(name, new Set());
    const versions = found.get(name);
    if (version && versions.size < 8) versions.add(version);
  }
  const result = { missing_dependency: [], missing_target: [] };
  for (const [name, versions] of found) {
    const list = name === target ? result.missing_target : result.missing_dependency;
    for (const v of versions.size ? versions : ['?']) {
      if (list.length < 8) list.push(name + '@' + v);
    }
  }
  return result;
}

module.exports = extract;
if (require.main === module) {
  extract(process.stdin, process.argv[2]).then(result => console.log(JSON.stringify(result)));
}
