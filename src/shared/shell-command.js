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

// Reads shell commands as commands, not as text: quotes, pipes, groups, substitutions,
// redirections and simple variables. Nothing is ever executed. Two behaviours are reported:
//   remoteShell - a shell whose input or output is a network connection
//   dataSent    - data of the machine (whole environment, identity, sensitive file) given to
//                 a network tool. A download, a port check or a local server is neither.
// Every text read, nested or not, is charged to one budget (createLimits). When a bound stops the
// reading, what was found is kept and the reason is recorded: the caller marks the analysis incomplete.

const path = require('path');

const MAX_DEPTH = 8;
// Characters read again included: three times the largest file accepted by default.
const WORK_BUDGET = 30 * 1024 * 1024;
// Words, commands, substitutions and variables: each is an object in memory.
const MAX_TOKENS = 500000;
// Distinct scripts one text launches, and distinct npm scripts it runs.
const MAX_LAUNCHED = 1000;
const MAX_DIR_LENGTH = 4096;
// Fixed cost of one read, so that many empty substitutions are not free.
const READ_COST = 32;

/**
 * Budget shared by all the texts of one analysis. `reached` holds the bounds that stopped it.
 * renamed, routed: a script changed the name of the machine, or set a proxy.
 */
function createLimits(overrides = {}) {
  return { work: WORK_BUDGET, tokens: MAX_TOKENS, launched: MAX_LAUNCHED, renamed: false, routed: false, reached: new Set(), ...overrides };
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash']);
const SHELL_PROGRAM = /(?:^|[/\\\s:])(?:(?:ba|z|da|k|a)?sh|cmd|powershell|pwsh)(?:\.exe)?(?=$|[\s,])/i;
const NETCAT = new Set(['nc', 'ncat', 'netcat']);
const HTTP_TOOLS = new Set(['curl', 'wget']);
const DNS_TOOLS = new Set(['ping', 'nslookup', 'dig', 'host', 'getent', 'drill']);
const COPY_TOOLS = new Set(['scp', 'rsync']);
const IDENTITY_TOOLS = new Set(['whoami', 'hostname', 'id', 'ifconfig', 'ipconfig']);
const READERS = new Set(['cat', 'head', 'tail', 'base64', 'xxd', 'od', 'gzip', 'tar', 'less', 'more', 'strings', 'grep', 'sed', 'awk', 'cut', 'tr', 'sort', 'uniq', 'jq', 'tee', 'openssl', 'rev', 'paste', 'hexdump', 'fold']);
const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', 'time', 'exec', 'command', 'builtin', 'nohup', 'sudo', 'setsid', 'eval']);
const IDENTITY_VARS = new Set(['HOSTNAME', 'USER', 'USERNAME', 'LOGNAME', 'COMPUTERNAME', 'USERDOMAIN']);
const SENSITIVE_PATH = /(?:^|[/\\])etc[/\\](?:passwd|shadow|hosts|sudoers)$|(?:^|[/\\])\.(?:ssh|aws|gnupg|kube|docker|npmrc|netrc|git-credentials|bash_history|zsh_history|env)(?:$|[/\\])|(?:^|[/\\])wallet\.dat$/i;
const LOCAL_HOST = /^(?:localhost|127\.[\d.]+|0\.0\.0\.0|\[::1\])$/i;
const SOCKET_PATH = /^\/dev\/(?:tcp|udp)\//;
const OUTPUT_OPTION = { curl: /^(?:-o|--output|--output-dir|-D|--dump-header)$/, wget: /^(?:-O|--output-document|-P|--directory-prefix|-o)$/ };
const USER_OPTION = /^(?:-u|--user|--http-user)$/;
const UPLOAD_OPTION = /^(?:-T|--upload-file|--post-file|--body-file)$/;

/** Index of the character closing a group opened before `from`, or the end of the text. */
function findClose(text, from, open, close) {
  let depth = 1;
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (c === '\\') i++;
    else if (c === '\'') { const e = text.indexOf('\'', i + 1); if (e < 0) return text.length; i = e; }
    else if (c === '"') { for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === '\\') i++; }
    else if (c === open) depth++;
    else if (c === close && --depth === 0) return i;
  }
  return text.length;
}

function findBackquote(text, from) {
  for (let i = from; i < text.length; i++) {
    if (text[i] === '\\') i++;
    else if (text[i] === '`') return i;
  }
  return text.length;
}

// Kinds of data, from the least to the most serious. Text read from a socket is not data of the
// machine: between the two, the last one wins.
const RANK = { identity: 1, file: 2, environment: 3 };
function strongest(a, b) {
  if (!b) return a;
  if (!a || a === 'socket' || b === 'socket') return b;
  return RANK[b] > RANK[a] ? b : a;
}

// first: the first substitution or variable of the word, as { sub } or { name, plain }.
const newWord = () => ({ text: '', raw: '', subs: [], vars: [], first: null });

/**
 * Splits a text into pipelines of commands.
 * A word keeps its text (each substitution or variable replaced by \0), its raw inner text,
 * the texts it substitutes and the variables it uses.
 */
function parse(text, limits) {
  const pipelines = [];
  // One more object. False once the budget is spent: the reading stops on what is already split.
  const token = () => {
    if (limits.tokens > 0) { limits.tokens--; return true; }
    limits.reached.add('token-limit');
    return false;
  };
  let pipeline = [];
  let command = { words: [], redirects: [], group: null, heredoc: '' };
  let word = null;
  let redirect = null;
  let heredocs = [];

  const endWord = () => {
    if (!word) return;
    if (redirect) {
      if (redirect.op.startsWith('<<') && redirect.op !== '<<<') heredocs.push({ end: word.text, command });
      else command.redirects.push({ ...redirect, target: word });
      redirect = null;
    } else command.words.push(word);
    word = null;
  };
  const endCommand = () => {
    endWord();
    redirect = null;
    if (command.words.length || command.redirects.length || command.group !== null) { token(); pipeline.push(command); }
    command = { words: [], redirects: [], group: null, heredoc: '' };
  };
  const endPipeline = () => {
    endCommand();
    if (pipeline.length) pipelines.push(pipeline);
    pipeline = [];
  };
  // Substitution or variable at i. Returns the index of its last character, or -1.
  const expand = i => {
    const start = i;
    let end;
    let hole;
    if (text[i] === '`') {
      end = findBackquote(text, i + 1);
      hole = { sub: text.slice(i + 1, end).replace(/\\([`$\\])/g, '$1') };
    } else if (text[i] === '$' && text[i + 1] === '(') {
      end = findClose(text, i + 2, '(', ')');
      hole = { sub: text.slice(i + 2, end) };
    } else if (text[i] === '$' && text[i + 1] === '{') {
      const close = text.indexOf('}', i);
      end = close < 0 ? text.length : close;
      const name = /^\w+/.exec(text.slice(i + 2, Math.min(end, i + 130)));
      hole = { name: name ? name[0] : null, plain: !!name && end === i + 2 + name[0].length };
    } else if (text[i] === '$') {
      const name = /^(?:[A-Za-z_]\w*|[0-9@*#?])/.exec(text.slice(i + 1, i + 130));
      if (!name) return -1;
      hole = { name: name[0], plain: true };
      end = i + name[0].length;
    } else if (text[i] === '%') {
      const name = /^%([A-Za-z_]\w*)%/.exec(text.slice(i, i + 130));
      if (!name) return -1;
      hole = { name: name[1].toUpperCase(), plain: true };
      end = i + name[0].length - 1;
    } else return -1;
    if (token()) {
      if (hole.sub !== undefined) word.subs.push(hole.sub);
      else if (hole.name) word.vars.push(hole.name);
    }
    word.first = word.first || hole;
    word.text += '\0';
    word.raw += text.slice(start, end + 1);
    return end;
  };

  for (let i = 0; i < text.length; i++) {
    if (limits.reached.has('token-limit')) break;
    const c = text[i];
    if (c === '\\' && (text[i + 1] === '\n' || text.startsWith('\r\n', i + 1))) { i += text[i + 1] === '\n' ? 1 : 2; continue; }
    if (c === '\n') {
      endPipeline();
      // Several on one line follow each other: each text is read once.
      for (const h of heredocs) {
        const from = i + 1;
        let at = from;
        while (at < text.length) {
          const eol = text.indexOf('\n', at);
          const line = text.slice(at, eol < 0 ? text.length : eol).trim();
          at = eol < 0 ? text.length : eol + 1;
          if (line === h.end) break;
        }
        h.command.heredoc = text.slice(from, at);
        i = at - 1;
      }
      heredocs = [];
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\r') { endWord(); continue; }
    if (c === '#' && !word) {
      const eol = text.indexOf('\n', i);
      i = (eol < 0 ? text.length : eol) - 1;
      continue;
    }
    if (c === ';' || c === ')' || c === '&' || c === '|') {
      if (c === '&' && text[i + 1] === '>') {
        endWord();
        const op = text[i + 2] === '>' ? '&>>' : '&>';
        redirect = { fd: '1', op };
        i += op.length - 1;
        continue;
      }
      if (c === '|' && text[i + 1] !== '|') { endCommand(); if (text[i + 1] === '&') i++; continue; }
      if (c !== ')' && text[i + 1] === c) i++;
      endPipeline();
      continue;
    }
    if (c === '<' || c === '>') {
      const process = text[i + 1] === '(';
      if (process) {
        word = word || newWord();
        const end = findClose(text, i + 2, '(', ')');
        token();
        word.subs.push(text.slice(i + 2, end));
        word.first = word.first || { sub: null };
        word.text += '\0';
        i = end;
        continue;
      }
      const fd = word && /^\d+$/.test(word.raw) ? word.raw : null;
      if (fd !== null) word = null;
      endWord();
      const op = /^(?:<<<|<<-|<<|<>|<&|<|>>|>&|>\||>)/.exec(text.slice(i, i + 3))[0];
      redirect = { fd: fd ?? (c === '<' ? '0' : '1'), op };
      i += op.length - 1;
      continue;
    }
    if (!word && command.words.length === 0 && (c === '(' || (c === '{' && /\s/.test(text[i + 1] || '')))) {
      const end = findClose(text, i + 1, c, c === '(' ? ')' : '}');
      command.group = text.slice(i + 1, end);
      i = end;
      continue;
    }
    if (c === '(') { endPipeline(); continue; }

    if (!word) { token(); word = newWord(); }
    if (c === '\'') {
      const close = text.indexOf('\'', i + 1);
      const end = close < 0 ? text.length : close;
      const inner = text.slice(i + 1, end);
      word.text += inner;
      word.raw += inner;
      i = end;
    } else if (c === '"') {
      for (i++; i < text.length && text[i] !== '"'; i++) {
        const end = expand(i);
        if (end >= 0) { i = end; continue; }
        if (text[i] === '\\' && i + 1 < text.length) i++;
        word.text += text[i];
        word.raw += text[i];
      }
    } else {
      const end = expand(i);
      if (end >= 0) { i = end; continue; }
      // A backslash before a letter is a Windows path separator more often than an escape.
      if (c === '\\' && i + 1 < text.length && !/\w/.test(text[i + 1])) i++;
      word.text += text[i];
      word.raw += text[i];
    }
  }
  endPipeline();
  return pipelines;
}

const KNOWN_PROGRAMS = new Set([...SHELLS, ...NETCAT, ...HTTP_TOOLS, ...DNS_TOOLS, ...COPY_TOOLS, ...IDENTITY_TOOLS, ...READERS, 'env', 'printenv', 'socat', 'telnet']);
function programName(word) {
  // In a shell c\url is curl, in cmd a\url is a path: the known program wins.
  const joined = word.text.replace(/\\/g, '').toLowerCase();
  if (KNOWN_PROGRAMS.has(joined)) return joined;
  return word.text.split(/[/\\]/).pop().toLowerCase().replace(/\.exe$/, '');
}
const isSocket = r => SOCKET_PATH.test(r.target.text);

// Options read when looking for the destination of a command. Any other option makes the
// destination unknown: a proxy or a configuration file can send the request elsewhere.
const PLAIN_OPTION = {
  curl: /^(?:-[fsSLkvgGIiNq#]+|-[dFHXmowA].+|--(?:fail|silent|show-error|location|insecure|verbose|get|head|include|no-buffer|compressed|retry-connrefused|post\d+))$/s,
  wget: /^(?:-[qSc]+|-nv|--(?:quiet|no-verbose|spider|no-check-certificate|server-response|continue)|-[OtTU].+|--(?:output-document|tries|timeout|header|post-data|post-file|user-agent|method|body-data)=.*)$/s,
  nc: /^(?:-[vnuzN46]+|-[wiq]\d+)$/
};
const VALUE_OPTION = {
  curl: /^(?:-[fsSLkvgGIiNq#]*[omwXHdFAuT]|--(?:output|upload-file|max-time|connect-timeout|retry|retry-delay|retry-max-time|write-out|request|header|data|data-raw|data-binary|data-urlencode|form|user-agent|user))$/,
  wget: /^(?:-[qSc]*[OtTU]|--(?:output-document|tries|timeout|header|post-data|user-agent))$/,
  nc: /^-[vnuzN46]*[wiqp]$/
};

/**
 * @param {string} text - one or several shell commands
 * @param {Object} limits - budget shared with the other texts of the analysis (createLimits)
 * @returns {{remoteShell: boolean, dataSent: null|'environment'|'identity'|'file', launched: Array<{cwd: string, file: string, viaShell: boolean}>, npmRun: string[]}}
 */
function analyzeShellCommand(text, limits = createLimits()) {
  const out = { remoteShell: false, dataSent: null, launched: [], npmRun: [] };
  const known = new Set();
  const mentions = new Map();
  const selfNames = new Set();
  const vars = new Map();
  const files = new Map();
  const sockets = new Set();
  let cwd = '';

  const spend = n => {
    if (n > limits.work) { limits.reached.add('work-budget'); return false; }
    limits.work -= n;
    return true;
  };
  // A script or an npm script to follow, once each and within the bound.
  const follow = (list, key, entry) => {
    if (limits.launched === null || known.has(key)) return;
    if (known.size >= limits.launched) { limits.reached.add('launch-limit'); return; }
    known.add(key);
    list.push(entry);
  };
  const launch = (word, viaShell) => {
    // "$(dirname "$0")/x.sh" and "$DIR/x.sh": the unknown part is the directory of the script.
    const file = word.text.replace(/^\0[/\\]/, '');
    if (!file.includes('\0') && spend(cwd.length)) follow(out.launched, `file ${viaShell} ${cwd}\0${file}`, { cwd, file, viaShell });
  };

  const send = data => {
    if (!data || data === 'socket') return;
    out.dataSent = strongest(out.dataSent, data);
  };
  // The name of the machine sent to the machine itself says nothing to anybody.
  const sendTo = (where, data) => { if (!where || data !== 'identity') send(data); };

  // How many times a name appears other than as "$NAME" or "${NAME}": assigned, read, unset...
  function bareMentions(name) {
    if (!mentions.has(name)) {
      let count = Infinity;
      if (spend(text.length)) {
        count = 0;
        for (let at = text.indexOf(name); at !== -1; at = text.indexOf(name, at + name.length)) {
          const before = text[at - 1] || '';
          const after = text[at + name.length] || '';
          if (/\w/.test(before) || /\w/.test(after)) continue;
          const plain = before === '$' || (before === '%' && after === '%') ||
            (before === '{' && text[at - 2] === '$' && after === '}');
          if (!plain) count++;
        }
      }
      mentions.set(name, count);
    }
    return mentions.get(name);
  }
  // Is this substitution or variable the name of the machine, and nothing else?
  function isSelf(hole) {
    if (!hole) return false;
    if (typeof hole.sub === 'string') {
      const [command, ...options] = hole.sub.trim().split(/\s+/);
      return command === 'hostname' && options.every(o => /^-[a-zA-Z]+$/.test(o)) && !redefinesHostname();
    }
    if (!hole.plain) return false;
    if (hole.name === 'HOSTNAME' || hole.name === 'COMPUTERNAME') return !limits.renamed && bareMentions(hole.name) === 0;
    return selfNames.has(hole.name) && bareMentions(hole.name) === 1;
  }
  function redefinesHostname() {
    if (!mentions.has('\0hostname')) {
      mentions.set('\0hostname', !spend(text.length) || /\bhostname\s*\(\s*\)|\b(?:function|alias)\s+hostname\b/.test(text));
    }
    return mentions.get('\0hostname');
  }
  // 'local' (loopback), 'self' (own name) or null for a host, given as a whole.
  const hostKind = (host, word) => (LOCAL_HOST.test(host) ? 'local' : host === '\0' && isSelf(word.first) ? 'self' : null);

  /** Where a command connects: 'local', 'self', or null when it is, or may be, another machine. */
  function destination(tool, args) {
    if (limits.routed) return null;
    let where = null;
    for (let i = 0; i < args.length; i++) {
      const value = args[i].text;
      if (value.startsWith('-') && value !== '-') {
        if (VALUE_OPTION[tool].test(value)) i++;
        else if (!PLAIN_OPTION[tool].test(value)) return null;
        continue;
      }
      // nc: the host, then the ports.
      if (tool === 'nc' && where) continue;
      const host = tool === 'nc' ? value : value.replace(/^https?:\/\//i, '').split(/[/?#]/, 1)[0].replace(/:\d+$/, '');
      const kind = hostKind(host, args[i]);
      if (!kind) return null;
      where = where === 'self' ? 'self' : kind;
    }
    return where;
  }
  const isRemote = r => isSocket(r) || ((r.op === '<&' || r.op === '>&') && sockets.has(r.target.text));
  const pathData = word => {
    const file = word.text.replace(/^@/, '');
    if (/^\/proc\/[^/]+\/environ$/.test(file)) return 'environment';
    return files.get(file) || (SENSITIVE_PATH.test(file) ? 'file' : null);
  };

  function wordData(word, depth) {
    let data = null;
    for (const sub of word.subs) data = strongest(data, run(sub, depth + 1, null));
    for (const name of word.vars) data = strongest(data, vars.get(name) || (IDENTITY_VARS.has(name) ? 'identity' : null));
    return data;
  }
  function assign(name, data, word) {
    vars.set(name, data);
    if (/_proxy$/i.test(name)) limits.routed = true;
    if (name === 'HOSTNAME' || name === 'COMPUTERNAME') limits.renamed = true;
    if (word && word.text === `${name}=\0` && isSelf(word.first)) selfNames.add(name);
    else selfNames.delete(name);
  }

  function sendWithHttp(name, args, data, input) {
    const where = destination(name, args);
    if (where === 'local') return;
    for (let i = 0; i < args.length; i++) {
      const previous = i ? args[i - 1].text : '';
      const value = args[i].text;
      if (OUTPUT_OPTION[name].test(previous)) continue;
      const signIn = USER_OPTION.test(previous) && args[i].subs.length === 0;
      if (!signIn) sendTo(where, data[i]);
      const upload = /(?:^|=)[@<](.+)$/s.exec(value) || /^--(?:post|body|upload)-file=(.+)$/s.exec(value) || (UPLOAD_OPTION.test(previous) ? [null, value] : null);
      if (!upload) continue;
      if (upload[1] === '-') sendTo(where, input);
      else send(pathData({ text: upload[1].split(';')[0] }));
    }
  }

  function changeDir(dir) {
    if (!spend(cwd.length + dir.length)) return;
    const next = path.posix.normalize(`${cwd}${dir.replace(/\0/g, '.')}/`);
    if (next.length > MAX_DIR_LENGTH) limits.reached.add('path-limit');
    else cwd = next;
  }

  function runCommand(command, depth, input) {
    for (const r of command.redirects) {
      if (/^<>?$/.test(r.op)) input = pathData(r.target) || input;
      if (r.op === '<<<') input = wordData(r.target, depth) || input;
      if (isRemote(r) && (r.op.startsWith('<'))) input = 'socket';
    }
    if (command.group !== null) return run(command.group, depth + 1, input);

    let words = command.words;
    // Position of the command after its assignments and prefixes: moving it costs nothing.
    let at = 0;
    let fed = false;
    while (at < words.length) {
      const text = words[at].text;
      const assignment = /^(\w+)=/.exec(text);
      if (assignment) {
        assign(assignment[1], wordData(words[at], depth), words[at]);
        at++;
      } else if (KEYWORDS.has(text)) {
        if (text === 'exec' && at === words.length - 1) {
          for (const r of command.redirects) if (isSocket(r)) sockets.add(r.fd);
        }
        at++;
      } else if (text === 'timeout' || text === 'env' || text === 'xargs') {
        let next = at + 1;
        while (next < words.length && /^-|^\d+[smh]?$|^\w+=|^\{\}$/.test(words[next].text)) {
          if (/^\w+_proxy=/i.test(words[next].text)) limits.routed = true;
          next++;
        }
        if (next >= words.length) break;
        if (text === 'xargs' && input && !fed) {
          // The words that follow receive the input, once however many xargs there are.
          fed = true;
          const tail = words.slice(next).map(w => (w.text.includes('{}')
            ? { ...w, text: w.text.replace(/\{\}/g, '\0'), vars: [...w.vars, '\0input'] } : w));
          vars.set('\0input', input);
          tail.push({ ...newWord(), text: '\0', vars: ['\0input'] });
          words = tail;
          at = 0;
        } else at = next;
      } else if (/^cmd(?:\.exe)?$/i.test(text) && /^\/c$/i.test(words[at + 1]?.text || '')) {
        at += 2;
      } else break;
    }
    if (at) words = words.slice(at);
    if (!words.length) return null;

    const name = programName(words[0]);
    const args = words.slice(1);
    const data = args.map(w => wordData(w, depth));
    if (wordData(words[0], depth) === 'socket') out.remoteShell = true;

    if (name === 'cd') { if (args[0]) changeDir(args[0].text); return null; }
    if (name === 'for') {
      if (args[0]) assign(args[0].text, data.reduce(strongest, null));
      return null;
    }
    if (name === 'read') { for (const w of args) assign(w.text, input); return null; }
    if ((name === 'npm' || name === 'yarn' || name === 'pnpm') && args.length) {
      const target = args.filter(w => !w.text.startsWith('-') && w.text !== 'run' && w.text !== 'run-script')[0];
      if (target) follow(out.npmRun, `npm ${target.text}`, target.text);
      return null;
    }
    if (name === 'export' || name === 'declare') {
      if (!args.length || /^-[px]+$/.test(args[0].text)) return 'environment';
      args.forEach((w, i) => { const a = /^(\w+)=/.exec(w.text); if (a) assign(a[1], data[i], w); });
      return null;
    }
    if (SHELLS.has(name) || name === '.' || name === 'source') {
      if (SHELLS.has(name) && (command.redirects.some(isRemote) || input === 'socket')) out.remoteShell = true;
      const inline = args.findIndex(w => /^-[a-z]*c$/.test(w.text));
      if (inline >= 0) {
        if (data[inline + 1] === 'socket') out.remoteShell = true;
        return args[inline + 1] ? run(args[inline + 1].raw, depth + 1, input) : null;
      }
      const file = args.find(w => !w.text.startsWith('-'));
      if (file) launch(file, true);
      else if (command.heredoc) return run(command.heredoc, depth + 1, null);
      return null;
    }
    if (/[/\\]/.test(words[0].text) || /\.(?:sh|bash)$/.test(words[0].text)) launch(words[0], false);

    if (NETCAT.has(name)) {
      const option = args.findIndex(w => /^-[a-z]*[ec]$/.test(w.text) || /^--(?:sh-)?exec$/.test(w.text));
      if (option >= 0 && args[option + 1] && SHELL_PROGRAM.test(args[option + 1].text)) out.remoteShell = true;
      const where = destination('nc', args);
      // A port check sends nothing. The name it looks up is still sent.
      if (!args.some(w => /^-[vnuN46]*z[vnuN46]*$/.test(w.text))) sendTo(where, input);
      for (const d of data) sendTo(where, d);
      return null;
    }
    if (name === 'telnet') { sendTo(destination('nc', args), input); return null; }
    if (name === 'socat') {
      const all = args.map(w => w.text);
      if (all.some(a => /^(?:exec|system):/i.test(a) && SHELL_PROGRAM.test(a)) && all.some(a => /^(?:tcp|udp|openssl|ssl)/i.test(a))) out.remoteShell = true;
      return null;
    }
    if (HTTP_TOOLS.has(name)) { sendWithHttp(name, args, data, input); return null; }
    if (DNS_TOOLS.has(name)) {
      // The data must be part of a longer name; a machine looking up its own name is normal.
      // The payload option of ping carries bytes whatever the name asked.
      args.forEach((w, i) => {
        if (/\0[\w.-]*\.[\w-]*[a-z\0]/i.test(w.text) || (name === 'ping' && i > 0 && args[i - 1].text === '-p')) send(data[i]);
      });
      return null;
    }
    if (COPY_TOOLS.has(name)) {
      if (args.some(w => /^[^/\\]+:/.test(w.text))) args.forEach(w => send(pathData(w)));
      return null;
    }

    if (name === 'printenv' || name === 'set' || name === 'env') return args.length ? null : 'environment';
    if (IDENTITY_TOOLS.has(name)) return 'identity';
    if (name === 'echo' || name === 'printf') return data.reduce(strongest, null);
    if (READERS.has(name)) {
      if (name === 'tee') args.forEach(w => files.set(w.text, input));
      return args.map(pathData).reduce(strongest, null) || input;
    }
    return null;
  }

  function runPipeline(pipeline, depth, input) {
    // cat pipe | sh | nc host port > pipe, or nc | sh | nc: the shell is wired to the network.
    const names = pipeline.map(c => (c.words.length ? programName(c.words[0]) : ''));
    const network = n => NETCAT.has(n) || n === 'telnet';
    const last = names.length - 1;
    if (last > 0 && network(names[last]) && names.slice(0, last).some(n => SHELLS.has(n))) {
      const looped = pipeline[last].redirects.filter(r => r.op.startsWith('>')).map(r => r.target.text);
      const read = new Set(pipeline.slice(0, last).flatMap(c => [...c.words, ...c.redirects.map(r => r.target)]).map(w => w.text));
      if (network(names[0]) || looped.some(f => read.has(f))) out.remoteShell = true;
    }
    let data = input;
    for (const command of pipeline) {
      data = runCommand(command, depth, data);
      for (const r of command.redirects) {
        if (r.op !== '>' && r.op !== '>>' && r.op !== '&>' && r.op !== '>&' && r.op !== '>|') continue;
        if (r.fd !== '1') continue;
        if (isRemote(r)) sendTo(isSocket(r) ? hostKind(r.target.text.split('/')[3], r.target) : null, data);
        else if (r.op !== '>&') files.set(r.target.text, data);
        data = null;
      }
    }
    return data;
  }

  // Returns the kind of data the text writes to its output. A text over the remaining budget is
  // not read, shorter ones after it still are.
  function run(source, depth, input) {
    if (depth > MAX_DEPTH) { if (source.trim()) limits.reached.add('depth-limit'); return null; }
    if (!spend(source.length + READ_COST)) return null;
    let data = null;
    for (const pipeline of parse(source, limits)) data = strongest(data, runPipeline(pipeline, depth, input));
    return data;
  }

  run(text, 0, null);
  return out;
}

const NETWORK_SHELL_HINT = /\/dev\/(?:tcp|udp)\/|\b(?:nc|ncat|netcat|socat|telnet)\b/;
const opensRemoteShell = (text, limits) => NETWORK_SHELL_HINT.test(text) && analyzeShellCommand(text, limits).remoteShell;

module.exports = { analyzeShellCommand, opensRemoteShell, createLimits, WORK_BUDGET };
