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
// The reader is linear in the text: nested text is read again at most MAX_DEPTH times.

const MAX_DEPTH = 8;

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

const newWord = () => ({ text: '', raw: '', subs: [], vars: [] });

/**
 * Splits a text into pipelines of commands.
 * A word keeps its text (each substitution or variable replaced by \0), its raw inner text,
 * the texts it substitutes and the variables it uses.
 */
function parse(text) {
  const pipelines = [];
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
    if (command.words.length || command.redirects.length || command.group !== null) pipeline.push(command);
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
    if (text[i] === '`') {
      end = findBackquote(text, i + 1);
      word.subs.push(text.slice(i + 1, end).replace(/\\([`$\\])/g, '$1'));
    } else if (text[i] === '$' && text[i + 1] === '(') {
      end = findClose(text, i + 2, '(', ')');
      word.subs.push(text.slice(i + 2, end));
    } else if (text[i] === '$' && text[i + 1] === '{') {
      const close = text.indexOf('}', i);
      end = close < 0 ? text.length : close;
      const name = /^\w+/.exec(text.slice(i + 2, Math.min(end, i + 130)));
      if (name) word.vars.push(name[0]);
    } else if (text[i] === '$') {
      const name = /^(?:[A-Za-z_]\w*|[0-9@*#?])/.exec(text.slice(i + 1, i + 130));
      if (!name) return -1;
      word.vars.push(name[0]);
      end = i + name[0].length;
    } else if (text[i] === '%') {
      const name = /^%([A-Za-z_]\w*)%/.exec(text.slice(i, i + 130));
      if (!name) return -1;
      word.vars.push(name[1].toUpperCase());
      end = i + name[0].length - 1;
    } else return -1;
    word.text += '\0';
    word.raw += text.slice(start, end + 1);
    return end;
  };

  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '\\' && (text[i + 1] === '\n' || text.startsWith('\r\n', i + 1))) { i += text[i + 1] === '\n' ? 1 : 2; continue; }
    if (c === '\n') {
      endPipeline();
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
        word.subs.push(text.slice(i + 2, end));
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

    word = word || newWord();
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

/** Host of a word that looks like an address, or null: "https://a.b/c", "a.b", "localhost:80". */
function hostOf(text) {
  if (text.startsWith('@') || text.startsWith('-')) return null;
  const host = text.replace(/^https?:\/\//i, '').split(/[/?#]/, 1)[0].replace(/:\d*$/, '');
  return host.includes('.') || LOCAL_HOST.test(host) ? host : null;
}

const KNOWN_PROGRAMS = new Set([...SHELLS, ...NETCAT, ...HTTP_TOOLS, ...DNS_TOOLS, ...COPY_TOOLS, ...IDENTITY_TOOLS, ...READERS, 'env', 'printenv', 'socat', 'telnet']);
function programName(word) {
  // In a shell c\url is curl, in cmd a\url is a path: the known program wins.
  const joined = word.text.replace(/\\/g, '').toLowerCase();
  if (KNOWN_PROGRAMS.has(joined)) return joined;
  return word.text.split(/[/\\]/).pop().toLowerCase().replace(/\.exe$/, '');
}
const isSocket = r => SOCKET_PATH.test(r.target.text);

/**
 * @param {string} text - one or several shell commands
 * @returns {{remoteShell: boolean, dataSent: null|'environment'|'identity'|'file', launched: Array<{cwd: string, file: string}>, npmRun: string[]}}
 */
function analyzeShellCommand(text) {
  const out = { remoteShell: false, dataSent: null, launched: [], npmRun: [] };
  const vars = new Map();
  const files = new Map();
  const sockets = new Set();
  let cwd = '';

  const send = data => {
    if (!data || data === 'socket') return;
    // The most serious kind is kept: whole environment, then file, then identity.
    const rank = { identity: 1, file: 2, environment: 3 };
    if (!out.dataSent || rank[data] > rank[out.dataSent]) out.dataSent = data;
  };
  const isRemote = r => isSocket(r) || ((r.op === '<&' || r.op === '>&') && sockets.has(r.target.text));
  const pathData = word => {
    const file = word.text.replace(/^@/, '');
    if (/^\/proc\/[^/]+\/environ$/.test(file)) return 'environment';
    return files.get(file) || (SENSITIVE_PATH.test(file) ? 'file' : null);
  };

  function wordData(word, depth) {
    let data = null;
    for (const sub of word.subs) data = run(sub, depth + 1, null) || data;
    for (const name of word.vars) data = vars.get(name) || (IDENTITY_VARS.has(name) ? 'identity' : null) || data;
    return data;
  }

  function sendWithHttp(name, args, data, input) {
    const hosts = args.map(w => hostOf(w.text)).filter(Boolean);
    if (hosts.length && hosts.every(h => LOCAL_HOST.test(h))) return;
    for (let i = 0; i < args.length; i++) {
      const previous = i ? args[i - 1].text : '';
      const value = args[i].text;
      if (OUTPUT_OPTION[name].test(previous)) continue;
      const signIn = USER_OPTION.test(previous) && args[i].subs.length === 0;
      if (!signIn) send(data[i]);
      const upload = /(?:^|=)[@<](.+)$/s.exec(value) || /^--(?:post|body|upload)-file=(.+)$/s.exec(value) || (UPLOAD_OPTION.test(previous) ? [null, value] : null);
      if (!upload) continue;
      if (upload[1] === '-') send(input);
      else send(pathData({ text: upload[1].split(';')[0] }));
    }
  }

  function runCommand(command, depth, input) {
    for (const r of command.redirects) {
      if (/^<>?$/.test(r.op)) input = pathData(r.target) || input;
      if (r.op === '<<<') input = wordData(r.target, depth) || input;
      if (isRemote(r) && (r.op.startsWith('<'))) input = 'socket';
    }
    if (command.group !== null) return run(command.group, depth + 1, input);

    let words = command.words;
    while (words.length) {
      const assignment = /^(\w+)=/.exec(words[0].text);
      if (assignment) {
        vars.set(assignment[1], wordData(words[0], depth));
        words = words.slice(1);
      } else if (KEYWORDS.has(words[0].text)) {
        if (words[0].text === 'exec' && words.length === 1) {
          for (const r of command.redirects) if (isSocket(r)) sockets.add(r.fd);
        }
        words = words.slice(1);
      } else if (words[0].text === 'timeout' || words[0].text === 'env' || words[0].text === 'xargs') {
        const next = words.findIndex((w, i) => i > 0 && !/^-|^\d+[smh]?$|^\w+=|^\{\}$/.test(w.text));
        if (next < 0) break;
        if (words[0].text === 'xargs' && input) {
          const tail = words.slice(next).map(w => ({ ...w }));
          vars.set('\0input', input);
          tail.push({ text: '\0', raw: '', subs: [], vars: ['\0input'] });
          for (const w of tail) if (w.text.includes('{}')) { w.text = w.text.replace(/\{\}/g, '\0'); w.vars = [...w.vars, '\0input']; }
          words = tail;
        } else words = words.slice(next);
      } else if (/^cmd(?:\.exe)?$/i.test(words[0].text) && /^\/c$/i.test(words[1]?.text || '')) {
        words = words.slice(2);
      } else break;
    }
    if (!words.length) return null;

    const name = programName(words[0]);
    const args = words.slice(1);
    const data = args.map(w => wordData(w, depth));
    if (wordData(words[0], depth) === 'socket') out.remoteShell = true;

    if (name === 'cd') { if (args[0]) cwd = `${cwd}${args[0].text}/`; return null; }
    if (name === 'for') {
      if (args[0]) vars.set(args[0].text, data.find(Boolean) || null);
      return null;
    }
    if (name === 'read') { for (const w of args) vars.set(w.text, input); return null; }
    if ((name === 'npm' || name === 'yarn' || name === 'pnpm') && args.length) {
      const target = args.filter(w => !w.text.startsWith('-') && w.text !== 'run' && w.text !== 'run-script')[0];
      if (target) out.npmRun.push(target.text);
      return null;
    }
    if (name === 'export' || name === 'declare') {
      if (!args.length || /^-[px]+$/.test(args[0].text)) return 'environment';
      args.forEach((w, i) => { const a = /^(\w+)=/.exec(w.text); if (a) vars.set(a[1], data[i]); });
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
      if (file) out.launched.push({ cwd, file: file.text });
      else if (command.heredoc) return run(command.heredoc, depth + 1, null);
      return null;
    }
    if (/[/\\]/.test(words[0].text) || /\.(?:sh|bash)$/.test(words[0].text)) out.launched.push({ cwd, file: words[0].text });

    if (NETCAT.has(name)) {
      const option = args.findIndex(w => /^-[a-z]*[ec]$/.test(w.text) || /^--(?:sh-)?exec$/.test(w.text));
      if (option >= 0 && args[option + 1] && SHELL_PROGRAM.test(args[option + 1].text)) out.remoteShell = true;
      send(input);
      data.forEach(send);
      return null;
    }
    if (name === 'telnet') { send(input); return null; }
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
    if (name === 'echo' || name === 'printf') return data.find(Boolean) || null;
    if (READERS.has(name)) {
      if (name === 'tee') args.forEach(w => files.set(w.text, input));
      return args.map(pathData).find(Boolean) || input;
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
      const read = pipeline.slice(0, last).flatMap(c => [...c.words, ...c.redirects.map(r => r.target)]).map(w => w.text);
      if (network(names[0]) || looped.some(f => read.includes(f))) out.remoteShell = true;
    }
    let data = input;
    for (const command of pipeline) {
      data = runCommand(command, depth, data);
      for (const r of command.redirects) {
        if (r.op !== '>' && r.op !== '>>' && r.op !== '&>' && r.op !== '>&' && r.op !== '>|') continue;
        if (r.fd !== '1') continue;
        if (isRemote(r)) send(data);
        else if (r.op !== '>&') files.set(r.target.text, data);
        data = null;
      }
    }
    return data;
  }

  // Returns the kind of data the text writes to its output.
  function run(source, depth, input) {
    if (depth > MAX_DEPTH) return null;
    let data = null;
    for (const pipeline of parse(source)) data = runPipeline(pipeline, depth, input) || data;
    return data;
  }

  run(text, 0, null);
  return out;
}

const NETWORK_SHELL_HINT = /\/dev\/(?:tcp|udp)\/|\b(?:nc|ncat|netcat|socat|telnet)\b/;
const opensRemoteShell = text => NETWORK_SHELL_HINT.test(text) && analyzeShellCommand(text).remoteShell;

module.exports = { analyzeShellCommand, opensRemoteShell };
