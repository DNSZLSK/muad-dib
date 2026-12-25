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

const fs = require('fs');
const path = require('path');
// Stack-safe walker with acorn-walk's exact semantics (deep member/call chains, lot 2).
const walk = require('../shared/safe-walk.js');
const { getCallName } = require('../utils.js');
const { safeParse } = require('../shared/constants.js');
const { analyzeWithDeobfuscation } = require('../shared/analyze-helper.js');
const envFlow = require('./env-flow.js');
const { markIncomplete } = require('../shared/completeness.js');

// Module classification maps for intra-file taint tracking
const MODULE_SOURCE_METHODS = {
  os: {
    homedir: 'fingerprint_read',
    networkInterfaces: 'fingerprint_read', userInfo: 'fingerprint_read',
    hostname: 'telemetry_read', platform: 'telemetry_read', arch: 'telemetry_read',
    type: 'telemetry_read', release: 'telemetry_read',
    cpus: 'telemetry_read', totalmem: 'telemetry_read', freemem: 'telemetry_read'
  },
  fs: {
    readFileSync: 'credential_read', readFile: 'credential_read',
    readdirSync: 'credential_read', readdir: 'credential_read'
  },
  'fs/promises': {
    readFile: 'credential_read', readdir: 'credential_read'
  },
  child_process: {
    exec: 'command_output', execSync: 'command_output',
    spawn: 'command_output', spawnSync: 'command_output',
    execFile: 'command_output', execFileSync: 'command_output', fork: 'command_output'
  }
};

const MODULE_SINK_METHODS = {
  child_process: { exec: 'exec_sink', execSync: 'exec_sink', spawn: 'exec_sink', execFile: 'exec_sink', execFileSync: 'exec_sink', fork: 'exec_sink' },
  http: { request: 'network_send', get: 'network_send' },
  https: { request: 'network_send', get: 'network_send' },
  net: { connect: 'network_send', createConnection: 'network_send' },
  tls: { connect: 'network_send', createConnection: 'network_send' },
  dns: { resolve: 'network_send', lookup: 'network_send', resolve4: 'network_send', resolve6: 'network_send', resolveTxt: 'network_send' },
  fs: { writeFileSync: 'file_tamper', writeFile: 'file_tamper' },
  ws: { send: 'network_send', write: 'network_send' },
  mqtt: { publish: 'network_send', send: 'network_send' },
  'socket.io-client': { emit: 'network_send', send: 'network_send' },
  'socket.io': { emit: 'network_send', send: 'network_send' },
  // audit DF-H1 v2.11.15: 2026 sinks with clean direct call patterns
  undici: { request: 'network_send', fetch: 'network_send', stream: 'network_send' },
  'graphql-request': { request: 'network_send', gql: 'network_send' },
  '@apollo/client': { query: 'network_send', mutate: 'network_send' },
  '@grpc/grpc-js': {
    makeUnaryRequest: 'network_send',
    makeClientStreamRequest: 'network_send',
    makeServerStreamRequest: 'network_send',
    makeBidiStreamRequest: 'network_send'
  }
};

// Classification tables are dictionaries: an inherited Object.prototype member
// (constructor, toString, hasOwnProperty) must never read as a source or sink
// method, e.g. MODULE_SINK_METHODS[mod].toString or a taint whose source is
// 'constructor'. Null prototypes make every lookup an own-property lookup.
for (const table of [MODULE_SOURCE_METHODS, MODULE_SINK_METHODS]) {
  Object.setPrototypeOf(table, null);
  for (const methods of Object.values(table)) {
    if (methods && typeof methods === 'object') Object.setPrototypeOf(methods, null);
  }
}

// audit DF-H1 v2.11.15: 2026 exfil-prone modules. When imported, ANY call with a
// credential/env source in the same file → suspicious_module_sink MEDIUM with
// module attribution. Catches chained access (bot.telegram.sendMessage), dynamic
// methods (actor.exfil), and SDK fluent APIs that direct method matching misses.
const EXFIL_PRONE_MODULES = new Set([
  'telegraf', 'node-telegram-bot-api',
  'discord.js',
  '@dfinity/agent',
  'undici',
  '@grpc/grpc-js',
  '@apollo/client', 'graphql-request'
]);

// All tracked module names (for filtering in buildTaintMap). EXFIL_PRONE_MODULES
// must be tracked even when not in MODULE_SINK_METHODS so buildTaintMap registers
// them (e.g. require('telegraf') populates taintMap, enabling the heuristic).
const TRACKED_MODULES = new Set([
  ...Object.keys(MODULE_SOURCE_METHODS),
  ...Object.keys(MODULE_SINK_METHODS),
  ...EXFIL_PRONE_MODULES
]);

// Methods that execute commands — used for exec result capture detection
const EXEC_METHODS = new Set(['exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']);

/**
 * Pre-pass: builds a taint map from require() assignments.
 * Maps variable names to { source: moduleName, detail: 'module.method' }
 * Only tracks modules in MODULE_SOURCE_METHODS or MODULE_SINK_METHODS.
 */
function buildTaintMap(ast) {
  const taintMap = new Map();

  walk.simple(ast, {
    // ESM: import fs from 'fs' / import * as fs from 'fs' / import { exec } from 'child_process'
    // Mirrors module-graph/annotate-tainted.js so ESM and CJS produce symmetric taint maps.
    ImportDeclaration(node) {
      if (!node.source || typeof node.source.value !== 'string') return;
      const modName = node.source.value;
      if (!TRACKED_MODULES.has(modName)) return;
      for (const spec of node.specifiers) {
        if (!spec.local || spec.local.type !== 'Identifier') continue;
        if (spec.type === 'ImportDefaultSpecifier' || spec.type === 'ImportNamespaceSpecifier') {
          taintMap.set(spec.local.name, { source: modName, detail: modName });
        } else if (spec.type === 'ImportSpecifier') {
          const imported = spec.imported && spec.imported.type === 'Identifier'
            ? spec.imported.name
            : (spec.imported && spec.imported.value ? spec.imported.value : spec.local.name);
          taintMap.set(spec.local.name, { source: modName, detail: `${modName}.${imported}` });
        }
      }
    },
    VariableDeclarator(node) {
      if (!node.init) return;
      let init = node.init;
      if (init.type === 'AwaitExpression') init = init.argument;

      // Pattern: const x = require("os")
      if (node.id.type === 'Identifier' && init.type === 'CallExpression') {
        const callee = init.callee;
        if (callee.type === 'Identifier' && callee.name === 'require' && init.arguments.length > 0) {
          const arg = init.arguments[0];
          if (arg.type === 'Literal' && typeof arg.value === 'string' && TRACKED_MODULES.has(arg.value)) {
            taintMap.set(node.id.name, { source: arg.value, detail: arg.value });
          }
        }
        // Pattern: const client = mqtt.connect(url) — method call on tainted module
        // Propagates module taint to the result (e.g. mqtt.connect → client inherits mqtt)
        if (callee.type === 'MemberExpression' && callee.object?.type === 'Identifier') {
          const parentTaint = taintMap.get(callee.object.name);
          if (parentTaint && TRACKED_MODULES.has(parentTaint.source)) {
            taintMap.set(node.id.name, { source: parentTaint.source, detail: parentTaint.source });
          }
        }
        // Pattern: const socket = io(url) — bare call on tainted variable (e.g. socket.io-client)
        if (callee.type === 'Identifier' && callee.name !== 'require') {
          const parentTaint = taintMap.get(callee.name);
          if (parentTaint && TRACKED_MODULES.has(parentTaint.source)) {
            taintMap.set(node.id.name, { source: parentTaint.source, detail: parentTaint.source });
          }
        }
      }

      // Pattern: const { exec, spawn } = require("child_process")
      if (node.id.type === 'ObjectPattern' && init.type === 'CallExpression') {
        const callee = init.callee;
        if (callee.type === 'Identifier' && callee.name === 'require' && init.arguments.length > 0) {
          const arg = init.arguments[0];
          if (arg.type === 'Literal' && typeof arg.value === 'string' && TRACKED_MODULES.has(arg.value)) {
            for (const prop of node.id.properties) {
              if (prop.type === 'Property' && prop.value?.type === 'Identifier') {
                const methodName = prop.key?.type === 'Identifier' ? prop.key.name : (prop.key?.value || '');
                taintMap.set(prop.value.name, { source: arg.value, detail: `${arg.value}.${methodName}` });
              }
            }
          }
        }
      }

      // Pattern: const e = process.env
      if (node.id.type === 'Identifier' && init.type === 'MemberExpression') {
        const obj = init.object;
        const prop = init.property;
        if (obj?.type === 'Identifier' && obj.name === 'process' &&
            prop?.type === 'Identifier' && prop.name === 'env') {
          taintMap.set(node.id.name, { source: 'process.env', detail: 'process.env' });
        }
      }

      // Pattern: const h = x.homedir where x is tainted as "os"
      if (node.id.type === 'Identifier' && init.type === 'MemberExpression') {
        const obj = init.object;
        const prop = init.property;
        if (obj?.type === 'Identifier' && prop?.type === 'Identifier') {
          const parentTaint = taintMap.get(obj.name);
          if (parentTaint && TRACKED_MODULES.has(parentTaint.source)) {
            taintMap.set(node.id.name, { source: parentTaint.source, detail: `${parentTaint.source}.${prop.name}` });
          }
        }
      }

      // B8 fix: const fn = tools.read — resolve object property alias to tainted method
      if (node.id.type === 'Identifier' && init.type === 'MemberExpression' &&
          init.object?.type === 'Identifier' && init.property?.type === 'Identifier') {
        const aliasKey = `${init.object.name}.${init.property.name}`;
        const aliasTaint = taintMap.get(aliasKey);
        if (aliasTaint && TRACKED_MODULES.has(aliasTaint.source)) {
          taintMap.set(node.id.name, aliasTaint);
        }
      }

      // Pattern: const socket = new ws(...) — constructor instantiation taint
      // Allows tracking methods on instances of tracked modules (e.g. socket.send)
      if (node.id.type === 'Identifier' && init.type === 'NewExpression') {
        const ctor = init.callee;
        if (ctor.type === 'Identifier') {
          const parentTaint = taintMap.get(ctor.name);
          if (parentTaint && TRACKED_MODULES.has(parentTaint.source)) {
            taintMap.set(node.id.name, { source: parentTaint.source, detail: parentTaint.source });
          }
        }
      }

      // B9 fix: const [x] = [fs.readFileSync(...)] — array destructuring taint
      if (node.id.type === 'ArrayPattern' && init.type === 'ArrayExpression') {
        for (let i = 0; i < node.id.elements.length && i < init.elements.length; i++) {
          const elem = node.id.elements[i];
          const val = init.elements[i];
          if (!elem || elem.type !== 'Identifier' || !val) continue;
          if (val.type === 'CallExpression' && val.callee?.type === 'MemberExpression' &&
              val.callee.object?.type === 'Identifier' && val.callee.property?.type === 'Identifier') {
            const parentTaint = taintMap.get(val.callee.object.name);
            if (parentTaint && TRACKED_MODULES.has(parentTaint.source)) {
              taintMap.set(elem.name, { source: parentTaint.source, detail: `${parentTaint.source}.${val.callee.property.name}` });
            }
          }
        }
      }

      // B5 fix: const tools = { read: fs.readFileSync, home: os.homedir }
      // Track object properties that reference tainted module methods as tainted aliases
      if (node.id.type === 'Identifier' && init.type === 'ObjectExpression') {
        for (const prop of init.properties) {
          if (prop.type !== 'Property') continue;
          const key = prop.key?.type === 'Identifier' ? prop.key.name :
                      (prop.key?.type === 'Literal' ? String(prop.key.value) : null);
          if (!key) continue;
          // Property value is a MemberExpression on a tainted module: fs.readFileSync, os.homedir
          if (prop.value?.type === 'MemberExpression' &&
              prop.value.object?.type === 'Identifier' &&
              prop.value.property?.type === 'Identifier') {
            const parentTaint = taintMap.get(prop.value.object.name);
            if (parentTaint && TRACKED_MODULES.has(parentTaint.source)) {
              const methodName = prop.value.property.name;
              // Store as "objName.key" so tools.read calls are resolved
              taintMap.set(`${node.id.name}.${key}`, {
                source: parentTaint.source,
                detail: `${parentTaint.source}.${methodName}`
              });
            }
          }
        }
      }
    }
  });

  return taintMap;
}

async function analyzeDataFlow(targetPath, options = {}) {
  const budget = envFlow.createFlowBudget();
  return analyzeWithDeobfuscation(targetPath, (content, file, base) => analyzeFile(content, file, base, budget), {
    deobfuscate: options.deobfuscate,
    component: 'analyzeDataFlow',
    byteBudget: options.byteBudget
  });
}

/**
 * The network call given the whole environment, or null. A failure here costs only this rule: the
 * other findings of the file are kept, and the analysis is incomplete.
 */
function environmentSend(ast, content, budget) {
  try {
    if (!envFlow.mayHoldEnvironment(content)) return null;
    const { sent, reached } = envFlow.findEnvironmentSend(ast, { length: content.length, budget });
    for (const reason of reached) markIncomplete('environmentFlow', reason);
    return sent;
  } catch {
    markIncomplete('environmentFlow', 'error');
    return null;
  }
}

/**
 * Check if a VariableDeclarator init expression is a source-generating expression.
 * Used to track which variables hold data from sensitive sources.
 */
function analyzeFile(content, filePath, basePath, budget) {
  const threats = [];
  let ast;

  ast = safeParse(content, { locations: true });
  if (!ast) return threats;

  // The whole environment followed by value up to a network call, unlike the co-occurrence below.
  const sent = environmentSend(ast, content, budget);
  if (sent) {
    threats.push({
      type: 'suspicious_dataflow',
      severity: 'CRITICAL',
      message: `Suspicious flow: whole process environment given to a network call (${sent.call})`,
      file: path.relative(basePath, filePath),
      line: sent.line,
      taint_tracked: true
    });
  }

  const sources = [];
  const sinks = [];

  // Pre-scan: detect raw socket module import (net/tls) for instance .connect() detection
  const hasRawSocketModule = /require\s*\(\s*['"](?:net|tls)['"]\s*\)/.test(content);

  // Track variables assigned from sensitive path expressions
  const sensitivePathVars = new Set();

  // Build taint map for aliased require tracking
  const taintMap = buildTaintMap(ast);

  // Track exec calls whose result is captured (for command_output source detection)
  const execResultNodes = new Set();

  // Fix #22: EventEmitter tracking — detect tainted emit → on patterns
  const eventHandlers = new Map(); // eventName → { hasNetworkSink: boolean }
  const emitTaintedEvents = new Set(); // event names emitted with tainted data

  // Fix #23: Function param tainting — track function declarations
  // functionName -> { params: [name | null] } in ARGUMENT ORDER. A destructured
  // or default parameter keeps its slot as null: filtering it out shifted every
  // following name onto the wrong argument (f({a}, token): argument 0's taint
  // landed on `token`, the real token argument was never followed).
  const functionDefs = new Map();

  // Fix #24: Callback exposure — track function parameters (potential callbacks)
  // When a callback parameter is invoked with tainted data, it's credential exposure.
  const callbackParams = new Set(); // parameter names of enclosing functions
  const callbackExposures = []; // { callbackName, argName, line }

  // Pre-scan: collect function declarations and callback params BEFORE the main walk.
  // acorn-walk.simple uses post-order traversal (children before parents), so
  // FunctionDeclaration handlers fire AFTER CallExpressions inside the function body.
  // This pre-scan ensures callbackParams and functionDefs are populated before analysis.
  walk.simple(ast, {
    FunctionDeclaration(node) {
      if (node.id && node.id.name && node.params) {
        const paramNames = node.params.map(p => (p.type === 'Identifier' ? p.name : null));
        if (paramNames.some(Boolean)) {
          functionDefs.set(node.id.name, { params: paramNames });
        }
        // FP fix: skip 1-char parameter names (minified code noise: e, t, n, r, a, b, etc.)
        // Real callback exposure attacks use descriptive names (callback, handler, cb, fn, done).
        for (const p of node.params) {
          if (p.type === 'Identifier' && p.name.length > 1) callbackParams.add(p.name);
        }
      }
    }
  });

  walk.simple(ast, {

    VariableDeclarator(node) {
      // B9: Array destructuring taint propagation: const [data] = [fs.readFileSync('.npmrc')]
      if (node.id?.type === 'ArrayPattern' && node.init?.type === 'ArrayExpression') {
        for (let i = 0; i < node.id.elements.length && i < node.init.elements.length; i++) {
          const elem = node.id.elements[i];
          const val = node.init.elements[i];
          if (!elem || elem.type !== 'Identifier' || !val) continue;
          if (containsSensitiveLiteral(val)) {
            sensitivePathVars.add(elem.name);
          }
        }
      }

      if (node.id?.type === 'Identifier' && node.init) {
        let initNode = node.init;
        if (initNode.type === 'AwaitExpression') initNode = initNode.argument;

        if (containsSensitiveLiteral(initNode)) {
          sensitivePathVars.add(node.id.name);
        }
        // Propagate sensitive vars through path.join/resolve
        if (initNode.type === 'CallExpression' && initNode.callee?.type === 'MemberExpression') {
          const obj = initNode.callee.object;
          const prop = initNode.callee.property;
          if (obj?.type === 'Identifier' && obj.name === 'path' &&
              prop?.type === 'Identifier' && (prop.name === 'join' || prop.name === 'resolve')) {
            if (initNode.arguments.some(a =>
              (a.type === 'Identifier' && sensitivePathVars.has(a.name)) ||
              (a.type === 'MemberExpression' && a.object?.type === 'Identifier' && sensitivePathVars.has(a.object.name))
            )) {
              sensitivePathVars.add(node.id.name);
            }
          }
        }
        // Propagate taint through spread: const payload = { ...creds }
        if (initNode.type === 'ObjectExpression') {
          for (const prop of initNode.properties) {
            if (prop.type === 'SpreadElement' && prop.argument?.type === 'Identifier') {
              if (sensitivePathVars.has(prop.argument.name)) {
                sensitivePathVars.add(node.id.name);
                break;
              }
              const taint = taintMap.get(prop.argument.name);
              if (taint && (taint.source === 'process.env' || MODULE_SOURCE_METHODS[taint.source])) {
                sensitivePathVars.add(node.id.name);
                break;
              }
            }
          }
        }
        // Fix #24: Propagate taint through fs.readFileSync/readFile results
        // const data = fs.readFileSync(npmrc) where npmrc is sensitive → data is tainted
        if (initNode.type === 'CallExpression' && initNode.callee?.type === 'MemberExpression') {
          const callProp = initNode.callee.property;
          if (callProp?.type === 'Identifier' &&
              (callProp.name === 'readFileSync' || callProp.name === 'readFile')) {
            const readArg = initNode.arguments[0];
            if (readArg && isCredentialPath(readArg, sensitivePathVars)) {
              sensitivePathVars.add(node.id.name);
            }
          }
        }

        // B7: Taint propagation through data-preserving wrappers
        if (initNode.type === 'CallExpression') {
          const callee = initNode.callee;
          let isTaintWrapper = false;
          // JSON.stringify(x) / JSON.parse(x)
          if (callee?.type === 'MemberExpression' &&
              callee.object?.type === 'Identifier' && callee.object.name === 'JSON' &&
              callee.property?.type === 'Identifier' &&
              (callee.property.name === 'stringify' || callee.property.name === 'parse')) {
            isTaintWrapper = true;
          }
          // x.toString() / String(x) / Buffer.from(x)
          if (callee?.type === 'MemberExpression' &&
              callee.property?.type === 'Identifier' && callee.property.name === 'toString') {
            isTaintWrapper = true;
          }
          if (callee?.type === 'Identifier' && callee.name === 'String') {
            isTaintWrapper = true;
          }
          if (isTaintWrapper && initNode.arguments.length >= 1) {
            const wrappedArg = initNode.arguments[0];
            if (wrappedArg.type === 'Identifier' && sensitivePathVars.has(wrappedArg.name)) {
              sensitivePathVars.add(node.id.name);
            }
          }
        }

        // Track exec result capture: const output = execSync('cmd')
        if (initNode.type === 'CallExpression') {
          let execName = null;
          const initCallee = initNode.callee;
          if (initCallee?.type === 'Identifier' && EXEC_METHODS.has(initCallee.name)) {
            const taint = taintMap.get(initCallee.name);
            if (taint && taint.source === 'child_process') {
              execName = taint.detail;
            }
          } else if (initCallee?.type === 'MemberExpression' &&
                     initCallee.object?.type === 'Identifier' &&
                     initCallee.property?.type === 'Identifier' &&
                     EXEC_METHODS.has(initCallee.property.name)) {
            const taint = taintMap.get(initCallee.object.name);
            if (taint && taint.source === 'child_process') {
              execName = `child_process.${initCallee.property.name}`;
            }
          }
          if (execName) {
            execResultNodes.add(initNode);
            sources.push({
              type: 'command_output',
              name: execName,
              line: node.loc?.start?.line,
              taint_tracked: true
            });
          }
        }
      }
    },

    CallExpression(node) {
      const callName = getCallName(node);

      if (callName === 'readFileSync' || callName === 'readFile' ||
          callName === 'fs.readFileSync' || callName === 'fs.readFile') {
        const arg = node.arguments[0];
        if (arg && isCredentialPath(arg, sensitivePathVars)) {
          sources.push({
            type: 'credential_read',
            name: callName,
            line: node.loc?.start?.line
          });
          // 4.2: fs.readFile callback data tainting
          // fs.readFile('.npmrc', (err, data) => {...}) — taint `data` param
          if (callName === 'readFile' || callName === 'fs.readFile') {
            const lastArg = node.arguments[node.arguments.length - 1];
            if (lastArg && (lastArg.type === 'FunctionExpression' || lastArg.type === 'ArrowFunctionExpression')) {
              if (lastArg.params && lastArg.params.length >= 2 && lastArg.params[1].type === 'Identifier') {
                sensitivePathVars.add(lastArg.params[1].name);
              }
            }
          }
        }
      }

      // Stream-based credential read: fs.createReadStream(<sensitive path>) is the
      // stream equivalent of readFileSync. Registering it as a credential_read source
      // closes the .pipe() exfil gap — createReadStream('/.ssh/id_rsa').pipe(net.connect(...))
      // now scores the same as the readFileSync + socket.write form (the co-occurring
      // network sink from the .pipe() argument — net.connect/http.request — is already
      // detected by the MemberExpression sink handler below). Strictly gated on
      // isCredentialPath: FP-measured 0/745 benign packages (createReadStream of a
      // sensitive path is absent from legitimate code; the benign servers'
      // createReadStream('public/index.html').pipe(res) is not sensitive-sourced, and
      // the .pipe(res)/.pipe(createWriteStream) sinks are not network sinks). Deliberately
      // NOT added to MODULE_SOURCE_METHODS to avoid the alias path, which does not
      // re-check the path and would flag a non-sensitive aliased read.
      if (callName === 'createReadStream' || callName === 'fs.createReadStream') {
        const arg = node.arguments[0];
        if (arg && isCredentialPath(arg, sensitivePathVars)) {
          sources.push({
            type: 'credential_read',
            name: callName,
            line: node.loc?.start?.line
          });
        }
      }

      // fs.promises.readFile(path) — 3-level member chain
      if (node.callee.type === 'MemberExpression' &&
          node.callee.object?.type === 'MemberExpression') {
        const outerObj = node.callee.object.object;
        const mid = node.callee.object.property;
        const method = node.callee.property;
        if (outerObj?.type === 'Identifier' && mid?.type === 'Identifier' && mid.name === 'promises' &&
            method?.type === 'Identifier' && (method.name === 'readFile' || method.name === 'readdir')) {
          const isFs = outerObj.name === 'fs' || (taintMap.get(outerObj.name)?.source === 'fs');
          if (isFs) {
            const arg = node.arguments[0];
            if (arg && isCredentialPath(arg, sensitivePathVars)) {
              sources.push({ type: 'credential_read', name: `fs.promises.${method.name}`, line: node.loc?.start?.line });
            }
          }
        }
      }

      // 4.1: Promise .then() callback tainting
      // fs.promises.readFile('.npmrc').then(data => fetch(url, {body: data}))
      // Detect .then() on a call to fs.promises.readFile with sensitive path
      if (node.callee.type === 'MemberExpression' &&
          node.callee.property?.type === 'Identifier' && node.callee.property.name === 'then' &&
          node.callee.object?.type === 'CallExpression') {
        const innerCall = node.callee.object;
        // Check if inner call is fs.promises.readFile(sensitivePath)
        if (innerCall.callee?.type === 'MemberExpression' &&
            innerCall.callee.object?.type === 'MemberExpression') {
          const outerObj2 = innerCall.callee.object.object;
          const mid2 = innerCall.callee.object.property;
          const method2 = innerCall.callee.property;
          if (outerObj2?.type === 'Identifier' && mid2?.type === 'Identifier' && mid2.name === 'promises' &&
              method2?.type === 'Identifier' && method2.name === 'readFile') {
            const isFs2 = outerObj2.name === 'fs' || (taintMap.get(outerObj2.name)?.source === 'fs');
            if (isFs2 && innerCall.arguments[0] && isCredentialPath(innerCall.arguments[0], sensitivePathVars)) {
              // Taint the first param of the .then() callback
              const thenCb = node.arguments[0];
              if (thenCb && (thenCb.type === 'FunctionExpression' || thenCb.type === 'ArrowFunctionExpression')) {
                if (thenCb.params && thenCb.params.length >= 1 && thenCb.params[0].type === 'Identifier') {
                  sensitivePathVars.add(thenCb.params[0].name);
                }
              }
            }
          }
        }
      }

      // v2.11.11: Removed bare 'get' — getCallName() returns just the method name
      // for member expressions (Map.get(), cache.get() → 'get'), causing massive FP
      // on any file that calls .get(). Qualified http.get/https.get are already
      // caught by MODULE_SINK_METHODS (lines 33-34) via taint-tracked module analysis.
      if (callName === 'request' || callName === 'fetch' || callName === 'post') {
        sinks.push({
          type: 'network_send',
          name: callName,
          line: node.loc?.start?.line
        });

      }

      // DF-H2: extend exec_network classification to all EXEC_METHODS
      // (execFile/execFileSync/fork were previously missed — trivial evasion vector).
      if (EXEC_METHODS.has(callName)) {
        const arg = node.arguments[0];
        if (arg && arg.type === 'Literal' && typeof arg.value === 'string') {
          if (arg.value.includes('curl') || arg.value.includes('wget')) {
            sinks.push({
              type: 'exec_network',
              name: callName,
              line: node.loc?.start?.line
            });
          }
        }
      }

      // os.* methods classified via MODULE_SOURCE_METHODS for consistent categorization
      // fingerprint_read: homedir, networkInterfaces, userInfo (real exfil targets)
      // telemetry_read: hostname, platform, arch, type, release, cpus, totalmem, freemem
      if (node.callee.type === 'MemberExpression') {
        const obj = node.callee.object;
        const prop = node.callee.property;
        if (obj?.type === 'Identifier' && obj.name === 'os' && prop?.type === 'Identifier') {
          const osClassification = MODULE_SOURCE_METHODS.os?.[prop.name];
          if (osClassification) {
            sources.push({
              type: osClassification,
              name: `os.${prop.name}`,
              line: node.loc?.start?.line
            });
          }
        }
      }

      // fs.readdirSync as credential source when reading sensitive directories
      if (node.callee.type === 'MemberExpression') {
        const prop = node.callee.property;
        if (prop?.type === 'Identifier' && (prop.name === 'readdirSync' || prop.name === 'readdir')) {
          const arg = node.arguments[0];
          if (arg && isCredentialPath(arg, sensitivePathVars)) {
            sources.push({
              type: 'credential_read',
              name: prop.name,
              line: node.loc?.start?.line
            });
          }
        }
      }

      // MemberExpression network sinks: http.request, https.get, dns.resolve, net.connect, etc.
      if (node.callee.type === 'MemberExpression') {
        const obj = node.callee.object;
        const prop = node.callee.property;
        if (obj.type === 'Identifier' && prop.type === 'Identifier') {
          // DNS resolution as exfiltration sink
          if (obj.name === 'dns' && ['resolve', 'lookup', 'resolve4', 'resolve6', 'resolveTxt'].includes(prop.name)) {
            sinks.push({ type: 'network_send', name: `dns.${prop.name}`, line: node.loc?.start?.line });
    
          }
          // HTTP/HTTPS request/get as network sink
          if ((obj.name === 'http' || obj.name === 'https') && ['request', 'get'].includes(prop.name)) {
            sinks.push({ type: 'network_send', name: `${obj.name}.${prop.name}`, line: node.loc?.start?.line });
    
          }
          // net.connect / net.createConnection / tls.connect as network sink
          if ((obj.name === 'net' || obj.name === 'tls') && ['connect', 'createConnection'].includes(prop.name)) {
            sinks.push({ type: 'network_send', name: `${obj.name}.${prop.name}`, line: node.loc?.start?.line });
    
          }
          // Instance socket.connect(port, host) when file imports net/tls
          if (hasRawSocketModule && prop.name === 'connect' && node.arguments.length >= 2) {
            sinks.push({ type: 'network_send', name: 'socket.connect', line: node.loc?.start?.line });
    
          }
        }
      }

      // Detect writeFileSync/writeFile on sensitive paths → cache poisoning / credential tampering
      if (node.callee.type === 'MemberExpression') {
        const prop = node.callee.property;
        if (prop?.type === 'Identifier' && (prop.name === 'writeFileSync' || prop.name === 'writeFile')) {
          const arg = node.arguments[0];
          if (arg && isCredentialPath(arg, sensitivePathVars)) {
            sinks.push({
              type: 'file_tamper',
              name: prop.name,
              line: node.loc?.start?.line
            });
          }
        }
      }

      // Taint resolution: aliased module calls (e.g., const myOs = require("os"); myOs.homedir())
      if (node.callee.type === 'MemberExpression') {
        const obj = node.callee.object;
        const prop = node.callee.property;
        if (obj?.type === 'Identifier' && prop?.type === 'Identifier') {
          const taint = taintMap.get(obj.name);
          // Dedup guard: skip when varName === moduleName (already handled by hard-coded checks above)
          if (taint && obj.name !== taint.source) {
            const moduleName = taint.source;
            const methodName = prop.name;
            // Check source methods (skip command_output — handled by VariableDeclarator capture)
            const sourceMethods = MODULE_SOURCE_METHODS[moduleName];
            if (sourceMethods && sourceMethods[methodName] && sourceMethods[methodName] !== 'command_output') {
              sources.push({
                type: sourceMethods[methodName],
                name: `${moduleName}.${methodName}`,
                line: node.loc?.start?.line,
                taint_tracked: true
              });
            }
            // Check sink methods
            const sinkMethods = MODULE_SINK_METHODS[moduleName];
            if (sinkMethods && sinkMethods[methodName]) {
              const sinkType = sinkMethods[methodName];
              sinks.push({
                type: sinkType,
                name: `${moduleName}.${methodName}`,
                line: node.loc?.start?.line,
                taint_tracked: true
              });
            }
          }

          // B5 fix: object method alias — tools.read(...) where tools.read = fs.readFileSync
          const aliasKey = `${obj.name}.${prop.name}`;
          const aliasTaint = taintMap.get(aliasKey);
          if (aliasTaint && aliasTaint.detail.includes('.')) {
            const [aliasModule, aliasMethod] = aliasTaint.detail.split('.');
            const aliasSourceMethods = MODULE_SOURCE_METHODS[aliasModule];
            if (aliasSourceMethods && aliasSourceMethods[aliasMethod]) {
              // For credential_read: also check if the argument is a sensitive path
              const isCredArg = node.arguments[0] && isCredentialPath(node.arguments[0], sensitivePathVars);
              if (aliasSourceMethods[aliasMethod] === 'credential_read' && isCredArg) {
                sources.push({
                  type: 'credential_read',
                  name: `${aliasModule}.${aliasMethod}`,
                  line: node.loc?.start?.line,
                  taint_tracked: true
                });
              } else if (aliasSourceMethods[aliasMethod] !== 'credential_read') {
                sources.push({
                  type: aliasSourceMethods[aliasMethod],
                  name: `${aliasModule}.${aliasMethod}`,
                  line: node.loc?.start?.line,
                  taint_tracked: true
                });
              }
            }
            const aliasSinkMethods = MODULE_SINK_METHODS[aliasModule];
            if (aliasSinkMethods && aliasSinkMethods[aliasMethod]) {
              sinks.push({
                type: aliasSinkMethods[aliasMethod],
                name: `${aliasModule}.${aliasMethod}`,
                line: node.loc?.start?.line,
                taint_tracked: true
              });
            }
          }
        }
      }

      // Taint resolution: bare destructured calls (e.g., const { exec } = require("child_process"); exec("cmd"))
      if (node.callee.type === 'Identifier') {
        const taint = taintMap.get(node.callee.name);
        if (taint && taint.detail.includes('.')) {
          const [moduleName, methodName] = taint.detail.split('.');
          // Check sink methods for destructured calls
          const sinkMethods = MODULE_SINK_METHODS[moduleName];
          if (sinkMethods && sinkMethods[methodName]) {
            const sinkType = sinkMethods[methodName];
            sinks.push({
              type: sinkType,
              name: `${moduleName}.${methodName}`,
              line: node.loc?.start?.line,
              taint_tracked: true
            });
          }
          // Check source methods for destructured calls (skip command_output — handled by VariableDeclarator capture)
          const sourceMethods = MODULE_SOURCE_METHODS[moduleName];
          if (sourceMethods && sourceMethods[methodName] && sourceMethods[methodName] !== 'command_output') {
            sources.push({
              type: sourceMethods[methodName],
              name: `${moduleName}.${methodName}`,
              line: node.loc?.start?.line,
              taint_tracked: true
            });
          }
        }
      }

      // Fix #22: EventEmitter tracking
      if (node.callee.type === 'MemberExpression' && node.callee.property?.type === 'Identifier') {
        const methodName = node.callee.property.name;

        // Track .on('eventName', handler) — check if handler has network sink
        if (methodName === 'on' && node.arguments.length >= 2) {
          const eventArg = node.arguments[0];
          if (eventArg.type === 'Literal' && typeof eventArg.value === 'string') {
            const handler = node.arguments[1];
            // Check if the handler body contains network sinks
            let handlerHasSink = false;
            if (handler.type === 'FunctionExpression' || handler.type === 'ArrowFunctionExpression') {
              const bodyStr = content.slice(handler.start, handler.end);
              handlerHasSink = /\b(request|fetch|https?\.get|https?\.request|dns\.resolve)\b/.test(bodyStr);
            }
            eventHandlers.set(eventArg.value, { hasNetworkSink: handlerHasSink });
          }
        }

        // Track .emit('eventName', taintedData) — check if emitted data is tainted
        if (methodName === 'emit' && node.arguments.length >= 2) {
          const eventArg = node.arguments[0];
          if (eventArg.type === 'Literal' && typeof eventArg.value === 'string') {
            const dataArg = node.arguments[1];
            if (dataArg.type === 'Identifier' && sensitivePathVars.has(dataArg.name)) {
              emitTaintedEvents.add(eventArg.value);
            }
            // Also check taintMap
            if (dataArg.type === 'Identifier') {
              const taint = taintMap.get(dataArg.name);
              if (taint && (taint.source === 'process.env' || MODULE_SOURCE_METHODS[taint.source])) {
                emitTaintedEvents.add(eventArg.value);
              }
            }
          }
        }
      }

      // Fix #23: Function param tainting — propagate taint through function calls
      if (node.callee.type === 'Identifier' && functionDefs.has(node.callee.name)) {
        const funcDef = functionDefs.get(node.callee.name);
        for (let i = 0; i < node.arguments.length && i < funcDef.params.length; i++) {
          const arg = node.arguments[i];
          if (arg.type === 'Identifier') {
            // Check if argument is tainted
            const argTaint = taintMap.get(arg.name);
            if (argTaint && (argTaint.source === 'process.env' || MODULE_SOURCE_METHODS[argTaint.source])) {
              sensitivePathVars.add(funcDef.params[i]);
            }
            if (sensitivePathVars.has(arg.name)) {
              sensitivePathVars.add(funcDef.params[i]);
            }
          }
        }
      }

      // Fix #24: Callback exposure — detect callback(taintedData)
      // When a function parameter is called with tainted data, it exposes credentials
      // to the caller (cross-module credential exposure pattern).
      if (node.callee.type === 'Identifier' && callbackParams.has(node.callee.name) &&
          node.arguments.length >= 1) {
        for (const arg of node.arguments) {
          if (arg.type === 'Identifier' && sensitivePathVars.has(arg.name)) {
            callbackExposures.push({
              callbackName: node.callee.name,
              argName: arg.name,
              line: node.loc?.start?.line || 0
            });
          }
        }
      }

      // Exec callback: exec('cmd', (err, stdout) => {...}) — output will be used
      if (!execResultNodes.has(node) && node.arguments.length >= 2) {
        const lastArg = node.arguments[node.arguments.length - 1];
        if (lastArg.type === 'FunctionExpression' || lastArg.type === 'ArrowFunctionExpression') {
          let isExecCb = false;
          if (node.callee?.type === 'Identifier' && EXEC_METHODS.has(node.callee.name)) {
            const taint = taintMap.get(node.callee.name);
            isExecCb = !!(taint && taint.source === 'child_process');
          } else if (node.callee?.type === 'MemberExpression' &&
                     node.callee.object?.type === 'Identifier' &&
                     node.callee.property?.type === 'Identifier' &&
                     EXEC_METHODS.has(node.callee.property.name)) {
            const taint = taintMap.get(node.callee.object.name);
            isExecCb = !!(taint && taint.source === 'child_process');
          }
          if (isExecCb) {
            sources.push({
              type: 'command_output',
              name: 'child_process.exec',
              line: node.loc?.start?.line,
              taint_tracked: true
            });
          }
        }
      }

      // Track eval calls for staged payload detection
      if (callName === 'eval') {
        sinks.push({
          type: 'eval_exec',
          name: 'eval',
          line: node.loc?.start?.line
        });
      }
    },

    MemberExpression(node) {
      // Taint resolution: aliased process.env (e.g., const env = process.env; env.NPM_TOKEN)
      if (node.object?.type === 'Identifier' && node.property) {
        const taint = taintMap.get(node.object.name);
        if (taint && taint.source === 'process.env') {
          if (node.computed) {
            sources.push({
              type: 'env_read',
              name: 'process.env[dynamic]',
              line: node.loc?.start?.line,
              taint_tracked: true
            });
          } else {
            const envVar = node.property?.name || '';
            if (isSensitiveEnv(envVar)) {
              sources.push({
                type: isCredentialEnv(envVar) ? 'credential_env_read' : 'env_read',
                name: envVar,
                line: node.loc?.start?.line,
                taint_tracked: true
              });
            }
          }
        }
      }

      if (
        node.object?.object?.name === 'process' &&
        node.object?.property?.name === 'env'
      ) {
        // Dynamic bracket access: process.env[variable]
        if (node.computed) {
          sources.push({
            type: 'env_read',
            name: 'process.env[dynamic]',
            line: node.loc?.start?.line
          });
          return;
        }
        const envVar = node.property?.name || '';
        if (isSensitiveEnv(envVar)) {
          sources.push({
            type: isCredentialEnv(envVar) ? 'credential_env_read' : 'env_read',
            name: envVar,
            line: node.loc?.start?.line
          });
        }
      }

      // Detect property access to secret key material
      const propName = node.property?.type === 'Identifier' ? node.property.name :
                       (node.property?.type === 'Literal' ? node.property.value : null);
      if (propName && ['secretKey', '_secretKey', 'privateKey', '_privateKey', 'mnemonic', 'seedPhrase'].includes(propName)) {
        sources.push({
          type: 'credential_read',
          name: propName,
          line: node.loc?.start?.line
        });
      }
    }
  });

  // Fix #22: EventEmitter compound detection
  for (const eventName of emitTaintedEvents) {
    const handler = eventHandlers.get(eventName);
    if (handler && handler.hasNetworkSink) {
      // Same-file emit→on with network sink: full suspicious_dataflow
      sources.push({
        type: 'credential_read',
        name: `EventEmitter.emit('${eventName}')`,
        line: 0,
        taint_tracked: true
      });
      sinks.push({
        type: 'network_send',
        name: `EventEmitter.on('${eventName}') handler`,
        line: 0,
        taint_tracked: true
      });
    } else {
      // Cross-file: tainted data emitted on EventEmitter without same-file listener.
      // The data is broadcasted to other modules — credential exposure pattern.
      sinks.push({
        type: 'network_send',
        name: `EventEmitter.emit('${eventName}') [cross-module broadcast]`,
        line: 0,
        taint_tracked: true
      });
    }
  }

  // Fix #24: Callback exposure — add sinks for callback invocations with tainted data
  // FP fix: cap at 5 exposures per file. Real attacks have 1-2 targeted callbacks,
  // >5 is minified code noise (jspdf, etc.)
  const cappedExposures = callbackExposures.slice(0, 5);
  for (const exposure of cappedExposures) {
    sinks.push({
      type: 'network_send',
      name: `${exposure.callbackName}(${exposure.argName}) [callback exposure]`,
      line: exposure.line,
      taint_tracked: true
    });
  }

  // Check if any source or sink was resolved via taint tracking
  const hasTaintTracked = sources.some(s => s.taint_tracked) || sinks.some(s => s.taint_tracked);

  // Detect suspicious real-time module sinks (ws, mqtt, socket.io)
  // These modules are rarely used in benign packages and indicate non-HTTP exfil channels
  const SUSPICIOUS_RT_MODULES = ['ws', 'mqtt', 'socket.io-client', 'socket.io'];
  const suspiciousModuleSinks = sinks.filter(s =>
    SUSPICIOUS_RT_MODULES.some(mod => s.name.startsWith(mod + '.'))
  );
  if (suspiciousModuleSinks.length > 0) {
    threats.push({
      type: 'suspicious_module_sink',
      severity: 'MEDIUM',
      message: `Non-HTTP network sink detected: ${suspiciousModuleSinks.map(s => s.name).join(', ')}`,
      file: path.relative(basePath, filePath)
    });
  }

  // audit DF-H1 v2.11.15: 2026 exfil-prone module heuristic.
  // If any EXFIL_PRONE_MODULES (telegraf, discord.js, @dfinity/agent, undici, gRPC,
  // GraphQL clients) is imported AND a credential/env_read source is present in
  // the same file, emit suspicious_module_sink with module attribution. Catches
  // chained access (bot.telegram.sendMessage) and dynamic methods (actor.exfil)
  // that direct MODULE_SINK_METHODS matching cannot reach.
  const exfilProneInScope = [];
  for (const taint of taintMap.values()) {
    if (taint && EXFIL_PRONE_MODULES.has(taint.source)) exfilProneInScope.push(taint.source);
  }
  if (exfilProneInScope.length > 0 &&
      sources.some(s => s.type === 'env_read' || s.type === 'credential_env_read' || s.type === 'credential_read')) {
    const moduleList = [...new Set(exfilProneInScope)].join(', ');
    const firstSourceLine = sources.find(s => s.line)?.line || 0;
    threats.push({
      type: 'suspicious_module_sink',
      severity: 'MEDIUM',
      message: `Module exfil-prone 2026 (${moduleList}) avec credential/env source dans le meme fichier — canal d'exfiltration potentiel.`,
      file: path.relative(basePath, filePath),
      line: firstSourceLine
    });
  }

  // Detect staged payload: network fetch + eval in same file (no credential source needed)
  const hasNetworkSink = sinks.some(s => s.type === 'network_send' || s.type === 'exec_network');
  const hasEvalSink = sinks.some(s => s.type === 'eval_exec');
  if (hasNetworkSink && hasEvalSink) {
    threats.push({
      type: 'staged_payload',
      severity: 'CRITICAL',
      message: 'Network fetch + eval() in same file (staged payload execution).',
      file: path.relative(basePath, filePath),
      ...(hasTaintTracked && { taint_tracked: true })
    });
  }

  // Separate exfiltration sinks from file tampering sinks
  // When command output is captured, exclude exec_sink (the exec itself is the source, not an exfil sink)
  const hasCommandOutput = sources.some(s => s.type === 'command_output');
  const exfilSinks = sinks.filter(s => s.type !== 'file_tamper' && !(hasCommandOutput && s.type === 'exec_sink'));
  const fileTamperSinks = sinks.filter(s => s.type === 'file_tamper');

  if (sources.length > 0 && exfilSinks.length > 0) {
    // Determine severity by scope proximity: if source and sink are < 50 lines apart -> CRITICAL, else HIGH
    let severity = 'HIGH';
    for (const src of sources) {
      for (const sink of exfilSinks) {
        if (src.line && sink.line && Math.abs(src.line - sink.line) < 50) {
          severity = 'CRITICAL';
          break;
        }
      }
      if (severity === 'CRITICAL') break;
    }
    // Fix #24: EventEmitter broadcast and callback exposure sinks are always CRITICAL
    // when combined with credential sources — the data is being sent to external consumers
    if (severity !== 'CRITICAL') {
      const hasExposureSink = exfilSinks.some(s =>
        s.name.includes('[cross-module broadcast]') || s.name.includes('[callback exposure]')
      );
      const hasCredentialSource = sources.some(s => s.type === 'credential_read');
      if (hasExposureSink && hasCredentialSource) {
        severity = 'CRITICAL';
      }
    }

    // Downgrade: if ALL sources are pure telemetry (os.platform, os.arch), cap at HIGH
    const allTelemetryOnly = sources.every(s => s.type === 'telemetry_read');
    if (allTelemetryOnly && severity === 'CRITICAL') severity = 'HIGH';

    // C7: SDK pattern downgrade — if ALL env_read sources match SDK env→domain mappings,
    // this is legitimate SDK usage (e.g., STRIPE_API_KEY → api.stripe.com). Cap at HIGH.
    if (severity === 'CRITICAL') {
      const envSources = sources.filter(s => s.type === 'env_read');
      if (envSources.length > 0 && sources.every(s => s.type === 'env_read' || s.type === 'telemetry_read')) {
        try {
          const { isSDKPattern } = require('../intent-graph.js');
          const fileContent = fs.readFileSync(filePath, 'utf8');
          const allSDK = envSources.every(s => {
            // Extract env var name from source name (e.g., "STRIPE_API_KEY" from "process.env.STRIPE_API_KEY")
            const envVar = s.name.replace(/^process\.env\./, '').replace(/^process\.env\[['"]/, '').replace(/['"]\]$/, '');
            return isSDKPattern(envVar, fileContent);
          });
          if (allSDK) severity = 'HIGH';
        } catch {
          // Intent graph not available — keep CRITICAL
        }
      }
    }

    // Graduation: HIGH → MEDIUM for env/telemetry-only sources (no credential file reads,
    // no fingerprint reads, no command output, no credential-tier env vars). Distant
    // env/telemetry → network_send is the dominant FP pattern (SDK/API usage, binary
    // wrappers, config libraries). Real credential exfiltration uses credential_read,
    // fingerprint_read, or credential_env_read sources (audit 2026-05 DF-C4: NPM_TOKEN,
    // GITHUB_TOKEN, AWS_SECRET_* now classified as credential_env_read upstream and
    // retained at HIGH instead of downgrading to MEDIUM with the rest of env_read).
    if (severity === 'HIGH') {
      const hasHighRiskSource = sources.some(s =>
        s.type === 'credential_read' || s.type === 'fingerprint_read' ||
        s.type === 'command_output' || s.type === 'credential_env_read'
      );
      if (!hasHighRiskSource) {
        severity = 'MEDIUM';
      }
    }

    // Gate #1 (FPR 2026-06-15 — Étape 0 adjudication): the C7 block above only covers pure
    // env_read sources; the dominant live FP cluster (~25% of band 20-49, 0 TP) is a
    // credential_env_read API key (OPENAI_API_KEY, YINGDAO_ACCESS_TOKEN, …) flowing to the
    // package's OWN first-party API or a curated provider. The decoy-safe discriminant is
    // brand coherence (env-var brand ↔ host label) + curated providers + local hosts, applied
    // to EVERY destination. Limited to env-like sources (a credential_read FILE, command_output,
    // or fingerprint_read source stays CRITICAL — those are genuinely higher-risk). Downgrade to
    // MEDIUM so the signal survives; residual = compromised first-party domain, the same risk the
    // mature/MT-1 cap already accepts. Flag-gated (default off) for measure-then-flip rollout.
    if (process.env.MUADDIB_DF_SDK_GATE === '1' &&
        (severity === 'CRITICAL' || severity === 'HIGH')) {
      const envLike = sources.filter(s => s.type === 'env_read' || s.type === 'credential_env_read');
      const onlyEnvLike = sources.every(s =>
        s.type === 'env_read' || s.type === 'credential_env_read' || s.type === 'telemetry_read');
      if (envLike.length > 0 && onlyEnvLike) {
        try {
          const { extractBrandFromEnvVar, networkDestinationsAllBenignOrBrand } = require('../sdk-destination.js');
          const gateContent = fs.readFileSync(filePath, 'utf8');
          const brands = envLike.map(s => {
            const envVar = s.name
              .replace(/^process\.env\./, '')
              .replace(/^process\.env\[['"]/, '')
              .replace(/['"]\]$/, '');
            return extractBrandFromEnvVar(envVar);
          }).filter(Boolean);
          if (networkDestinationsAllBenignOrBrand(gateContent, brands)) {
            severity = 'MEDIUM';
          }
        } catch {
          // sdk-destination / file read unavailable — keep severity
        }
      }
    }

    // Weak-source-only co-occurrence: named, non-credential, non-identity env
    // vars (AWS_REGION, NPM_CONFIG_REGISTRY) next to a network call in the same
    // file are not proof that the bytes reach the sink (bundled ci-info shape):
    // keep the indicator at MEDIUM. Not weak, so the computed severity stands:
    //  - a DYNAMIC process.env[key] read (the env-harvesting loop shape);
    //  - identity vars (USER, HOSTNAME...) and host telemetry: hostname + user
    //    sent over the network is the dependency-confusion beacon shape.
    const weakSourcesOnly = sources.length > 0 && sources.every(s =>
      s.type === 'env_read' && s.name !== 'process.env[dynamic]' &&
      !SYSTEM_IDENTITY_ENVS.has(String(s.name).toUpperCase()));
    if (weakSourcesOnly && (severity === 'CRITICAL' || severity === 'HIGH')) severity = 'MEDIUM';

    const sourceDesc = hasCommandOutput ? 'command output' : 'credentials read';
    threats.push({
      type: 'suspicious_dataflow',
      severity: severity,
      message: `Suspicious flow: ${sourceDesc} (${sources.map(s => s.name).join(', ')}) + network send (${exfilSinks.map(s => s.name).join(', ')})`,
      file: path.relative(basePath, filePath),
      ...(hasTaintTracked && { taint_tracked: true })
    });
  }

  // Detect cache poisoning: credential source + write to sensitive path
  if (sources.length > 0 && fileTamperSinks.length > 0) {
    threats.push({
      type: 'credential_tampering',
      severity: 'CRITICAL',
      message: `Cache poisoning: sensitive data access (${sources.map(s => s.name).join(', ')}) + write to sensitive path (${fileTamperSinks.map(s => s.name).join(', ')})`,
      file: path.relative(basePath, filePath),
      ...(hasTaintTracked && { taint_tracked: true })
    });
  }

  return threats;
}

const SENSITIVE_PATH_PATTERNS = [
  '.npmrc', '.ssh', '.aws', '.gitconfig', '.env',
  '/etc/passwd', '/etc/shadow', '/etc/hosts',
  '.ethereum', '.electrum', '.config/solana', '.exodus',
  '.atomic', '.metamask', '.ledger-live', '.trezor',
  '.bitcoin', '.monero', '.gnupg',
  '_cacache', '.cache/yarn', '.cache/pip',
  // F5 — guarddog-inspired cloud/DB/HTTP auth file coverage. Substring
  // match means '.docker/config' catches '.docker/config.json'. Narrow
  // patterns (.pgpass/.netrc/.boto) are unique filenames — FP-safe.
  '.docker/config', '.kube/config',
  '.pgpass', '.netrc', '.boto',
  '.azure/', '.gcloud/', '.config/gcloud/',
  // P6: Removed discord, leveldb — data directories, not credential paths.
  // _cacache/.cache kept — real cache poisoning vectors (T1195.002).
  '/proc/mem', '/proc/self',  // v2.10.11: runner secret extraction from process memory (TeamPCP Trivy stealer)
  '.config/sysmon'  // v2.10.13: LiteLLM/Checkmarx credential stealer staging path
];

function isSensitivePath(val) {
  const lower = val.toLowerCase();
  return SENSITIVE_PATH_PATTERNS.some(p => lower.includes(p));
}

/**
 * Checks if an expression tree contains any sensitive path literal.
 * Used to determine if a variable assignment should be tracked.
 */
function containsSensitiveLiteral(node) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return isSensitivePath(node.value);
  }
  if (node.type === 'TemplateLiteral') {
    const quasiText = (node.quasis || []).map(q => q.value.raw).join('');
    return isSensitivePath(quasiText);
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return containsSensitiveLiteral(node.left) || containsSensitiveLiteral(node.right);
  }
  if (node.type === 'CallExpression' && node.arguments) {
    return node.arguments.some(a => containsSensitiveLiteral(a));
  }
  if (node.type === 'ObjectExpression' && node.properties) {
    return node.properties.some(p => p.value && containsSensitiveLiteral(p.value));
  }
  return false;
}

function isCredentialPath(arg, sensitivePathVars) {
  if (arg.type === 'Literal' && typeof arg.value === 'string') {
    return isSensitivePath(arg.value);
  }
  if (arg.type === 'TemplateLiteral') {
    const quasiText = (arg.quasis || []).map(q => q.value.raw).join('');
    return isSensitivePath(quasiText);
  }
  // Handle string concatenation: homedir() + '/.npmrc'
  if (arg.type === 'BinaryExpression' && arg.operator === '+') {
    return isCredentialPath(arg.left, sensitivePathVars) || isCredentialPath(arg.right, sensitivePathVars);
  }
  // Handle variable references: fs.readFileSync(npmrcPath) where npmrcPath was assigned a sensitive path
  if (arg.type === 'Identifier' && sensitivePathVars && sensitivePathVars.has(arg.name)) {
    return true;
  }
  // Handle property access on tracked objects: _0x.a where _0x is tracked as sensitive
  if (arg.type === 'MemberExpression' && arg.object?.type === 'Identifier' &&
      sensitivePathVars && sensitivePathVars.has(arg.object.name)) {
    return true;
  }
  // Handle path.join(dir, '.npmrc') or path.join(sshDir, 'id_rsa') where sshDir is tracked
  if (arg.type === 'CallExpression' && arg.callee.type === 'MemberExpression') {
    const obj = arg.callee.object;
    const prop = arg.callee.property;
    if (obj.type === 'Identifier' && obj.name === 'path' &&
        prop.type === 'Identifier' && (prop.name === 'join' || prop.name === 'resolve')) {
      return arg.arguments.some(a => isCredentialPath(a, sensitivePathVars));
    }
  }
  return false;
}

// Env-var credential classification (isSensitiveEnv / isCredentialEnv + their sets) was
// extracted to a shared leaf module so the module-graph cross-file taint can apply the EXACT
// same credential-vs-config distinction (it previously tainted any process.env read). Imported
// at module load → in scope for the analyzeDataFlow call sites above. Behavior unchanged here.
const { isSensitiveEnv, isCredentialEnv, SYSTEM_IDENTITY_ENVS } = require('./env-var-classification.js');

module.exports = { analyzeDataFlow };