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
const http = require('http');
const dns = require('dns');

// Allowed domains for webhooks (SSRF security)
const ALLOWED_WEBHOOK_DOMAINS = [
  'discord.com',
  'discordapp.com',
  'hooks.slack.com'
];

// Private IP ranges for SSRF protection (checked against resolved IPs)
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
  /^fe80:/
];

/**
 * Validates that a webhook URL is allowed
 * @param {string} url - Webhook URL
 * @returns {{valid: boolean, error?: string}} Validation result
 */
function validateWebhookUrl(url) {
  try {
    const urlObj = new URL(url);

    // Check protocol (HTTPS required, no exceptions)
    if (urlObj.protocol !== 'https:') {
      return { valid: false, error: 'HTTPS required for webhooks' };
    }

    // Check that the domain is allowed (no localhost exemption)
    const hostname = urlObj.hostname.toLowerCase();
    const isAllowed = ALLOWED_WEBHOOK_DOMAINS.some(domain =>
      hostname === domain || hostname.endsWith('.' + domain)
    );

    if (!isAllowed) {
      return { valid: false, error: `Domain not allowed: ${hostname}. Allowed domains: ${ALLOWED_WEBHOOK_DOMAINS.join(', ')}` };
    }

    // Block private IP addresses (SSRF) — checks literal IP hostnames
    if (PRIVATE_IP_PATTERNS.some(pattern => pattern.test(hostname))) {
      return { valid: false, error: 'Private IP addresses not allowed' };
    }

    return { valid: true };
  } catch (e) {
    return { valid: false, error: `Invalid URL: ${e.message}` };
  }
}

async function sendWebhook(url, results, options = {}) {
  const key = options.idempotencyKey || require('../shared/npm-event-key').eventKey(results);
  // Validate URL before sending
  const validation = validateWebhookUrl(url);
  if (!validation.valid) {
    throw new Error(`Webhook blocked: ${validation.error}`);
  }

  // DNS resolution check: verify ALL resolved IPs (IPv4 + IPv6) are not private (SSRF via DNS rebinding)
  // Pin the first resolved IPv4 and use it for the actual connection (WHK-001)
  const urlObj = new URL(url);
  let resolvedAddress;
  try {
    // Retries transient resolver failures (the 2026-06-10 DNS blip). The SSRF
    // private-IP check below runs on the resolved addresses and is NOT retried.
    const { ipv4, all: allAddresses } = await resolveHostWithRetry(urlObj.hostname);
    for (const address of allAddresses) {
      if (PRIVATE_IP_PATTERNS.some(pattern => pattern.test(address))) {
        throw new Error(`Webhook blocked: hostname ${urlObj.hostname} resolves to private IP ${address}`);
      }
    }
    resolvedAddress = ipv4[0] || null;
  } catch (e) {
    if (e.message.startsWith('Webhook blocked')) throw e;
    throw new Error(`Webhook blocked: DNS resolution failed for ${urlObj.hostname}`, { cause: e });
  }

  // rawPayload: send the results object directly as the payload (for pre-built embeds)
  if (options.rawPayload) {
    return send(url, results, resolvedAddress, key);
  }

  const isDiscord = url.includes('discord.com');
  const isSlack = url.includes('hooks.slack.com');

  let payload;

  if (isDiscord) {
    payload = formatDiscord(results);
  } else if (isSlack) {
    payload = formatSlack(results);
  } else {
    payload = formatGeneric(results);
  }

  return send(url, payload, resolvedAddress, key);
}

function formatDiscord(results) {
  const { summary, threats, target } = results;
  const priority = results.priority;

  // Priority-based colors and emojis (fallback to risk-level if no priority)
  let color, emoji, priorityLabel;
  if (priority && priority.level) {
    if (priority.level === 'P1') {
      color = 0xe74c3c;   // red
      emoji = '\uD83D\uDEA8'; // siren
      priorityLabel = `P1 IMMEDIATE (${priority.reason})`;
    } else if (priority.level === 'P2') {
      color = 0xe67e22;   // orange
      emoji = '\u26A0\uFE0F';  // warning
      priorityLabel = `P2 REVIEW (${priority.reason})`;
    } else {
      color = 0xf1c40f;   // yellow
      emoji = '\uD83D\uDFE1'; // yellow circle
      priorityLabel = `P3 MONITOR (${priority.reason})`;
    }
  } else {
    // Backward compat: fallback to risk-level colors
    color = summary.riskLevel === 'CRITICAL' ? 0xe74c3c
          : summary.riskLevel === 'HIGH' ? 0xe67e22
          : summary.riskLevel === 'MEDIUM' ? 0xf1c40f
          : summary.riskLevel === 'LOW' ? 0x3498db
          : 0x2ecc71;
    emoji = summary.riskLevel === 'CRITICAL' ? '\uD83D\uDD34'
          : summary.riskLevel === 'HIGH' ? '\uD83D\uDFE0'
          : summary.riskLevel === 'MEDIUM' ? '\uD83D\uDFE1'
          : '';
    priorityLabel = null;
  }

  const criticalThreats = threats
    .filter(t => t.severity === 'CRITICAL')
    .slice(0, 5)
    .map(t => `- ${t.message}`)
    .join('\n');

  const fields = [];

  // Add priority field if available
  if (priorityLabel) {
    fields.push({
      name: 'Priority',
      value: priorityLabel,
      inline: true
    });
  }

  fields.push(
    {
      name: 'Risk Score',
      value: `**${summary.riskScore}/100** (${summary.riskLevel})`,
      inline: true
    },
    {
      name: 'Threats',
      value: `${summary.critical} CRITICAL\n${summary.high} HIGH\n${summary.medium} MEDIUM`,
      inline: true
    },
    {
      name: 'Total',
      value: `**${summary.total}** threat(s)`,
      inline: true
    }
  );

  // Add ecosystem field if available
  if (results.ecosystem) {
    fields.push({
      name: 'Ecosystem',
      value: results.ecosystem.toUpperCase(),
      inline: true
    });
  }

  // Add package link if ecosystem info is available
  if (results.ecosystem && target) {
    // Extract package name from target (format: "ecosystem/name@version")
    const nameMatch = target.match(/^(?:npm|pypi)\/(.+?)(?:@.*)?$/);
    if (nameMatch) {
      const pkgName = nameMatch[1];
      const link = results.ecosystem === 'npm'
        ? `https://www.npmjs.com/package/${pkgName}`
        : `https://pypi.org/project/${pkgName}/`;
      fields.push({
        name: 'Package Link',
        value: `[${pkgName}](${link})`,
        inline: true
      });
    }
  }

  // Add critical threats if present
  if (criticalThreats) {
    fields.push({
      name: 'Critical Threats',
      value: criticalThreats || 'None',
      inline: false
    });
  }

  // Add sandbox field if sandbox results are present
  if (results.sandbox) {
    fields.push({
      name: 'Sandbox',
      value: `Score: **${results.sandbox.score}/100** (${results.sandbox.severity})`,
      inline: false
    });
  }

  // Add LLM Detective field if LLM analysis was performed
  if (results.llm && results.llm.verdict) {
    const verdictEmoji = results.llm.verdict === 'malicious' ? '\u274C'
      : results.llm.verdict === 'benign' ? '\u2705' : '\u2753';
    const modeTag = results.llm.mode === 'shadow' ? ' [shadow]' : '';
    let llmValue = `${verdictEmoji} **${results.llm.verdict}** (${Math.round(results.llm.confidence * 100)}% confidence)${modeTag}`;
    if (results.llm.attack_type) {
      llmValue += `\nType: ${results.llm.attack_type}`;
    }
    if (results.llm.iocs_found && results.llm.iocs_found.length > 0) {
      llmValue += `\nIOCs: ${results.llm.iocs_found.join(', ')}`;
    }
    if (results.llm.reasoning) {
      llmValue += `\n${results.llm.reasoning}`;
    }
    fields.push({
      name: 'LLM Analysis',
      value: llmValue.slice(0, 1024),
      inline: false
    });
    // Show investigation steps as a separate field if present (structured reasoning)
    if (results.llm.investigation_steps && results.llm.investigation_steps.length > 0) {
      const stepsText = results.llm.investigation_steps.map(s => `- ${s}`).join('\n');
      fields.push({
        name: 'Investigation Steps',
        value: stepsText.slice(0, 1024),
        inline: false
      });
    }
  }

  const titlePrefix = emoji ? `${emoji} ` : '';
  const prioritySuffix = priority && priority.level ? ` [${priority.level}]` : '';
  const ts = results.timestamp ? new Date(results.timestamp) : new Date();
  const readableTime = ts.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');

  return {
    embeds: [{
      title: `${titlePrefix}MUAD'DIB Security Scan${prioritySuffix}`,
      description: `Scan of **${target}**`,
      color: color,
      fields: fields,
      footer: {
        text: `MUAD'DIB - Supply-chain threat detection | ${readableTime}`
      },
      timestamp: results.timestamp
    }]
  };
}

function formatSlack(results) {
  const { summary, threats, target } = results;

  const emoji = summary.riskLevel === 'CRITICAL' ? ':rotating_light:'
              : summary.riskLevel === 'HIGH' ? ':warning:'
              : summary.riskLevel === 'MEDIUM' ? ':large_yellow_circle:'
              : summary.riskLevel === 'LOW' ? ':information_source:'
              : ':white_check_mark:';

  const criticalList = threats
    .filter(t => t.severity === 'CRITICAL')
    .slice(0, 5)
    .map(t => `• ${t.message}`)
    .join('\n');

  const blocks = [
    {
      type: 'header',
      text: {
        type: 'plain_text',
        text: `${emoji} MUAD'DIB Security Scan`
      }
    },
    {
      type: 'section',
      fields: [
        {
          type: 'mrkdwn',
          text: `*Target:*\n${target}`
        },
        {
          type: 'mrkdwn',
          text: `*Score:*\n${summary.riskScore}/100 (${summary.riskLevel})`
        }
      ]
    },
    {
      type: 'section',
      fields: [
        {
          type: 'mrkdwn',
          text: `*CRITICAL:* ${summary.critical}`
        },
        {
          type: 'mrkdwn',
          text: `*HIGH:* ${summary.high}`
        },
        {
          type: 'mrkdwn',
          text: `*MEDIUM:* ${summary.medium}`
        },
        {
          type: 'mrkdwn',
          text: `*Total:* ${summary.total}`
        }
      ]
    }
  ];

  // Add critical threats if present
  if (criticalList) {
    blocks.push({
      type: 'section',
      text: {
        type: 'mrkdwn',
        text: `*Critical Threats:*\n${criticalList}`
      }
    });
  }

  return { blocks };
}

function formatGeneric(results) {
  return {
    tool: 'MUADDIB',
    target: results.target,
    timestamp: results.timestamp,
    summary: results.summary,
    threats: results.threats.map(t => ({
      type: t.type,
      severity: t.severity,
      message: t.message,
      file: t.file
    }))
  };
}

const MAX_RESPONSE_SIZE = 1024 * 1024; // 1MB
const MAX_RETRIES = 3;
const BACKOFF_BASE_MS = 1000; // 1s, 2s, 4s exponential backoff
const RETRYABLE_STATUS_CODES = new Set([429, 500, 502, 503, 504]);
// Transient socket/DNS errors worth retrying — a flaky resolver or reset connection
// is exactly the 2026-06-10 "no DNS records for discord.com" failure mode. NEVER
// includes SSRF blocks (private IP / disallowed domain) — those are hard rejects.
const RETRYABLE_ERROR_CODES = new Set([
  'ECONNRESET', 'ETIMEDOUT', 'ENETUNREACH', 'EHOSTUNREACH',
  'EAI_AGAIN', 'ENOTFOUND', 'ECONNREFUSED', 'EPIPE'
]);
// DNS resolution retry (separate from HTTP retry — a name that won't resolve never
// reaches the request). 3 retries → 4 attempts, backoff 0.5s/1s/2s ≈ 3.5s worst case.
const DNS_MAX_RETRIES = 3;
const DNS_BACKOFF_BASE_MS = 500;

// Rate limiting: max 1 webhook per second (Discord limit is 30/min)
const RATE_LIMIT_MS = 1000;
let lastWebhookTime = 0;

function rateLimitDelay() {
  const now = Date.now();
  const elapsed = now - lastWebhookTime;
  if (elapsed < RATE_LIMIT_MS) {
    return RATE_LIMIT_MS - elapsed;
  }
  return 0;
}

function sleepMs(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Resolve a hostname to IPv4+IPv6, retrying on transient DNS failures (empty
 * answer / EAI_AGAIN). Returns { ipv4, ipv6, all } on success. Throws after the
 * retry budget is exhausted. Does NOT perform the SSRF private-IP check — the
 * caller does that on the returned addresses so a hard block is never retried.
 */
async function resolveHostWithRetry(hostname, opts = {}) {
  const maxRetries = opts.maxRetries != null ? opts.maxRetries : DNS_MAX_RETRIES;
  const backoffBase = opts.backoffMs != null ? opts.backoffMs : DNS_BACKOFF_BASE_MS;
  let lastErr;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    let ipv4 = [], ipv6 = [];
    try {
      [ipv4, ipv6] = await Promise.all([
        dns.promises.resolve4(hostname).catch(() => []),
        dns.promises.resolve6(hostname).catch(() => [])
      ]);
    } catch { /* DNS threw — ipv4/ipv6 stay [], handled by the no-records path below */ }
    const all = [...ipv4, ...ipv6];
    if (all.length > 0) return { ipv4, ipv6, all };
    lastErr = new Error(`Webhook blocked: no DNS records found for ${hostname}`);
    if (attempt < maxRetries) {
      const backoff = backoffBase * Math.pow(2, attempt);
      console.error(`[WEBHOOK] DNS for ${hostname} returned no records, retrying in ${backoff}ms (attempt ${attempt + 1}/${maxRetries})...`);
      await sleepMs(backoff);
    }
  }
  throw lastErr;
}

function sendOnce(url, payload, resolvedAddress, idempotencyKey) {
  return new Promise((resolve, reject) => {
    const urlObj = new URL(url);
    const protocol = urlObj.protocol === 'https:' ? https : http;

    const body = JSON.stringify(payload);
    const options = {
      hostname: resolvedAddress || urlObj.hostname,
      port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
      path: urlObj.pathname + urlObj.search,
      method: 'POST',
      headers: {
        ...(idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}),
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        'Host': urlObj.hostname
      },
      servername: urlObj.hostname
    };

    const req = protocol.request(options, (res) => {
      let size = 0;
      res.on('data', chunk => {
        size += chunk.length;
        if (size > MAX_RESPONSE_SIZE) {
          res.destroy();
          reject(new Error('Webhook response exceeded 1MB limit'));
          return;
        }
      });
      res.on('end', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          resolve({ success: true, status: res.statusCode });
        } else {
          const err = new Error(`Webhook failed: HTTP ${res.statusCode}`);
          err.statusCode = res.statusCode;
          err.retryAfter = res.headers['retry-after'] || null;
          reject(err);
        }
      });
    });

    req.setTimeout(10000, () => {
      req.destroy();
      reject(new Error('Webhook timeout after 10s'));
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

async function send(url, payload, resolvedAddress, idempotencyKey) {
  // Rate limiting: wait if sending too fast
  const delay = rateLimitDelay();
  if (delay > 0) {
    await sleepMs(delay);
  }

  let lastError;
  for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
    try {
      lastWebhookTime = Date.now();
      const result = await sendOnce(url, payload, resolvedAddress, idempotencyKey);
      return result;
    } catch (err) {
      lastError = err;
      // Retry on retryable HTTP status, transient socket errors, OR a request
      // timeout (no statusCode/code, identified by message). A 1MB-overflow or
      // any other non-transient error falls through and throws immediately.
      const isRetryable =
        (err.statusCode && RETRYABLE_STATUS_CODES.has(err.statusCode)) ||
        (err.code && RETRYABLE_ERROR_CODES.has(err.code)) ||
        /timeout/i.test(err.message || '');
      if (!isRetryable || attempt >= MAX_RETRIES) {
        throw err;
      }
      // Compute backoff: respect Retry-After header if present, else exponential
      let backoffMs;
      if (err.retryAfter) {
        const parsed = parseInt(err.retryAfter, 10);
        backoffMs = !isNaN(parsed) ? parsed * 1000 : BACKOFF_BASE_MS * Math.pow(2, attempt);
      } else {
        backoffMs = BACKOFF_BASE_MS * Math.pow(2, attempt);
      }
      const reason = err.statusCode ? `HTTP ${err.statusCode}` : (err.code || err.message);
      console.error(`[WEBHOOK] ${reason}, retrying in ${backoffMs}ms (attempt ${attempt + 1}/${MAX_RETRIES})...`);
      await sleepMs(backoffMs);
    }
  }
  throw lastError;
}

module.exports = {
  sendWebhook, validateWebhookUrl, formatDiscord, formatSlack, formatGeneric,
  resolveHostWithRetry,
  MAX_RETRIES, BACKOFF_BASE_MS, RETRYABLE_STATUS_CODES, RATE_LIMIT_MS,
  RETRYABLE_ERROR_CODES, DNS_MAX_RETRIES, DNS_BACKOFF_BASE_MS
};
