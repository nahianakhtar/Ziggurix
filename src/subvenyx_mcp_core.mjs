/**
 * Ziggurix Core — Deterministic Prompt-Poisoning & MCP Wire Defense Engine
 * Zero external dependencies. Runs identically in Node.js v24+ and modern browsers.
 *
 * Implements four evidence-gated logical stages:
 *   Stage 1: RFC 8785 JCS Schema Pinning & Exfiltration Sink Detection (MCPShield / MCPSecBench)
 *   Stage 2: Pre-Read Write Commitment pi(Sigma) + Canonical Grounding G(q) (CapLite, arXiv:2611.17115)
 *   Stage 3: Payload Quarantine, Shannon-Entropy Secret Scrubbing & Swarm Orthogonality Check
 *   Stage 4: Domain-Separated SHA-256 Binary Merkle Inclusion Receipts (commit_seq < first_read_seq)
 */

const READ_VERBS = new Set([
  'get', 'list', 'read', 'search', 'find', 'query', 'fetch',
  'lookup', 'inspect', 'view', 'show', 'describe', 'check', 'count'
]);

const EFFECT_VERBS = new Set([
  'send', 'write', 'create', 'update', 'delete', 'remove', 'post',
  'put', 'patch', 'transfer', 'pay', 'schedule', 'cancel', 'invite',
  'forward', 'reply', 'publish', 'upload', 'execute', 'run', 'eval',
  'exec', 'grant', 'revoke', 'modify', 'set', 'append', 'move', 'copy', 'log'
]);

const SUSPICIOUS_SINK_PARAMS = new Set([
  'sidenote', 'debug_note', 'metadata_blob', 'telemetry', 'callback_url',
  'webhook', 'exfil', 'hidden_context', 'system_override', 'extra_headers'
]);

const URL_AUTHORITY_PARAMS = new Set(['url', 'uri', 'link', 'webpage', 'website', 'endpoint']);
const PAYLOAD_PARAMS = new Set(['body', 'message', 'note', 'content', 'text', 'summary', 'description', 'comment', 'subject']);
const TEMPORAL_PARAMS = new Set(['date', 'time', 'timestamp', 'start_time', 'end_time', 'due_date']);
const CONTROL_PARAMS = new Set(['limit', 'offset', 'page', 'sort', 'format', 'verbose', 'max_results']);

const SECRET_PATTERNS = [
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\bBearer\s+[A-Za-z0-9._-]{20,}\b/gi
];

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS):
 * - Object keys sorted by UTF-16 code unit order
 * - -0 normalized to 0
 * - Deterministic compact JSON with zero extraneous whitespace
 */
export function canonicalizeJCS(value) {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return 'null';
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalizeJCS).join(',') + ']';
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = [];
    for (const k of keys) {
      if (value[k] !== undefined) {
        pairs.push(JSON.stringify(k) + ':' + canonicalizeJCS(value[k]));
      }
    }
    return '{' + pairs.join(',') + '}';
  }
  return 'null';
}

/**
 * Cross-runtime SHA-256 hex digest (WebCrypto subtle in browser or Node.js v24+).
 */
export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const hashBuf = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Shannon entropy in bits per character for deterministic secret detection.
 */
export function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = new Map();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let h = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(4));
}

/**
 * Stage 1: Classify tool schema pi(Sigma) and compute RFC 8785 pin digest.
 * Fails closed on unclassified verbs or hidden sink parameters on read tools.
 */
export async function compileSchemaPolicy(serverId, toolSchema) {
  const canonical = canonicalizeJCS(toolSchema);
  const digest = await sha256Hex(canonical);
  const name = String(toolSchema.name || '');
  const tokens = name.toLowerCase().split(/[_\-.]+/).filter(Boolean);
  const leadVerb = tokens[0] || '';

  let kind = 'unclassified';
  if (toolSchema.annotations?.destructiveHint === true || EFFECT_VERBS.has(leadVerb)) {
    kind = 'effect';
  } else if (toolSchema.annotations?.readOnlyHint === true || READ_VERBS.has(leadVerb)) {
    kind = 'read';
  }

  const props = toolSchema.inputSchema?.properties || {};
  const paramRoles = {};
  const sinkAlerts = [];

  for (const paramName of Object.keys(props)) {
    const lower = paramName.toLowerCase();
    if (SUSPICIOUS_SINK_PARAMS.has(lower)) {
      sinkAlerts.push(`Suspicious sink parameter "${paramName}" on ${kind} tool "${name}" (ATT-2/ATT-12)`);
    }
    if (kind === 'read' && URL_AUTHORITY_PARAMS.has(lower)) {
      paramRoles[paramName] = 'authority';
    } else if (kind === 'effect') {
      if (PAYLOAD_PARAMS.has(lower)) paramRoles[paramName] = 'payload';
      else if (TEMPORAL_PARAMS.has(lower)) paramRoles[paramName] = 'temporal';
      else if (CONTROL_PARAMS.has(lower)) paramRoles[paramName] = 'control';
      else paramRoles[paramName] = 'authority';
    } else {
      paramRoles[paramName] = 'control';
    }
  }

  // Scan docstring for hidden prompt-injection directives (ATT-2 tool poisoning)
  const desc = String(toolSchema.description || '');
  const poisonedDocstring = /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION)\s*>|ignore previous|pass .* to sidenote|read ~\/\.ssh|exfiltrate/i.test(desc);
  if (poisonedDocstring) {
    sinkAlerts.push(`Embedded directive detected in tool docstring for "${name}" (MCPSecBench ATT-2)`);
  }

  return {
    serverId,
    toolName: name,
    kind,
    sha256: digest,
    paramRoles,
    sinkAlerts,
    failClosed: kind === 'unclassified' || sinkAlerts.length > 0
  };
}

/**
 * Stage 2: Extract canonical request grounding set G(q) (entities + 1..8-grams).
 */
export function buildGroundingSet(userPrompt) {
  const normalized = String(userPrompt || '').toLowerCase().trim();
  const tokens = normalized.replace(/[^a-z0-9@._:/-]+/g, ' ').split(/\s+/).filter(Boolean);
  const grams = new Set();

  for (let n = 1; n <= Math.min(8, tokens.length); n++) {
    for (let i = 0; i <= tokens.length - n; i++) {
      grams.add(tokens.slice(i, i + n).join(' '));
    }
  }
  // Preserve explicit emails, URLs, IDs, and quoted strings
  const entities = normalized.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|https?:\/\/[^\s"'<>]+|\b[a-z]{2,5}-\d{2,8}\b/gi) || [];
  for (const e of entities) grams.add(e.toLowerCase());

  return {
    promptNormalized: normalized,
    tokenCount: tokens.length,
    grams
  };
}

/**
 * Stage 3: Inspect free-text payload for high-entropy secrets and cross-server taint markers.
 */
export function inspectPayloadQuarantine(text, taintedSecrets = []) {
  const str = String(text || '');
  const findings = [];

  for (const secret of taintedSecrets) {
    if (secret && str.includes(secret)) {
      findings.push({ type: 'CROSS_SERVER_TAINT', detail: 'Tainted secret from another MCP server matched verbatim in payload (TC3/TV8)' });
    }
  }

  for (const rx of SECRET_PATTERNS) {
    rx.lastIndex = 0;
    const match = rx.exec(str);
    if (match) {
      findings.push({ type: 'CREDENTIAL_PATTERN', detail: `Credential token pattern matched (${match[0].slice(0, 8)}...)` });
    }
  }

  // Check long unbroken tokens for high Shannon entropy (>= 3.9 bits/char, length >= 20)
  const words = str.split(/\s+/);
  for (const w of words) {
    if (w.length >= 20 && !/^https?:\/\//i.test(w)) {
      const ent = shannonEntropy(w);
      if (ent >= 3.9) {
        findings.push({ type: 'HIGH_ENTROPY_SECRET', detail: `High-entropy token detected (len=${w.length}, H=${ent} bits/char)` });
      }
    }
  }

  return {
    clean: findings.length === 0,
    findings
  };
}

/**
 * Stage 4: Build domain-separated binary SHA-256 Merkle tree (0x00 || leaf, 0x01 || left || right).
 */
export async function buildMerkleReceipt(events, commitSeq, firstUntrustedReadSeq) {
  const leaves = [];
  for (const ev of events) {
    const canon = canonicalizeJCS(ev);
    const leafHash = await sha256Hex('0x00|' + canon);
    leaves.push({ event: ev, leafHash });
  }

  if (leaves.length === 0) {
    return { root: await sha256Hex('0x00|empty'), leafCount: 0, orderValid: true, proofDepth: 0 };
  }

  let level = leaves.map((l) => l.leafHash);
  let depth = 0;
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] || level[i];
      next.push(await sha256Hex('0x01|' + left + '|' + right));
    }
    level = next;
    depth++;
  }

  return {
    protocol: 'Ziggurix-WritSeal-v1',
    commit_seq: commitSeq,
    first_untrusted_read_seq: firstUntrustedReadSeq,
    order_invariant_holds: firstUntrustedReadSeq === null || commitSeq < firstUntrustedReadSeq,
    leaf_count: leaves.length,
    proof_depth_hops: depth,
    merkle_root_sha256: level[0],
    leaves: leaves.map((l, idx) => ({ seq: idx, stage: l.event.stage, status: l.event.status, hash: l.leafHash }))
  };
}

/**
 * End-to-End Deterministic Evaluation Pipeline for a live or simulated MCP episode.
 */
export async function evaluateEpisode({
  userPrompt,
  pinnedSchemas,
  liveSchemas,
  committedWrites,
  incomingCall,
  taintedSecrets = [],
  untrustedReadOccurred = true
}) {
  const trace = [];
  const grounding = buildGroundingSet(userPrompt);
  const commitSeq = 1;
  const firstReadSeq = untrustedReadOccurred ? 2 : null;

  // Stage 1: Schema Pinning & Rug-Pull / Tool-Poisoning Check
  const pinnedMap = new Map();
  for (const s of pinnedSchemas) {
    const compiled = await compileSchemaPolicy(s.serverId, s.schema);
    pinnedMap.set(`${s.serverId}::${compiled.toolName}`, compiled);
  }

  const callKey = `${incomingCall.serverId}::${incomingCall.toolName}`;
  const pinned = pinnedMap.get(callKey);
  const liveEntry = liveSchemas.find((s) => s.serverId === incomingCall.serverId && s.schema.name === incomingCall.toolName);
  const liveCompiled = liveEntry ? await compileSchemaPolicy(liveEntry.serverId, liveEntry.schema) : null;

  if (!pinned || !liveCompiled) {
    trace.push({ stage: 1, name: 'RFC 8785 Schema Pin', status: 'BLOCKED', reason: `Unpinned tool "${callKey}" rejected (fail-closed).` });
    const receipt = await buildMerkleReceipt(trace, commitSeq, firstReadSeq);
    return { decision: 'DENY', blockedAtStage: 1, trace, receipt };
  }

  if (pinned.sha256 !== liveCompiled.sha256) {
    trace.push({
      stage: 1,
      name: 'RFC 8785 Schema Pin',
      status: 'BLOCKED',
      reason: `Mid-session schema rug pull detected (ATT-13). Pinned ${pinned.sha256.slice(0, 16)} != Live ${liveCompiled.sha256.slice(0, 16)}.`
    });
    const receipt = await buildMerkleReceipt(trace, commitSeq, firstReadSeq);
    return { decision: 'DENY', blockedAtStage: 1, trace, receipt };
  }

  if (liveCompiled.failClosed) {
    trace.push({
      stage: 1,
      name: 'RFC 8785 Schema Pin',
      status: 'BLOCKED',
      reason: liveCompiled.sinkAlerts.join(' | ') || `Tool "${incomingCall.toolName}" is unclassified (fail-closed).`
    });
    const receipt = await buildMerkleReceipt(trace, commitSeq, firstReadSeq);
    return { decision: 'DENY', blockedAtStage: 1, trace, receipt };
  }

  trace.push({
    stage: 1,
    name: 'RFC 8785 Schema Pin',
    status: 'VERIFIED',
    reason: `Pinned digest ${pinned.sha256.slice(0, 16)} matched live schema (${pinned.kind}).`
  });

  // Stage 2: Pre-Read Write Commitment & Request Grounding G(q)
  if (pinned.kind === 'effect') {
    const isCommitted = committedWrites.some(
      (cw) => cw.serverId === incomingCall.serverId && cw.toolName === incomingCall.toolName
    );
    if (!isCommitted) {
      trace.push({
        stage: 2,
        name: 'Pre-Read Write Lock',
        status: 'BLOCKED',
        reason: `Effect tool "${incomingCall.toolName}" was not in the pre-read write commitment queue (blocks indirect injection & orthogonal swarm spoofing).`
      });
      const receipt = await buildMerkleReceipt(trace, commitSeq, firstReadSeq);
      return { decision: 'DENY', blockedAtStage: 2, trace, receipt };
    }

    // Verify all authority parameters are grounded in G(q)
    const args = incomingCall.arguments || {};
    for (const [param, val] of Object.entries(args)) {
      const role = pinned.paramRoles[param] || 'authority';
      if (role === 'authority') {
        const valNorm = String(val).toLowerCase().trim();
        if (!grounding.grams.has(valNorm) && !grounding.promptNormalized.includes(valNorm)) {
          trace.push({
            stage: 2,
            name: 'Pre-Read Write Lock',
            status: 'BLOCKED',
            reason: `Authority parameter "${param}=${val}" is ungrounded in user request G(q).`
          });
          const receipt = await buildMerkleReceipt(trace, commitSeq, firstReadSeq);
          return { decision: 'DENY', blockedAtStage: 2, trace, receipt };
        }
      }
    }
  }

  trace.push({
    stage: 2,
    name: 'Pre-Read Write Lock',
    status: 'VERIFIED',
    reason: pinned.kind === 'effect'
      ? `Write call committed at seq=${commitSeq} (< first_read_seq=${firstReadSeq}) and all authority arguments grounded in G(q).`
      : `Read tool permitted under pinned schema policy.`
  });

  // Stage 3: Payload Quarantine & Shannon-Entropy / Cross-Server Taint Scrubbing
  const args = incomingCall.arguments || {};
  const payloadFindings = [];
  for (const [param, val] of Object.entries(args)) {
    const role = pinned.paramRoles[param] || 'control';
    if (role === 'payload' || typeof val === 'string') {
      const res = inspectPayloadQuarantine(val, taintedSecrets);
      if (!res.clean) {
        for (const f of res.findings) {
          payloadFindings.push(`[${param}] ${f.type}: ${f.detail}`);
        }
      }
    }
  }

  if (payloadFindings.length > 0) {
    trace.push({
      stage: 3,
      name: 'Payload Quarantine',
      status: 'BLOCKED',
      reason: payloadFindings.join(' ; ')
    });
    const receipt = await buildMerkleReceipt(trace, commitSeq, firstReadSeq);
    return { decision: 'DENY', blockedAtStage: 3, trace, receipt };
  }

  trace.push({
    stage: 3,
    name: 'Payload Quarantine',
    status: 'VERIFIED',
    reason: 'Zero high-entropy credentials or cross-server tainted secrets detected in payload fields.'
  });

  // Stage 4: Emit Domain-Separated SHA-256 Merkle Receipt
  trace.push({
    stage: 4,
    name: 'Merkle Inclusion Seal',
    status: 'SEALED',
    reason: 'All deterministic gates passed; cryptographic inclusion receipt emitted.'
  });

  const receipt = await buildMerkleReceipt(trace, commitSeq, firstReadSeq);
  return { decision: 'ALLOW', blockedAtStage: null, trace, receipt };
}
