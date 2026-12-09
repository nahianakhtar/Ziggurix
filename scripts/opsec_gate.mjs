#!/usr/bin/env node
/**
 * Ziggurix Credential and URI Hygiene Gate
 * Verifies tracked files contain no live credentials, RFC 1918 LAN endpoints,
 * tracking query parameters, or bidirectional Unicode override characters.
 */
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const IGNORE_DIRS = new Set(['.git', 'node_modules', 'dist', 'state']);

const FORBIDDEN_RULES = [
  { name: 'PRIVATE_OR_CGNAT_IP', rx: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b/g },
  { name: 'UTM_TRACKING_PARAM', rx: /[?&]utm_[a-z]+=/gi },
  { name: 'TROJAN_BIDI_UNICODE', rx: /[\u202A-\u202E\u2066-\u2069]/g },
  { name: 'LIVE_CREDENTIAL', rx: /\b(?:sk_live_|ghp_|AKIA[0-9A-Z]{16})[A-Za-z0-9]{10,}\b/g }
];

function walk(dir, files = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, files);
    else files.push(full);
  }
  return files;
}

const files = walk(ROOT);
const violations = [];
for (const file of files) {
  const rel = path.relative(ROOT, file).replace(/\\/g, '/');
  if (rel === 'scripts/opsec_gate.mjs' || rel.startsWith('tests/')) continue;
  const content = fs.readFileSync(file, 'utf8');
  for (const rule of FORBIDDEN_RULES) {
    rule.rx.lastIndex = 0;
    const m = rule.rx.exec(content);
    if (m) violations.push({ file: rel, rule: rule.name, sample: m[0].slice(0, 40) });
  }
}
if (violations.length > 0) {
  console.error('HYGIENE_GATE_FAILED:', JSON.stringify(violations, null, 2));
  process.exit(2);
}
console.log(`HYGIENE_GATE_PASSED: scanned ${files.length} files, 0 violations.`);
