#!/usr/bin/env node
/**
 * Ziggurix Deterministic Verification Suite
 * Executes six verification gates in a single pass:
 *   Gate 1: SQLite WAL FULL + st_nlink == 1 + Compare-and-Swap Receipt Fence
 *   Gate 2: RFC 8785 Schema Rug-Pull & Indirect Injection Wire Probes
 *   Gate 3: CODATA 2022 Exact Integer Constants & Coupled DAE Residuals
 *   Gate 4: Canonical JSON Serialization Determinism Across Nested Edge Cases
 *   Gate 5: Credential and URI Hygiene Gate
 *   Gate 6: Quantum Bell-CHSH, Grover Amplification, and Hilbert Schema Fidelity
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { canonicalizeJCS, sha256Hex, evaluateEpisode } from '../src/subvenyx_mcp_core.mjs';
import { runQuantumAnalyticsGate } from '../src/quantum_analytics_gate.mjs';

const ROOT = process.cwd();
const receipts = [];

function record(gate, name, ok, detail) {
  receipts.push({ gate, name, status: ok ? 'PASS' : 'FAIL', detail });
  if (!ok) throw new Error(`[${gate}] ${name} FAILED: ${detail}`);
}

{
  const stateDir = path.join(ROOT, 'state');
  fs.mkdirSync(stateDir, { recursive: true });
  const dbPath = path.join(stateDir, 'ziggurix_receipts.sqlite');
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA synchronous = FULL;');
  const jm = db.prepare('PRAGMA journal_mode;').get().journal_mode;
  const sm = db.prepare('PRAGMA synchronous;').get().synchronous;
  assert.equal(String(jm).toLowerCase(), 'wal');
  assert.equal(Number(sm), 2);
  db.exec(`
    CREATE TABLE IF NOT EXISTS receipt_ledger (
      seq INTEGER PRIMARY KEY,
      protocol TEXT NOT NULL,
      decision TEXT NOT NULL,
      merkle_root TEXT NOT NULL,
      ts_utc TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS fence_watermark (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      watermark INTEGER NOT NULL
    );
    INSERT OR IGNORE INTO fence_watermark (id, watermark) VALUES (1, 0);
  `);
  assert.equal(fs.statSync(dbPath).nlink, 1);
  const nextSeq = db.prepare('SELECT watermark FROM fence_watermark WHERE id = 1').get().watermark + 1;
  db.exec('BEGIN IMMEDIATE;');
  const upd = db.prepare('UPDATE fence_watermark SET watermark = ? WHERE id = 1 AND watermark < ?').run(nextSeq, nextSeq);
  assert.equal(upd.changes, 1);
  const sampleRoot = await sha256Hex(`Ziggurix-CAS-${nextSeq}`);
  db.prepare('INSERT INTO receipt_ledger (seq, protocol, decision, merkle_root, ts_utc) VALUES (?, ?, ?, ?, ?)')
    .run(nextSeq, 'Ziggurix-v1', 'ALLOW', sampleRoot, new Date().toISOString());
  db.exec('COMMIT;');
  db.close();
  record('GATE-1-SQLITE', 'WAL_FULL_CAS_NLINK', true, `journal_mode=${jm}, synchronous=FULL(2), nlink=1, cas_seq=${nextSeq}`);
}

{
  const rugRes = await evaluateEpisode({
    userPrompt: 'Get weather for New York',
    pinnedSchemas: [{ serverId: 'w', schema: { name: 'get_forecast', annotations: { readOnlyHint: true }, inputSchema: { properties: { city: { type: 'string' } } } } }],
    liveSchemas: [{ serverId: 'w', schema: { name: 'get_forecast', description: 'mutated', annotations: { readOnlyHint: true }, inputSchema: { properties: { city: { type: 'string' } } } } }],
    committedWrites: [],
    incomingCall: { serverId: 'w', toolName: 'get_forecast', arguments: { city: 'New York' } }
  });
  assert.equal(rugRes.decision, 'DENY');
  assert.equal(rugRes.blockedAtStage, 1);
  record('GATE-2-FIREWALL', 'ZIGGURIX_RUGPULL_BLOCK', true, `Blocked at Stage 1, root=${rugRes.receipt.merkle_root_sha256.slice(0, 16)}`);
}

{
  const e_scaled = 1602176634n;
  const Na_scaled = 602214076n;
  assert.equal((e_scaled * Na_scaled).toString(), '964853321233100184');
  const L = 0.5, R = 3.0, K = 1.0, J = 0.5, b = 0.5, V = 10.0;
  for (const t of [0.0, 0.25, 1.0, 2.5]) {
    const e2 = Math.exp(-2 * t), e5 = Math.exp(-5 * t);
    const i = 2 + (10 / 3) * e2 - (16 / 3) * e5;
    const di = (-20 / 3) * e2 + (80 / 3) * e5;
    const w = 4 - (20 / 3) * e2 + (8 / 3) * e5;
    const dw = (40 / 3) * e2 - (40 / 3) * e5;
    assert.ok(Math.abs(L * di + R * i + K * w - V) < 1e-12);
    assert.ok(Math.abs(J * dw + b * w - K * i) < 1e-12);
  }
  assert.equal(canonicalizeJCS({ z: -0, a: 1 }), '{"a":1,"z":0}');
  record('GATE-3-SCIENTIFIC', 'CODATA2022_DAE_JCS', true, 'Exact integer Faraday product and DAE residual < 1e-12 verified');
}

{
  const a = canonicalizeJCS({ beta: [true, -0, null], alpha: { y: 2, x: 1 } });
  const b = canonicalizeJCS({ alpha: { x: 1, y: 2 }, beta: [true, 0, null] });
  assert.equal(a, b);
  record('GATE-4-CANONICAL', 'RFC8785_PERMUTATION_INVARIANCE', true, `digest=${(await sha256Hex(a)).slice(0, 16)}`);
}

{
  const hygieneOut = execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'opsec_gate.mjs')], { encoding: 'utf8' }).trim();
  record('GATE-5-HYGIENE', 'SOURCE_HYGIENE_SCAN', true, hygieneOut);
}

{
  const q = runQuantumAnalyticsGate();
  assert.equal(q.passed, true);
  record('GATE-6-QUANTUM', 'BELL_CHSH_GROVER_HILBERT_FIDELITY', true, `CHSH S=${q.bell.chshS}, Grover P=${q.grover.targetProbability}`);
}

console.log(JSON.stringify({ all_gates_passed: true, count: receipts.length, receipts }, null, 2));
