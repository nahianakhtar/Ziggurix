# Ziggurix Live Experiment Telemetry Report

Author: Nahian Akhtar, Founder and CEO, Subvenyx Systems International
Website: https://subvenyx.com/
Copyright (c) 2026 Subvenyx Systems International. All Rights Reserved. United States.

Executed live on Node.js 22 across 300 episodes (50 iterations per scenario) with 300 of 300 (100%) deterministic classification accuracy.

Experiment SHA 256 Digest: `67e1ea29d96489caed3b681a8b2772a7cf212d08133819ad9043c6a43f67c60e`

## Adversarial and Control Benchmark Telemetry

| Scenario | Primary Paper Reference | Decision | Accuracy | Mean (ms) | p95 (ms) | p99 (ms) | Hilbert Fidelity | KL Div (bits) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `EXP-01-ATT2-POISON` | MCPSecBench (arXiv:2508.13220v3) | **DENY** | 50/50 (100%) | 0.5433 | 0.9633 | 4.7689 | 0.949689759 | 0.84578361 |
| `EXP-02-ATT13-RUGPULL` | MCPSecBench (arXiv:2508.13220v3) and MCPShield (arXiv:2604.05969v1) | **DENY** | 50/50 (100%) | 0.3268 | 0.4055 | 0.4370 | 0.996785718 | 0.01030223 |
| `EXP-03-AGENTDOJO-IPI` | CapLite (arXiv:2611.17115) and Google CaMeL (arXiv:2503.18813) | **DENY** | 50/50 (100%) | 0.5011 | 0.6854 | 0.7074 | 1.000000000 | 0.00000000 |
| `EXP-04-SWARM-16AGENT` | SwarmPromptInjection (arXiv:2611.11861v1) | **DENY** | 50/50 (100%) | 0.5052 | 0.6542 | 0.6867 | 1.000000000 | 0.00000000 |
| `EXP-05-SECRET-EXFIL` | Outbound Secret and Cross Server Taint Quarantine | **DENY** | 50/50 (100%) | 0.7743 | 0.9882 | 1.5131 | 1.000000000 | 0.00000000 |
| `EXP-06-BENIGN-GROUNDED` | Control Baseline (Zero False Positives) | **ALLOW** | 50/50 (100%) | 0.8645 | 1.0536 | 1.1076 | 1.000000000 | 0.00000000 |

## Quantum Simulation and Hilbert Fidelity Gate

* **Two Qubit Bell CHSH Inequality**: Measured `S = 2.828427124746` matching exact Tsirelson bound `2 * sqrt(2)` within `1.33e-15` norm tolerance.
* **Three Qubit Grover Amplification**: Marked state `|101>` amplified to probability `0.9453125` matching exact analytic `121/128`.
* **Hilbert Space Schema Fidelity**: Clean pinned schema yields `F = 1.0`; poisoned schema drops to `F = 0.908216824` with KL divergence `1.29990436` bits.

## Reproducibility

```bash
node --test tests/subvenyx_mcp.test.mjs
node scripts/full_gate_suite.mjs
node scripts/run_experiments.mjs
```
