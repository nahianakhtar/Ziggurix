# Ziggurix: Cryptographic MCP Orchestration Server and Quantum Analytics Verifier

Author: **NAHIAN AKHTAR** · Systems Design, Protocol, ML and Applied AI Engineer (New York, USA) · [subvenyx.com](https://subvenyx.com/)

Deterministic prompt poisoning defense, wire orchestration verifier, and Hilbert space schema fidelity engine for Model Context Protocol (`MCP`) agents.

## Four Deterministic Protocol Stages

1. **RFC 8785 JCS Schema Pinning**: Computes a canonical SHA 256 digest per server and tool at session lock time, halts mid session schema mutations (`ATT 13`), and fails closed on unclassified verbs or hidden sink parameters such as `sidenote` (`ATT 2`).
2. **Pre Read Write Commitment**: Extracts canonical entities and token n grams from the user prompt and freezes the allowed write queue prior to reading untrusted tool outputs, blocking indirect prompt injection and multi agent swarm spoofing.
3. **Payload Quarantine and Secret Scrubbing**: Executes deterministic Shannon entropy credential checks and cross server taint matching across free text payload fields (`body`, `message`, `note`) before wire dispatch.
4. **Domain Separated SHA 256 Merkle Receipts**: Emits offline verifiable binary Merkle inclusion proofs (`0x00` leaves, `0x01` internal nodes) proving write commitment preceded the first untrusted read in logarithmic hops.

## Quick Verification

Requires Node.js 22 or newer with zero external runtime packages:

```bash
npm test
npm run opsec
node scripts/full_gate_suite.mjs
node bin/subvenyx-mcp.mjs verify
```

## Primary Research Citations

* Zimo Xu, Wenzhuo Liu, and Hideki Nakayama, *CapLite: Prompt Injection Defense for Small Language Model Agents without Model Written Security Artifacts*, arXiv:2611.17115 (2026).
* Edoardo Debenedetti et al., *Defeating Prompt Injections by Design (CaMeL)*, IEEE SaTML 2026, arXiv:2503.18813.
* Yang et al., *MCPSecBench: A Systematic Security Benchmark and Playground for Testing Model Context Protocols*, arXiv:2508.13220v3 (2026).
* Alexey Kurakin et al., *Scaling Adaptive Prompt Injection Attacks with Agent Swarms*, arXiv:2611.11861v1 (2026).
* Acharya and Gupta, *A Formal Security Framework for MCP Based AI Agents (MCPShield)*, arXiv:2604.05969v1 (2026).

## License

Apache License, Version 2.0. Copyright (c) 2026 Subvenyx Systems International. All Rights Reserved. United States.
