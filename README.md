# Client-Only-Processing Validator & Specification (`draft-01`)

> **Status Notice:** `draft-ayoub-http-client-only-processing` is an **Individual Active Internet-Draft** submitted for early technical review on the IETF HTTP Working Group mailing list ([W3C Archive `0217.html`](https://lists.w3.org/Archives/Public/ietf-http-wg/2026OctDec/0217.html) | [IETF Datatracker](https://datatracker.ietf.org/doc/draft-ayoub-http-client-only-processing/) | [Research Monograph & Interactive Browser Harness](https://utilvo.com/research/verifiable-client-side-processing)). It is **not** an IETF consensus standard or endorsement; references to **RFC 9651** apply exclusively to the Structured Field Values syntax reused by the proposed header.

## Problem Statement

Many browser-based PDF, image, and financial tools claim "files never leave your browser," yet users and enterprise security teams have no standardized, machine-auditable way to verify that claim against the delivered HTTP response, Content Security Policy (CSP), and loaded WebAssembly/JavaScript binaries.

## What This Project Does (and Does NOT Claim)

- **Does:** Provide an RFC 9651 Structured Field parser, strict CSP consistency checker, manifest schema (`JSON Schema Draft 2020-12`), cryptographic SHA-256 binary verifier, and simulated exfiltration probe tests for the proposed `Client-Only-Processing` HTTP response header.
- **Does NOT:** Claim that emitting an HTTP header by itself proves zero upload. See [`threat-model.md`](./threat-model.md) for explicit channels that CSP alone cannot guarantee (top-level navigations, WebRTC ICE/STUN hostnames, DNS timing channels, origin equivocation, and browser extensions).

## Repository Layout

- `spec/draft-ayoub-http-client-only-processing-01.xml` — Upgraded RFCXML v3 draft (`-01`) addressing CSP boundaries, expanded exfiltration channels, RFC 9111 CDN/cache semantics, and real WASM SHA-256 manifest binding.
- `spec/manifest.schema.json` — JSON Schema Draft 2020-12 for `/.well-known/client-only-processing.json` (explicitly rejecting the empty-input SHA-256 placeholder `47DEQpj...`).
- `examples/sample-inspector.wasm` — Minimal valid WebAssembly test module (`53` bytes, real SHA-256: `ZfTIsFUZdMbBtQAxcD2H4e8RJn6qNahe06TEB4CBAuI=`).
- `examples/*.json` — Compliant and failing HTTP response / manifest / exfiltration-probe fixtures.
- `validator/validate.mjs` — Zero-dependency Node.js ESM validator & CLI.
- `test-cases/run-tests.mjs` — Automated 8-case test suite (including live WebAssembly instantiation).
- `threat-model.md` — Complete channel-by-channel threat model and verification limits.
- `CHANGELOG.md` — Changes between `-00` and `-01`.

## Quick Start (Zero Dependencies, Node.js 18+)

```bash
npm test
node validator/validate.mjs examples/valid-strict-response.json
node validator/validate.mjs examples/fail-empty-sha256-manifest.json
```
