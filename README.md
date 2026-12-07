# Client-Only-Processing Validator & Specification (`draft-01`)

> **Standards Status Disclosure:** `draft-ayoub-http-client-only-processing` is an **Individual Active Internet-Draft** submitted for early public review on the IETF HTTP Working Group mailing list ([IETF Datatracker](https://datatracker.ietf.org/doc/draft-ayoub-http-client-only-processing/) · [IETF HTML Draft `-01` (Current)](https://datatracker.ietf.org/doc/html/draft-ayoub-http-client-only-processing-01) · [W3C `ietf-http-wg` Thread `0217.html`](https://lists.w3.org/Archives/Public/ietf-http-wg/2026OctDec/0217.html) · [Technical Research Reference](https://utilvo.com/research/verifiable-client-side-processing)). It is **not** an IETF consensus standard, RFC, or official IETF endorsement.
>
> **RFC 9651 Scope Note:** References to [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651) refer exclusively to the *Structured Field Values for HTTP* wire-syntax grammar reused to encode header parameters. RFC 9651 does not define or endorse `Client-Only-Processing`.

---

## 1. Motivation & Core Principle

Many browser applications process documents, images, or financial datasets locally via WebAssembly and Web Workers and claim in UI copy that *"files never leave your browser."* Today, that statement is an informal marketing assertion: automated auditors, CI pipelines, and security-conscious users have no standard machine-readable contract linking the claim to delivered HTTP response headers, Content Security Policy (CSP) constraints, and cryptographic artifact digests.

**Core Security Principle (Declaration vs. Proof):**
An HTTP response header emitted by an origin server is **strictly a self-declaration** and **never proves by itself** that user data did not leave the browser. Its purpose is to make client-local privacy claims **explicit, structured, and falsifiable** so independent validators immediately reject the declaration whenever transport security, CSP directives, cache coherency, or binary SHA-256 hashes disagree.

---

## 2. Verification Architecture

This zero-dependency Node.js (18+) reference package implements four deterministic audit layers:

1. **Transport & Structured Field Parsing (`RFC 9651` Dictionary Grammar):**
   - Verifies HTTPS (or loopback `localhost` / `127.0.0.1`) transport.
   - Parses `Client-Only-Processing` dictionary members (`mode`, `egress`, `sri`, `isolated`, `manifest`, `v`).
   - Enforces `/.well-known/` prefix for manifest paths per [RFC 8615](https://www.rfc-editor.org/rfc/rfc8615).
2. **Content Security Policy Level 3 (`CSP3`) & Isolation Consistency:**
   - Under `mode=strict`, verifies `connect-src 'none'`, explicit `form-action 'none'` (since `default-src` does not fall back to `form-action`), and locked `img-src`, `media-src`, `frame-src`, and `object-src`.
   - When `isolated=?1` is declared, verifies `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp` (or `credentialless`).
   - Checks `Cache-Control` / `ETag` presence to warn about CDN version drift per [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111).
3. **Manifest Schema & Real Cryptographic Artifact Verification:**
   - Validates `/.well-known/client-only-processing.json` against `spec/manifest.schema.json` (JSON Schema Draft 2020-12).
   - Explicitly rejects the empty-input SHA-256 placeholder (`47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`) that appeared in `-00`.
   - Computes live SHA-256 digests over referenced local binary files and fails on any byte-level mismatch.
4. **Exfiltration Channel Scope Classification:**
   - Distinguishes between channels constrained by CSP3, channels requiring explicit directives, and channels explicitly **outside CSP3 enforcement** (which require independent runtime network auditing).

---

## 3. Exfiltration Coverage & Honest Boundaries

CSP does **not** protect all exfiltration channels equally. See [`threat-model.md`](./threat-model.md) for the complete analysis:

| Exfiltration Channel | Relevant CSP3 Directive | Protection Tier | Engineering Reality |
| :--- | :--- | :--- | :--- |
| `fetch()`, `XHR`, `sendBeacon()`, `WebSocket`, `EventSource` | `connect-src 'none'` | High (Standardized) | Reliably blocked in document context; Workers require their own HTTP CSP response headers. |
| HTML `<form action>` POST / GET | `form-action 'none'` | High (Explicit Only) | `default-src` does **not** fall back to `form-action`. |
| `<img>`, CSS `url()`, `<audio>`, `<video>`, web fonts | `img-src`, `style-src`, `media-src`, `font-src` | Conditional (Per-Directive) | A single loose directive (e.g., `img-src https:`) enables URL query-string leaks even with `connect-src 'none'`. |
| `<iframe>`, `<object>`, `<embed>`, `<base>` | `frame-src`, `object-src`, `base-uri 'none'` | High (Explicit Only) | `base-uri` does not fall back to `default-src`. |
| `<link rel="dns-prefetch">` / speculative prefetch | `prefetch-src` (deprecated) | Weak / Non-Uniform | Pair with `X-DNS-Prefetch-Control: off` and runtime DNS monitoring. |
| WebRTC ICE / STUN / TURN candidates | *(None in standard CSP3)* | Not Covered by CSP | `RTCPeerConnection` ICE hostnames can trigger DNS/UDP traffic outside `connect-src`. |
| Top-level navigations (`window.location`, `window.open`, `<a href>`) | `navigate-to` *(dropped from CSP3)* | Outside CSP Enforcement | Unshipped in mainstream browsers; requires runtime navigation inspection. |
| Privileged browser extensions & origin equivocation | *(Outside document boundary)* | Out of Scope | Extensions bypass page CSP; detecting targeted bundle swapping requires external transparency witnesses. |

---

## 4. Repository Layout

```text
client-only-processing-validator/
├── .github/workflows/ci.yml                        # Automated Node.js CI running the 8-case test suite
├── spec/
│   ├── draft-ayoub-http-client-only-processing-01.xml  # RFCXML v3 draft (-01) source
│   └── manifest.schema.json                        # JSON Schema Draft 2020-12 forbidding empty SHA-256
├── validator/
│   └── validate.mjs                                # Zero-dependency Node.js ESM validator & CLI
├── examples/
│   ├── sample-inspector.wasm                       # Real 53-byte executable WebAssembly module
│   ├── valid-manifest.json                         # Compliant manifest referencing sample-inspector.wasm
│   ├── valid-strict-response.json                  # Compliant HTTPS + CSP + COOP/COEP + manifest fixture
│   ├── fail-permissive-csp.json                    # Failing fixture: connect-src * / img-src *
│   ├── fail-empty-sha256-manifest.json             # Failing fixture: empty-input SHA-256 (47DEQpj...)
│   └── fail-img-and-webrtc-exfil.json              # Failing fixture: permissive img-src + simulated probes
├── test-cases/
│   └── run-tests.mjs                               # 8 automated positive & negative verification tests
├── threat-model.md                                 # Full threat model, equivocation & non-CSP channels
├── CHANGELOG.md                                    # Revision log from -00 to -01
├── package.json
└── LICENSE                                         # MIT License
```

---

## 5. Reproducible WebAssembly Test Artifact

Rather than using a placeholder digest, this repository ships a minimal valid 53-byte WebAssembly binary (`examples/sample-inspector.wasm`) exporting `is_pdf_magic(i32) -> i32` (returns `1` when passed `0x25504446`, `%PDF`, and `0` otherwise):

- **Size:** `53` bytes
- **SHA-256 (Base64):** `ZfTIsFUZdMbBtQAxcD2H4e8RJn6qNahe06TEB4CBAuI=`

Verify the binary digest independently with Node.js:

```bash
node -e "const fs=require('fs'),c=require('crypto');console.log(c.createHash('sha256').update(fs.readFileSync('examples/sample-inspector.wasm')).digest('base64'))"
# Output: ZfTIsFUZdMbBtQAxcD2H4e8RJn6qNahe06TEB4CBAuI=
```

---

## 6. Quick Start & CLI Usage (Node.js 18+, Zero Dependencies)

### Run the 8-case test suite

```bash
npm test
# or directly:
node test-cases/run-tests.mjs
```

### Validate a response fixture via CLI

Exit code is `0` when all policy and cryptographic checks pass (`POLICY_VERIFIED`), and `1` when any conflict is detected (`UNVERIFIED`):

```bash
# Compliant strict response + real WASM SHA-256 match -> exit 0
node validator/validate.mjs examples/valid-strict-response.json

# Empty-input SHA-256 placeholder bug (47DEQpj...) -> exit 1
node validator/validate.mjs examples/fail-empty-sha256-manifest.json

# Permissive CSP conflict -> exit 1
node validator/validate.mjs examples/fail-permissive-csp.json

# Image beacon & WebRTC probe fixture -> exit 1
node validator/validate.mjs examples/fail-img-and-webrtc-exfil.json
```

### Programmatic ESM API

```js
import { validateResponse } from './validator/validate.mjs';

const report = validateResponse(
  {
    url: 'https://example.test/tool',
    headers: {
      'Client-Only-Processing':
        'mode=strict, egress=none, sri=?1, isolated=?1, manifest="/.well-known/client-only-processing.json", v=1',
      'Content-Security-Policy':
        "default-src 'self'; connect-src 'none'; img-src 'self' data: blob:; media-src 'self' blob:; form-action 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'",
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Cache-Control': 'public, max-age=300, must-revalidate',
    },
  },
  { baseDir: '.' }
);

console.log(report.status, report.failures, report.limitations);
```

---

## 7. Contributing & Technical Review

Critiques and pull requests are welcome—especially around:
- RFC 9651 dictionary parameter ergonomics and parser edge cases
- Dedicated Worker / Service Worker CSP inheritance auditing
- RFC 9111 intermediary/CDN cache coherency rules
- Practical runtime audit harnesses for WebRTC ICE/STUN and top-level navigation channels

Public protocol discussion takes place on the IETF HTTP Working Group list ([`0217.html`](https://lists.w3.org/Archives/Public/ietf-http-wg/2026OctDec/0217.html)) and via GitHub Issues in this repository.

## License

MIT License — see [`LICENSE`](./LICENSE).
