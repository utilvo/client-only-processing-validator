# Changelog

## 0.2.0 (`draft-ayoub-http-client-only-processing-01` — 2026-12-07)
- **Fixed placeholder SHA-256 digest:** Replaced the empty-input hash (`47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`) from `-00` with a real executable 52-byte WebAssembly test module (`examples/sample-inspector.wasm`, SHA-256: `ZfTIsFUZdMbBtQAxcD2H4e8RJn6qNahe06TEB4CBAuI=`) and added an explicit rejection rule in both `manifest.schema.json` and `validator/validate.mjs`.
- **Clarified attestation vs. proof:** Explicitly stated throughout the specification and validator output that `Client-Only-Processing` is an auditable self-declaration, never standalone proof of zero upload, and that the document is an Individual Internet-Draft (not an IETF standard).
- **Expanded exfiltration threat model:** Added explicit coverage and probe tests for `<img src>`, CSS `url()`, media loads, `<form action>`, top-level navigations, WebRTC STUN/ICE, DNS prefetch, and browser extensions.
- **Documented CSP capabilities vs. limitations:** Added dedicated Section 4.1 distinguishing CSP-enforced channels from channels requiring runtime verification.
- **Specified CDN & HTTP caching semantics (RFC 9111):** Added Section 3.3 covering per-response scoping, header preservation, content-addressed asset URLs, and manifest `ETag` drift prevention.
- **Added runnable reference implementation:** Created `validator/validate.mjs`, `examples/`, and automated 8-test suite (`test-cases/run-tests.mjs`).

## 0.1.0 (`draft-ayoub-http-client-only-processing-00` — 2026-11-29)
- Initial Individual Internet-Draft published on IETF Datatracker (`draft-ayoub-http-client-only-processing-00`).
