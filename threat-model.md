# Threat Model & Verification Boundaries (`Client-Only-Processing`)

> **Important Status Notice:** `draft-ayoub-http-client-only-processing` is an **Individual Active Internet-Draft**, not an IETF consensus standard or endorsement. A `Client-Only-Processing` HTTP response header is a falsifiable declaration emitted by an origin server; by itself, it never proves that user files stay on-device.

## 1. Exfiltration Channel Matrix

| Channel | Examples | Enforced by Strict CSP? | Residual Risk / Required Audit Control |
| :--- | :--- | :---: | :--- |
| **Programmatic HTTP / Streams** | `fetch()`, `XMLHttpRequest`, `sendBeacon()`, `WebSocket`, `EventSource` | **Yes** (`connect-src 'none'`) | Must verify effective CSP on the exact delivered document. |
| **HTML Form Submission** | `<form action="https://...">` | **Yes** (`form-action 'none'`) | `default-src` does **not** fall back to `form-action`; must be declared explicitly. |
| **Subresource & Media URLs** | `<img src>`, CSS `url()`, `<video>`, `<audio>`, `<iframe src>` | **Yes** (`img-src 'self' data: blob:`, `media-src 'self' blob:`, `frame-src 'none'`) | Leaving `img-src *` or `https:` allows query-string data exfiltration even when `connect-src 'none'` is set. |
| **Top-Level Navigation** | `window.location = ...`, `window.open()`, `<a ping>` | **No** (not universally enforced) | Requires runtime navigation/network auditing; `navigate-to` lacks universal browser support. |
| **WebRTC ICE / STUN / TURN** | `new RTCPeerConnection({ iceServers: [...] })` | **Partial / Engine-Dependent** | Can leak payload chunks via STUN hostnames/UDP packets; requires runtime API/network monitoring. |
| **DNS Prefetch & Timing** | `<link rel="dns-prefetch">`, `preconnect`, cache timing | **No** | Out of scope for pure HTTP header validation; requires network-layer packet capture or browser instrumentation. |
| **CDN / Cache Version Drift** | Cached HTML paired with updated manifest or swapped bundle | **No** | Mitigated via content-addressed immutable asset URLs + `ETag` + cryptographic SHA-256 verification. |
| **Privileged Browser Extensions** | Extensions with host permissions reading DOM / files | **No** | Explicitly outside origin security boundary. |

## 2. What `Client-Only-Processing Validator` Verifies vs. Does Not Verify
- **Verifies deterministically:** HTTPS transport, RFC 9651 header syntax, CSP directive consistency (`connect-src`, `form-action`, `img-src`, `media-src`, `frame-src`, `object-src`), COOP/COEP cross-origin isolation, manifest schema compliance, rejection of empty-input SHA-256 placeholders (`47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`), and cryptographic SHA-256 matching against real runtime binaries.
- **Does NOT claim to guarantee:** Absence of top-level navigation leaks, WebRTC STUN/ICE leaks, origin equivocation across different client IPs, or exfiltration by installed browser extensions.
