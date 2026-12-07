import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const EMPTY_SHA256_B64 = '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';

export function parseStructuredDictionary(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { ok: false, error: 'Missing or empty Client-Only-Processing header' };
  }
  const out = {};
  const parts = raw.split(',').map((s) => s.trim()).filter(Boolean);
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq === -1) {
      if (!/^[a-z*][a-z0-9_\-.*]*$/.test(part)) {
        return { ok: false, error: `Invalid RFC 9651 key: ${part}` };
      }
      out[part] = true;
      continue;
    }
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (!/^[a-z*][a-z0-9_\-.*]*$/.test(key)) {
      return { ok: false, error: `Invalid RFC 9651 key: ${key}` };
    }
    if (val === '?1') out[key] = true;
    else if (val === '?0') out[key] = false;
    else if (val.startsWith('"') && val.endsWith('"')) out[key] = val.slice(1, -1);
    else if (/^-?\d+$/.test(val)) out[key] = Number(val);
    else if (/^[A-Za-z*][A-Za-z0-9:!#$%&'*+\-.^_`|~\/]*$/.test(val)) out[key] = val;
    else return { ok: false, error: `Malformed RFC 9651 value for ${key}: ${val}` };
  }
  return { ok: true, dict: out };
}

export function parseCsp(cspRaw) {
  const map = {};
  if (!cspRaw || typeof cspRaw !== 'string') return map;
  for (const chunk of cspRaw.split(';')) {
    const trimmed = chunk.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const dir = tokens[0].toLowerCase();
    if (!(dir in map)) {
      map[dir] = tokens.slice(1);
    }
  }
  return map;
}

function effectiveSources(csp, directive) {
  return csp[directive] || csp['default-src'] || null;
}

function hasWildcardOrExternalHost(sources) {
  if (!sources || sources.length === 0) return true;
  return sources.some((s) => {
    const low = s.toLowerCase();
    if (low === '*' || low === 'https:' || low === 'http:' || low === 'ws:' || low === 'wss:') return true;
    if (/^https?:\/\//i.test(low)) return true;
    return false;
  });
}

export function evaluateExfiltrationProbes(csp, probes = []) {
  return probes.map((probe) => {
    const ch = probe.channel;
    if (ch === 'fetch' || ch === 'xhr' || ch === 'sendBeacon' || ch === 'websocket') {
      const src = effectiveSources(csp, 'connect-src');
      const blocked = Array.isArray(src) && src.length === 1 && src[0].toLowerCase() === "'none'";
      return { ...probe, status: blocked ? 'BLOCKED_BY_CSP' : 'LEAK_POSSIBLE', note: blocked ? "Blocked by connect-src 'none'" : 'connect-src permits outbound request' };
    }
    if (ch === 'img-src' || ch === 'css-url') {
      const dir = ch === 'img-src' ? 'img-src' : 'style-src';
      const src = effectiveSources(csp, dir);
      const blocked = Array.isArray(src) && !hasWildcardOrExternalHost(src);
      return { ...probe, status: blocked ? 'BLOCKED_BY_CSP' : 'LEAK_POSSIBLE', note: blocked ? `External hosts blocked by ${dir}` : `${dir} permits external URL query exfiltration` };
    }
    if (ch === 'media-src') {
      const src = effectiveSources(csp, 'media-src');
      const blocked = Array.isArray(src) && !hasWildcardOrExternalHost(src);
      return { ...probe, status: blocked ? 'BLOCKED_BY_CSP' : 'LEAK_POSSIBLE', note: blocked ? 'External media hosts blocked' : 'media-src permits external hosts' };
    }
    if (ch === 'form-action') {
      const src = csp['form-action'] || null;
      const blocked = Array.isArray(src) && src.length === 1 && src[0].toLowerCase() === "'none'";
      return { ...probe, status: blocked ? 'BLOCKED_BY_CSP' : 'LEAK_POSSIBLE', note: blocked ? "Blocked by form-action 'none'" : "Missing form-action 'none' (note: default-src does not fall back for form-action)" };
    }
    if (ch === 'webrtc-stun' || ch === 'top-level-navigation' || ch === 'dns-prefetch') {
      return {
        ...probe,
        status: 'UNENFORCED_BY_CSP_ALONE',
        note: 'Cannot be guaranteed solely by standard CSP headers; requires runtime API/network telemetry or browser-level enforcement.'
      };
    }
    return { ...probe, status: 'UNKNOWN_CHANNEL', note: 'Requires manual security review' };
  });
}

export function validateResponse(input, options = {}) {
  const failures = [];
  const warnings = [];
  const checks = [];
  const baseDir = options.baseDir || process.cwd();

  const headers = {};
  for (const [k, v] of Object.entries(input.headers || {})) {
    headers[k.toLowerCase()] = v;
  }

  // 1. Transport check (HTTPS or localhost)
  const urlStr = input.url || '';
  let parsedUrl = null;
  try {
    parsedUrl = new URL(urlStr);
  } catch {
    failures.push('Invalid or missing response URL');
  }
  if (parsedUrl) {
    const isSecure = parsedUrl.protocol === 'https:' || parsedUrl.hostname === 'localhost' || parsedUrl.hostname === '127.0.0.1';
    if (!isSecure) failures.push(`Insecure transport (${parsedUrl.protocol}): Client-Only-Processing MUST be delivered over HTTPS`);
    else checks.push('Transport authenticated (HTTPS / loopback)');
  }

  // 2. Parse Client-Only-Processing header
  const parsedHeader = parseStructuredDictionary(headers['client-only-processing']);
  if (!parsedHeader.ok) {
    failures.push(parsedHeader.error);
  } else {
    const d = parsedHeader.dict;
    if (d.mode !== 'strict' && d.mode !== 'static-fetch') {
      failures.push(`Invalid or missing required "mode" token (got: ${String(d.mode)})`);
    } else {
      checks.push(`RFC 9651 header parsed (mode=${d.mode}, egress=${d.egress || (d.mode === 'strict' ? 'none' : 'same-origin-static')})`);
    }

    // 3. CSP validation
    const csp = parseCsp(headers['content-security-policy']);
    if (Object.keys(csp).length === 0) {
      failures.push('Missing Content-Security-Policy header (Client-Only-Processing header alone proves nothing)');
    } else if (d.mode === 'strict') {
      const conn = effectiveSources(csp, 'connect-src');
      if (!conn || conn.length !== 1 || conn[0].toLowerCase() !== "'none'") {
        failures.push("mode=strict requires Content-Security-Policy connect-src 'none'");
      } else {
        checks.push("CSP enforces connect-src 'none'");
      }
      const formAct = csp['form-action'];
      if (!formAct || formAct.length !== 1 || formAct[0].toLowerCase() !== "'none'") {
        failures.push("mode=strict requires explicit form-action 'none' (default-src does not cover form-action)");
      } else {
        checks.push("CSP enforces form-action 'none'");
      }
      for (const dir of ['img-src', 'media-src', 'frame-src', 'object-src']) {
        const src = effectiveSources(csp, dir);
        if (hasWildcardOrExternalHost(src)) {
          failures.push(`mode=strict requires ${dir} without wildcard or external hosts (found: ${src ? src.join(' ') : 'unset'})`);
        } else {
          checks.push(`CSP restricts ${dir} (${src.join(' ')})`);
        }
      }
    }

    // 4. Cross-Origin Isolation check
    if (d.isolated === true) {
      const coop = (headers['cross-origin-opener-policy'] || '').toLowerCase();
      const coep = (headers['cross-origin-embedder-policy'] || '').toLowerCase();
      if (coop !== 'same-origin' || (coep !== 'require-corp' && coep !== 'credentialless')) {
        failures.push('isolated=?1 requires COOP: same-origin and COEP: require-corp (or credentialless)');
      } else {
        checks.push('Cross-origin isolation verified (COOP + COEP)');
      }
    }

    // 5. Manifest & cryptographic artifact verification
    if (d.manifest && !String(d.manifest).startsWith('/.well-known/')) {
      failures.push('manifest path MUST begin with "/.well-known/" per RFC 8615');
    }
    if (input.manifest) {
      const m = input.manifest;
      if (m.version !== 1 || !Array.isArray(m.routes) || m.routes.length === 0) {
        failures.push('Manifest invalid: requires version=1 and non-empty routes[]');
      } else {
        for (const route of m.routes) {
          for (const art of route.artifacts || []) {
            if (art.digest === EMPTY_SHA256_B64) {
              failures.push(`Manifest artifact ${art.url} uses the empty-input SHA-256 placeholder (${EMPTY_SHA256_B64})`);
            } else if (!art.bytes || art.bytes < 8) {
              failures.push(`Manifest artifact ${art.url} declares invalid byte length (${art.bytes})`);
            } else if (input.localArtifacts && input.localArtifacts[art.url]) {
              const absPath = path.resolve(baseDir, input.localArtifacts[art.url]);
              const bytes = fs.readFileSync(absPath);
              const actual = crypto.createHash('sha256').update(bytes).digest('base64');
              if (actual !== art.digest) {
                failures.push(`Digest mismatch for ${art.url}: manifest=${art.digest} vs actual=${actual}`);
              } else if (bytes.length !== art.bytes) {
                failures.push(`Byte-length mismatch for ${art.url}: manifest=${art.bytes} vs actual=${bytes.length}`);
              } else {
                checks.push(`Cryptographic SHA-256 verified against real binary: ${art.url} (${bytes.length} bytes)`);
              }
            } else {
              checks.push(`Manifest syntax valid for ${art.url} (runtime binary fetch still required to confirm bytes)`);
            }
          }
        }
      }
    }

    // 6. Caching advisory
    if (!headers['cache-control']) {
      warnings.push('No Cache-Control header present; ensure CDN/proxies cannot serve mismatched HTML and manifest versions.');
    }

    // 7. Simulated exfiltration probes
    const probeResults = evaluateExfiltrationProbes(csp, input.simulatedProbes || []);
    const probeLeaks = probeResults.filter((p) => p.status === 'LEAK_POSSIBLE');
    if (probeLeaks.length > 0) {
      failures.push(`Simulated exfiltration succeeded on ${probeLeaks.length} CSP-controllable channel(s): ${probeLeaks.map((p) => p.channel).join(', ')}`);
    }

    // Always report honest verification limits!
    const limitations = [
      'A response header is an origin self-declaration, never standalone proof of zero upload.',
      'CSP alone does not guarantee blocking of top-level navigations, WebRTC ICE/STUN hostnames in all engines, DNS prefetch timing channels, or privileged browser extensions.',
      'Independent runtime network inspection (DevTools / proxy / extension) remains required for high-assurance auditing.'
    ];

    return {
      status: failures.length === 0 ? 'POLICY_VERIFIED' : 'UNVERIFIED',
      checks,
      failures,
      warnings,
      probeResults,
      limitations
    };
  }

  return { status: 'UNVERIFIED', checks, failures, warnings, probeResults: [], limitations: [] };
}

// CLI entry point
const __filename = fileURLToPath(import.meta.url);
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename)) {
  const target = process.argv[2];
  if (!target) {
    console.error('Usage: node validator/validate.mjs <example-response.json>');
    process.exit(2);
  }
  const raw = JSON.parse(fs.readFileSync(target, 'utf8'));
  const result = validateResponse(raw, { baseDir: process.cwd() });
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.status === 'POLICY_VERIFIED' ? 0 : 1);
}
