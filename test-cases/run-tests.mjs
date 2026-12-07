import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateResponse, EMPTY_SHA256_B64 } from '../validator/validate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    console.log(`  PASS  ${name}`);
    passed++;
  } catch (err) {
    console.error(`  FAIL  ${name} -> ${err.message}`);
    process.exitCode = 1;
  }
}

console.log('Running Client-Only-Processing Validator Test Suite...\n');

await test('1. Real sample-inspector.wasm instantiates and executes in WebAssembly', async () => {
  const wasmBytes = fs.readFileSync(path.join(rootDir, 'examples', 'sample-inspector.wasm'));
  const { instance } = await WebAssembly.instantiate(wasmBytes);
  assert.equal(instance.exports.is_pdf_magic(0x25504446), 1, '%PDF magic must return 1');
  assert.equal(instance.exports.is_pdf_magic(0x89504E47), 0, 'PNG magic must return 0');
});

await test('2. Compliant strict response + real WASM SHA-256 digest passes POLICY_VERIFIED', () => {
  const data = JSON.parse(fs.readFileSync(path.join(rootDir, 'examples', 'valid-strict-response.json'), 'utf8'));
  const res = validateResponse(data, { baseDir: rootDir });
  assert.equal(res.status, 'POLICY_VERIFIED', JSON.stringify(res.failures));
  assert.equal(res.failures.length, 0);
  assert.ok(res.limitations.length >= 3, 'Must explicitly report verification boundaries');
});

await test('3. Permissive CSP (connect-src * / img-src *) is rejected as UNVERIFIED', () => {
  const data = JSON.parse(fs.readFileSync(path.join(rootDir, 'examples', 'fail-permissive-csp.json'), 'utf8'));
  const res = validateResponse(data, { baseDir: rootDir });
  assert.equal(res.status, 'UNVERIFIED');
  assert.ok(res.failures.some((f) => f.includes("connect-src 'none'")));
  assert.ok(res.failures.some((f) => f.includes("form-action 'none'")));
});

await test('4. Empty-input SHA-256 placeholder (47DEQpj...) is explicitly rejected', () => {
  const data = JSON.parse(fs.readFileSync(path.join(rootDir, 'examples', 'fail-empty-sha256-manifest.json'), 'utf8'));
  const res = validateResponse(data, { baseDir: rootDir });
  assert.equal(res.status, 'UNVERIFIED');
  assert.ok(res.failures.some((f) => f.includes(EMPTY_SHA256_B64)));
});

await test('5. Cleartext HTTP transport is rejected', () => {
  const data = JSON.parse(fs.readFileSync(path.join(rootDir, 'examples', 'valid-strict-response.json'), 'utf8'));
  data.url = 'http://utilvo.com/pdf-tools/';
  const res = validateResponse(data, { baseDir: rootDir });
  assert.equal(res.status, 'UNVERIFIED');
  assert.ok(res.failures.some((f) => f.includes('Insecure transport')));
});

await test('6. Tampered WASM digest (CDN version drift / equivocation) is caught', () => {
  const data = JSON.parse(fs.readFileSync(path.join(rootDir, 'examples', 'valid-strict-response.json'), 'utf8'));
  data.manifest.routes[0].artifacts[0].digest = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
  const res = validateResponse(data, { baseDir: rootDir });
  assert.equal(res.status, 'UNVERIFIED');
  assert.ok(res.failures.some((f) => f.includes('Digest mismatch')));
});

await test('7. Simulated exfiltration probes distinguish CSP-blocked vs. leaking vs. unenforced channels', () => {
  const data = JSON.parse(fs.readFileSync(path.join(rootDir, 'examples', 'fail-img-and-webrtc-exfil.json'), 'utf8'));
  const res = validateResponse(data, { baseDir: rootDir });
  assert.equal(res.status, 'UNVERIFIED');
  const byCh = Object.fromEntries(res.probeResults.map((p) => [p.channel, p.status]));
  assert.equal(byCh['fetch'], 'BLOCKED_BY_CSP');
  assert.equal(byCh['sendBeacon'], 'BLOCKED_BY_CSP');
  assert.equal(byCh['form-action'], 'BLOCKED_BY_CSP');
  assert.equal(byCh['img-src'], 'LEAK_POSSIBLE');
  assert.equal(byCh['webrtc-stun'], 'UNENFORCED_BY_CSP_ALONE');
  assert.equal(byCh['top-level-navigation'], 'UNENFORCED_BY_CSP_ALONE');
});

await test('8. isolated=?1 without COOP/COEP headers fails validation', () => {
  const data = JSON.parse(fs.readFileSync(path.join(rootDir, 'examples', 'valid-strict-response.json'), 'utf8'));
  delete data.headers['cross-origin-embedder-policy'];
  const res = validateResponse(data, { baseDir: rootDir });
  assert.equal(res.status, 'UNVERIFIED');
  assert.ok(res.failures.some((f) => f.includes('COOP')));
});

console.log(`\nAll ${passed} / 8 tests completed.`);
