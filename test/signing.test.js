import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { signingBase, signingBaseDigest, contentDigest, signatureParams, encodePath, signRequest, signIngestRequest, INGEST_METHOD, INGEST_PATH } from '../src/lib/signing.js';
import { privateKeyFromSeed } from '../src/lib/keygen.js';
import crypto from 'node:crypto';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = path.join(__dirname, '..', 'testdata', 'vectors.json');

function loadVectors() {
  const data = JSON.parse(fs.readFileSync(VECTORS_PATH, 'utf8'));
  const seed = Buffer.from(data.key_seed_hex, 'hex');
  const privateKey = privateKeyFromSeed(seed);
  const publicKeyRaw = Buffer.from(data.public_key, 'base64');
  const derivedPub = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).subarray(12);
  assert.deepStrictEqual(derivedPub, publicKeyRaw, 'public key derived from seed must match vectors.json public_key');
  return { privateKey, publicKeyRaw, vectors: data.vectors };
}

describe('Golden Vectors — Signing Base', () => {
  const { vectors } = loadVectors();
  for (const v of vectors) {
    it(v.id, () => {
      const base = signingBase({
        method: v.input.method,
        path: v.input.path,
        contentDigest: v.expected.content_digest,
        tenantId: v.input.tenant_id,
        agentId: v.input.agent_id,
        created: v.input.created,
        nonce: v.input.nonce,
        kid: v.input.kid,
      });
      const gotHex = base.toString('hex');
      assert.equal(gotHex, v.expected.signing_base_hex, 'signing base hex must match');
      assert.equal(base.length, v.expected.signing_base_len, 'signing base length must match');
    });
  }
});

describe('Golden Vectors — No Trailing Newline', () => {
  const { vectors } = loadVectors();
  for (const v of vectors) {
    it(v.id, () => {
      const base = signingBase({
        method: v.input.method,
        path: v.input.path,
        contentDigest: v.expected.content_digest,
        tenantId: v.input.tenant_id,
        agentId: v.input.agent_id,
        created: v.input.created,
        nonce: v.input.nonce,
        kid: v.input.kid,
      });
      const hasTrailing = base[base.length - 1] === 0x0a;
      assert.equal(hasTrailing, v.expected.trailing_newline,
        `trailing newline: got ${hasTrailing}, want ${v.expected.trailing_newline}`);
    });
  }
});

describe('Golden Vectors — Signing Base Digest', () => {
  const { vectors } = loadVectors();
  for (const v of vectors) {
    it(v.id, () => {
      const base = signingBase({
        method: v.input.method,
        path: v.input.path,
        contentDigest: v.expected.content_digest,
        tenantId: v.input.tenant_id,
        agentId: v.input.agent_id,
        created: v.input.created,
        nonce: v.input.nonce,
        kid: v.input.kid,
      });
      const got = signingBaseDigest(base);
      assert.equal(got, v.expected.signing_base_digest, 'signing base digest must match');
    });
  }
});

describe('Golden Vectors — Content Digest', () => {
  const { vectors } = loadVectors();
  for (const v of vectors) {
    it(v.id, () => {
      const got = contentDigest(Buffer.from(v.input.body));
      assert.equal(got, v.expected.content_digest, 'content digest must match');
    });
  }
});

describe('Golden Vectors — Signature', () => {
  const { privateKey, publicKeyRaw, vectors } = loadVectors();
  for (const v of vectors) {
    it(v.id, () => {
      const base = signingBase({
        method: v.input.method,
        path: v.input.path,
        contentDigest: v.expected.content_digest,
        tenantId: v.input.tenant_id,
        agentId: v.input.agent_id,
        created: v.input.created,
        nonce: v.input.nonce,
        kid: v.input.kid,
      });
      const sig = crypto.sign(null, base, privateKey);
      const gotB64 = sig.toString('base64');
      assert.equal(gotB64, v.expected.signature, 'signature must match');

      const wantSig = Buffer.from(v.expected.signature, 'base64');
      const pubKey = crypto.createPublicKey({
        key: Buffer.concat([
          Buffer.from('302a300506032b6570032100', 'hex'),
          publicKeyRaw,
        ]),
        format: 'der',
        type: 'spki',
      });
      const valid = crypto.verify(null, base, pubKey, wantSig);
      assert.ok(valid, 'expected signature must verify against public key');
    });
  }
});

describe('Golden Vectors — RequestURL to Path', () => {
  const { vectors } = loadVectors();
  for (const v of vectors) {
    if (!v.input.request_url) continue;
    it(v.id, () => {
      const parsed = new URL(v.input.request_url);
      const got = encodePath(parsed.pathname);
      assert.equal(got, v.input.path,
        `encodePath(pathname) must match vector path\n  request_url: ${v.input.request_url}\n  got: ${got}\n  want: ${v.input.path}`);
    });
  }
});

describe('Golden Vectors — Standard Base64 (not URL-safe)', () => {
  const { vectors } = loadVectors();
  const stdB64Vec = vectors.find(v => v.id === 'std_base64');
  if (stdB64Vec) {
    it('std_base64', () => {
      const body = Buffer.from(stdB64Vec.input.body);
      const hash = crypto.createHash('sha256').update(body).digest();
      const stdB64 = hash.toString('base64');
      const urlB64 = hash.toString('base64url');
      if (stdB64 === urlB64) {
        return; // this body's digest is identical in both encodings
      }
      const got = contentDigest(body);
      const want = `sha-256=:${stdB64}:`;
      assert.equal(got, want, 'content digest must use standard base64');
    });
  }
});

describe('Golden Vectors — End-to-End (request_url → signRequest → signature)', () => {
  const { privateKey, vectors } = loadVectors();
  for (const v of vectors) {
    if (!v.input.request_url) continue;
    it(v.id, () => {
      const headers = signRequest({
        privateKey,
        method: v.input.method,
        url: v.input.request_url,
        body: v.input.body,
        tenantId: v.input.tenant_id,
        agentId: v.input.agent_id,
        kid: v.input.kid,
        created: v.input.created,
        nonce: v.input.nonce,
      });

      assert.equal(
        headers['Content-Digest'], v.expected.content_digest,
        'Content-Digest header must match'
      );
      assert.equal(
        headers['Signature'],
        `sig1=:${v.expected.signature}:`,
        'Signature header must match (proves signing base bytes are correct through the real entry point)'
      );
      assert.equal(headers['X-Openmax-Tenant'], v.input.tenant_id);
      assert.equal(headers['X-Openmax-Agent'], v.input.agent_id);
    });
  }
});

describe('Golden Vectors — Ingest (signIngestRequest → signature)', () => {
  const { privateKey, vectors } = loadVectors();
  const ingestVectors = vectors.filter(v => v.id.startsWith('ingest_'));
  assert.ok(ingestVectors.length >= 2, `precondition: need at least 2 ingest vectors, got ${ingestVectors.length}`);

  for (const v of ingestVectors) {
    it(v.id, () => {
      assert.equal(v.input.method, INGEST_METHOD, 'precondition: ingest vector method must be POST');
      assert.equal(v.input.path, INGEST_PATH, 'precondition: ingest vector path must be /api/v1/do/ingest');

      const { headers, signingBaseDigest: sbd } = signIngestRequest({
        privateKey,
        body: v.input.body,
        tenantId: v.input.tenant_id,
        agentId: v.input.agent_id,
        kid: v.input.kid,
        created: v.input.created,
        nonce: v.input.nonce,
      });

      assert.equal(headers['Content-Digest'], v.expected.content_digest, 'Content-Digest must match');
      assert.equal(headers['Signature'], `sig1=:${v.expected.signature}:`, 'Signature must match');
      assert.equal(sbd, v.expected.signing_base_digest, 'signing base digest must match');
      assert.equal(headers['X-Openmax-Agent'], v.input.agent_id);
    });
  }

  it('returned and submitted produce different signatures (cross-operation replay protection)', () => {
    const returned = ingestVectors.find(v => v.id === 'ingest_mark_returned');
    const submitted = ingestVectors.find(v => v.id === 'ingest_mark_submitted');
    assert.ok(returned, 'precondition: ingest_mark_returned vector must exist');
    assert.ok(submitted, 'precondition: ingest_mark_submitted vector must exist');
    assert.notEqual(returned.expected.signature, submitted.expected.signature,
      'same path + same nonce but different body must produce different signatures');
    assert.notEqual(returned.expected.content_digest, submitted.expected.content_digest,
      'different bodies must produce different content-digests');
  });
});
