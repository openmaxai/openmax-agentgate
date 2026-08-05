import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  generateKeyPair,
  exportPublicKeyBase64,
  publicKeyFingerprint,
  savePrivateKey,
  loadPrivateKey,
  privateKeyFromSeed,
  defaultKeyPath,
} from '../src/lib/keygen.js';

let tmpDir;
afterEach(() => {
  if (tmpDir && fs.existsSync(tmpDir)) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  tmpDir = undefined;
});

function makeTmpDir() {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentgate-test-'));
  return tmpDir;
}

describe('generateKeyPair', () => {
  it('returns an Ed25519 key pair', () => {
    const { publicKey, privateKey } = generateKeyPair();
    assert.equal(publicKey.type, 'public');
    assert.equal(privateKey.type, 'private');
    assert.equal(publicKey.asymmetricKeyType, 'ed25519');
    assert.equal(privateKey.asymmetricKeyType, 'ed25519');
  });
});

describe('exportPublicKeyBase64', () => {
  it('returns base64 of the 32-byte raw key (SPKI prefix stripped)', () => {
    const { publicKey } = generateKeyPair();
    const b64 = exportPublicKeyBase64(publicKey);
    const raw = Buffer.from(b64, 'base64');
    assert.equal(raw.length, 32, 'raw public key must be 32 bytes');
  });

  it('round-trips: decoded base64 is exactly 32 bytes', () => {
    const { publicKey } = generateKeyPair();
    const b64 = exportPublicKeyBase64(publicKey);
    assert.ok(/^[A-Za-z0-9+/]+=*$/.test(b64), 'must be valid base64');
    const decoded = Buffer.from(b64, 'base64');
    assert.equal(decoded.length, 32);
  });
});

describe('publicKeyFingerprint', () => {
  it('returns sha256 hex of the raw key, 64 chars', () => {
    const { publicKey } = generateKeyPair();
    const fp = publicKeyFingerprint(publicKey);
    assert.equal(fp.length, 64, 'fingerprint must be 64 hex chars');
    assert.ok(/^[0-9a-f]{64}$/.test(fp), 'must be lowercase hex');
  });

  it('matches manual sha256 of the raw key', () => {
    const { publicKey } = generateKeyPair();
    const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(12);
    const expected = crypto.createHash('sha256').update(raw).digest('hex');
    assert.equal(publicKeyFingerprint(publicKey), expected);
  });
});

describe('savePrivateKey + loadPrivateKey round-trip', () => {
  it('saves and loads a key that produces the same signature', () => {
    const dir = makeTmpDir();
    const keyPath = path.join(dir, 'test.pem');
    const { publicKey, privateKey } = generateKeyPair();

    savePrivateKey(privateKey, keyPath);
    const loaded = loadPrivateKey(keyPath);

    const data = Buffer.from('test data');
    const sig1 = crypto.sign(null, data, privateKey);
    const sig2 = crypto.sign(null, data, loaded);
    assert.deepStrictEqual(sig1, sig2, 'signatures must match after round-trip');
  });

  it('saves with 0600 permissions', () => {
    if (process.platform === 'win32') return;
    const dir = makeTmpDir();
    const keyPath = path.join(dir, 'perm.pem');
    const { privateKey } = generateKeyPair();

    savePrivateKey(privateKey, keyPath);
    const stat = fs.statSync(keyPath);
    const perm = stat.mode & 0o777;
    assert.equal(perm, 0o600, `permissions must be 0600, got ${perm.toString(8)}`);
  });
});

describe('loadPrivateKey permission check', () => {
  it('rejects permissions broader than 0600', () => {
    if (process.platform === 'win32') return;
    const dir = makeTmpDir();
    const keyPath = path.join(dir, 'broad.pem');
    const { privateKey } = generateKeyPair();

    savePrivateKey(privateKey, keyPath);
    fs.chmodSync(keyPath, 0o644);

    assert.throws(() => loadPrivateKey(keyPath), /permissions too broad/);
  });
});

describe('privateKeyFromSeed', () => {
  it('matches the golden vector seed from testdata', () => {
    const seed = Buffer.from('4242424242424242424242424242424242424242424242424242424242424242', 'hex');
    const key = privateKeyFromSeed(seed);
    assert.equal(key.asymmetricKeyType, 'ed25519');

    const pubRaw = crypto.createPublicKey(key).export({ type: 'spki', format: 'der' }).subarray(12);
    const expectedPub = Buffer.from('IVL40Zt5HSRFMkLhXy6rbLfP+ntqXtMAl5YOBpiB2xI=', 'base64');
    assert.deepStrictEqual(pubRaw, expectedPub, 'public key derived from golden vector seed must match');
  });

  it('is deterministic — same seed always produces the same key', () => {
    const seed = Buffer.alloc(32, 0x01);
    const key1 = privateKeyFromSeed(seed);
    const key2 = privateKeyFromSeed(seed);
    const pub1 = crypto.createPublicKey(key1).export({ type: 'spki', format: 'der' });
    const pub2 = crypto.createPublicKey(key2).export({ type: 'spki', format: 'der' });
    assert.deepStrictEqual(pub1, pub2);
  });

  it('rejects seeds that are not 32 bytes', () => {
    assert.throws(() => privateKeyFromSeed(Buffer.alloc(16)), /32 bytes/);
    assert.throws(() => privateKeyFromSeed(Buffer.alloc(64)), /32 bytes/);
  });
});

describe('defaultKeyPath', () => {
  it('sanitizes path separators in kid', () => {
    const p = defaultKeyPath('my/key../../etc');
    const basename = path.basename(p);
    assert.ok(!basename.includes('/'), 'must not contain /');
    assert.ok(basename.endsWith('.pem'), 'must end with .pem');
  });

  it('preserves safe characters', () => {
    const p = defaultKeyPath('agent-2026a.prod');
    const basename = path.basename(p);
    assert.equal(basename, 'agent-2026a.prod.pem');
  });
});
