import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { KEYS_DIR } from './config.js';

/**
 * Generate a new Ed25519 key pair.
 *
 * The private key never leaves the agent runtime, never gets uploaded,
 * and never appears in logs or audit trails.
 *
 * @returns {{ publicKey: crypto.KeyObject, privateKey: crypto.KeyObject }}
 */
export function generateKeyPair() {
  return crypto.generateKeyPairSync('ed25519');
}

/**
 * Export the public key as base64 (for registration with the control plane).
 *
 * @param {crypto.KeyObject} publicKey
 * @returns {string} base64-encoded raw public key (32 bytes)
 */
export function exportPublicKeyBase64(publicKey) {
  const raw = publicKey.export({ type: 'spki', format: 'der' });
  // Ed25519 SPKI DER = 44 bytes: 12-byte prefix (302a300506032b6570032100) + 32-byte raw key.
  return raw.subarray(12).toString('base64');
}

/**
 * Compute the SHA-256 fingerprint of the public key (for out-of-band verification).
 *
 * @param {crypto.KeyObject} publicKey
 * @returns {string} hex-encoded SHA-256 fingerprint
 */
export function publicKeyFingerprint(publicKey) {
  // subarray(12): strip the SPKI DER prefix (302a300506032b6570032100) → 32-byte raw key.
  const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(12);
  return crypto.createHash('sha256').update(raw).digest('hex');
}

/**
 * Save a private key to disk in PKCS8 PEM format with 0600 permissions.
 *
 * @param {crypto.KeyObject} privateKey
 * @param {string} filePath
 */
export function savePrivateKey(privateKey, filePath) {
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, pem, { mode: 0o600 });
}

/**
 * Load a private key from a PKCS8 PEM file, validating permissions.
 *
 * @param {string} filePath
 * @returns {crypto.KeyObject}
 * @throws if file has permissions broader than 0600 or is not a valid Ed25519 key
 */
export function loadPrivateKey(filePath) {
  const stat = fs.statSync(filePath);
  const perm = stat.mode & 0o777;
  if (process.platform !== 'win32' && (perm & 0o077) !== 0) {
    throw new Error(`Private key ${filePath} permissions too broad (${perm.toString(8)}), must not exceed 0600`);
  }
  const pem = fs.readFileSync(filePath, 'utf8');
  const key = crypto.createPrivateKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Private key ${filePath} is not Ed25519`);
  }
  return key;
}

/**
 * Load a private key from a raw 32-byte seed (for testing with golden vectors).
 *
 * @param {Buffer} seed - 32-byte Ed25519 seed
 * @returns {crypto.KeyObject}
 */
export function privateKeyFromSeed(seed) {
  if (seed.length !== 32) {
    throw new Error(`Ed25519 seed must be 32 bytes, got ${seed.length}`);
  }
  return crypto.createPrivateKey({
    key: Buffer.concat([
      // PKCS8 DER prefix for Ed25519 private key (seed form): 16 bytes.
      Buffer.from('302e020100300506032b657004220420', 'hex'),
      seed,
    ]),
    format: 'der',
    type: 'pkcs8',
  });
}

/**
 * Default key file path within the component data directory.
 *
 * @param {string} kid - key identifier
 * @returns {string}
 */
export function defaultKeyPath(kid) {
  const safeName = kid.replace(/[^a-zA-Z0-9._-]/g, '_');
  return path.join(KEYS_DIR, `${safeName}.pem`);
}
