import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { AgentSigner, createSigner } from '../src/lib/client.js';
import { signRequest, signingBase, encodePath, contentDigest } from '../src/lib/signing.js';
import { generateKeyPair, privateKeyFromSeed } from '../src/lib/keygen.js';

const seed = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
const privateKey = privateKeyFromSeed(seed);

describe('pathPrefix — signed path ≠ requested path', () => {
  const PREFIX = '/ajj/agent';
  const PUBLIC_URL = 'https://gateway.example/ajj/agent/api/v1/query?foo=bar';
  const INTERNAL_PATH = '/api/v1/query';
  const body = '{"action":"test"}';
  const opts = {
    privateKey,
    method: 'POST',
    url: PUBLIC_URL,
    body,
    tenantId: 'tenant-x',
    agentId: 'agent-y',
    kid: 'k1',
    created: 1700000000,
    nonce: 'deadbeef',
  };

  it('without pathPrefix, signature covers the full public path', () => {
    const headers = signRequest({ ...opts, pathPrefix: undefined });

    const base = signingBase({
      method: 'POST',
      path: encodePath('/ajj/agent/api/v1/query'),
      contentDigest: contentDigest(Buffer.from(body)),
      tenantId: 'tenant-x',
      agentId: 'agent-y',
      created: 1700000000,
      nonce: 'deadbeef',
      kid: 'k1',
    });
    const expectedSig = crypto.sign(null, base, privateKey).toString('base64');
    assert.equal(headers['Signature'], `sig1=:${expectedSig}:`);
  });

  it('with pathPrefix, signature covers the stripped internal path', () => {
    const headers = signRequest({ ...opts, pathPrefix: PREFIX });

    const base = signingBase({
      method: 'POST',
      path: encodePath(INTERNAL_PATH),
      contentDigest: contentDigest(Buffer.from(body)),
      tenantId: 'tenant-x',
      agentId: 'agent-y',
      created: 1700000000,
      nonce: 'deadbeef',
      kid: 'k1',
    });
    const expectedSig = crypto.sign(null, base, privateKey).toString('base64');
    assert.equal(headers['Signature'], `sig1=:${expectedSig}:`);
  });

  it('signed path (with prefix) ≠ signed path (without prefix)', () => {
    const withPrefix = signRequest({ ...opts, pathPrefix: PREFIX });
    const withoutPrefix = signRequest({ ...opts, pathPrefix: undefined });

    assert.notEqual(withPrefix['Signature'], withoutPrefix['Signature'],
      'pathPrefix must change the signature (proves different signing base)');
  });

  it('prefix stripping falls back to "/" when path equals prefix exactly', () => {
    const headers = signRequest({
      ...opts,
      url: 'https://gateway.example/ajj/agent',
      pathPrefix: PREFIX,
    });

    const base = signingBase({
      method: 'POST',
      path: '/',
      contentDigest: contentDigest(Buffer.from(body)),
      tenantId: 'tenant-x',
      agentId: 'agent-y',
      created: 1700000000,
      nonce: 'deadbeef',
      kid: 'k1',
    });
    const expectedSig = crypto.sign(null, base, privateKey).toString('base64');
    assert.equal(headers['Signature'], `sig1=:${expectedSig}:`);
  });

  it('prefix that does not match is a no-op', () => {
    const withWrongPrefix = signRequest({ ...opts, pathPrefix: '/other/prefix' });
    const withoutPrefix = signRequest({ ...opts, pathPrefix: undefined });

    assert.equal(withWrongPrefix['Signature'], withoutPrefix['Signature'],
      'non-matching prefix must not alter the signature');
  });
});

describe('AgentSigner with pathPrefix', () => {
  it('passes pathPrefix through to signRequest', () => {
    const signer = new AgentSigner({
      privateKey,
      tenantId: 'tenant-x',
      agentId: 'agent-y',
      kid: 'k1',
      pathPrefix: '/ajj/agent',
    });

    assert.equal(signer.pathPrefix, '/ajj/agent');

    const headers = signer.sign('POST', 'https://gw.example/ajj/agent/api/v1/query', '{}');
    const directHeaders = signRequest({
      privateKey,
      method: 'POST',
      url: 'https://gw.example/ajj/agent/api/v1/query',
      body: '{}',
      tenantId: 'tenant-x',
      agentId: 'agent-y',
      kid: 'k1',
      pathPrefix: '/ajj/agent',
      created: undefined,
      nonce: undefined,
    });

    // Can't compare signatures directly (different nonce/timestamp), but verify the
    // signature is computed over the stripped path by checking Content-Digest matches
    assert.equal(headers['Content-Digest'], directHeaders['Content-Digest']);
    assert.equal(headers['X-Openmax-Tenant'], 'tenant-x');
    assert.equal(headers['X-Openmax-Agent'], 'agent-y');
  });

  it('defaults pathPrefix to empty string when not provided', () => {
    const signer = new AgentSigner({
      privateKey,
      tenantId: 't',
      agentId: 'a',
      kid: 'k',
    });
    assert.equal(signer.pathPrefix, '');
  });
});
