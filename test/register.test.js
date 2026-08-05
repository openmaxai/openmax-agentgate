import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPair, exportPublicKeyBase64, publicKeyFingerprint } from '../src/lib/keygen.js';
import { registerKey, revokeKey, listKeys, AdminPlaneError, REGISTER_ALG } from '../src/lib/register.js';

function mockFetch(status, body, headers = {}) {
  return async (url, opts) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers(headers),
    json: async () => body,
    text: async () => JSON.stringify(body),
  });
}

function capturingFetch(status, body) {
  const captured = {};
  const fn = async (url, opts) => {
    captured.url = url;
    captured.method = opts?.method || 'GET';
    captured.headers = opts?.headers;
    captured.body = opts?.body ? JSON.parse(opts.body) : undefined;
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
  return { fetch: fn, captured };
}

const { publicKey } = generateKeyPair();

describe('registerKey', () => {
  it('sends POST to the correct URL', async () => {
    const { fetch, captured } = capturingFetch(201, { kid: 'k1', fingerprint: 'abc', registered_at: '2026-01-01T00:00:00Z' });

    await registerKey({
      controlPlaneUrl: 'https://cp.example',
      tenantId: 'tenant-a',
      agentId: 'agent-1',
      kid: 'k1',
      publicKey,
      opsToken: 'tok',
      _fetch: fetch,
    });

    assert.equal(captured.url, 'https://cp.example/admin/v1/tenants/tenant-a/agents/agent-1/keys');
    assert.equal(captured.method, 'POST');
  });

  it('sends exactly kid, alg, pubkey_b64 in the body', async () => {
    const { fetch, captured } = capturingFetch(201, { kid: 'k1' });

    await registerKey({
      controlPlaneUrl: 'https://cp.example',
      tenantId: 't',
      agentId: 'a',
      kid: 'k1',
      publicKey,
      opsToken: 'tok',
      _fetch: fetch,
    });

    const bodyKeys = Object.keys(captured.body).sort();
    assert.deepStrictEqual(bodyKeys, ['alg', 'kid', 'pubkey_b64']);
    assert.equal(captured.body.kid, 'k1');
    assert.equal(captured.body.alg, 'Ed25519');
    assert.equal(captured.body.pubkey_b64, exportPublicKeyBase64(publicKey));
  });

  it('alg is exactly "Ed25519" (capital E)', async () => {
    const { fetch, captured } = capturingFetch(201, {});
    await registerKey({ controlPlaneUrl: 'https://cp.example', tenantId: 't', agentId: 'a', kid: 'k', publicKey, opsToken: 'tok', _fetch: fetch });
    assert.equal(captured.body.alg, 'Ed25519');
    assert.notEqual(captured.body.alg, 'ed25519');
  });

  it('sets Authorization header with ops token', async () => {
    const { fetch, captured } = capturingFetch(201, {});
    await registerKey({ controlPlaneUrl: 'https://cp.example', tenantId: 't', agentId: 'a', kid: 'k', publicKey, opsToken: 'my-token', _fetch: fetch });
    assert.equal(captured.headers['Authorization'], 'Bearer my-token');
  });

  it('URL-encodes tenant and agent with special chars', async () => {
    const { fetch, captured } = capturingFetch(201, {});
    await registerKey({ controlPlaneUrl: 'https://cp.example', tenantId: 'a/b', agentId: 'c d', kid: 'k', publicKey, opsToken: 'tok', _fetch: fetch });
    assert.ok(captured.url.includes('a%2Fb'), 'tenant must be URL-encoded');
    assert.ok(captured.url.includes('c%20d'), 'agent must be URL-encoded');
  });
});

describe('registerKey error mapping', () => {
  const cases = [
    { status: 400, code: 'INVALID_PARAM', retryable: false },
    { status: 401, code: 'AUTH_FAILED', retryable: false },
    { status: 404, code: 'QUERY_NOT_FOUND', retryable: false },
    { status: 500, code: 'INTERNAL', retryable: true },
  ];

  for (const c of cases) {
    it(`${c.status} → code=${c.code}, retryable=${c.retryable}`, async () => {
      const fetch = mockFetch(c.status, { error_code: c.code, message: 'test', request_id: 'req-1' });
      try {
        await registerKey({ controlPlaneUrl: 'https://cp.example', tenantId: 't', agentId: 'a', kid: 'k', publicKey, opsToken: 'tok', _fetch: fetch });
        assert.fail('should have thrown');
      } catch (err) {
        assert.ok(err instanceof AdminPlaneError);
        assert.equal(err.status, c.status);
        assert.equal(err.code, c.code);
        assert.equal(err.retryable, c.retryable);
        assert.equal(err.requestId, 'req-1');
      }
    });
  }

  it('only 500 is retryable', () => {
    for (const status of [400, 401, 403, 404, 409, 422]) {
      const err = new AdminPlaneError(status, 'TEST', 'msg', '');
      assert.equal(err.retryable, false, `${status} must not be retryable`);
    }
    const err500 = new AdminPlaneError(500, 'INTERNAL', 'msg', '');
    assert.equal(err500.retryable, true, '500 must be retryable');
  });
});

describe('revokeKey', () => {
  it('sends DELETE to the correct URL with kid', async () => {
    const { fetch, captured } = capturingFetch(200, { kid: 'k1', revoked: true });

    await revokeKey({
      controlPlaneUrl: 'https://cp.example',
      tenantId: 'tenant-a',
      agentId: 'agent-1',
      kid: 'k1',
      opsToken: 'tok',
      _fetch: fetch,
    });

    assert.equal(captured.url, 'https://cp.example/admin/v1/tenants/tenant-a/agents/agent-1/keys/k1');
    assert.equal(captured.method, 'DELETE');
  });
});

describe('listKeys', () => {
  it('sends GET and returns a bare array', async () => {
    const keys = [{ kid: 'k1', fingerprint: 'abc' }, { kid: 'k2', fingerprint: 'def' }];
    const { fetch, captured } = capturingFetch(200, keys);

    const result = await listKeys({
      controlPlaneUrl: 'https://cp.example',
      tenantId: 'tenant-a',
      agentId: 'agent-1',
      opsToken: 'tok',
      _fetch: fetch,
    });

    assert.equal(captured.url, 'https://cp.example/admin/v1/tenants/tenant-a/agents/agent-1/keys');
    assert.equal(captured.method, 'GET');
    assert.ok(Array.isArray(result));
    assert.equal(result.length, 2);
  });
});
