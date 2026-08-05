import { exportPublicKeyBase64, publicKeyFingerprint } from './keygen.js';

// Registration alg is "Ed25519" (capital E) — distinct from the signing base's
// lowercase "ed25519". These are two different strings in two different positions;
// do not unify them.
const REGISTER_ALG = 'Ed25519';

// Error codes from the admin plane's closed set (errcode.go).
// HTTP mapping: INVALID_PARAM→400, AUTH_FAILED→401, QUERY_NOT_FOUND→404, INTERNAL→500.
// Only INTERNAL (500) is retryable — the operation did NOT execute (audit→store→memory
// ordering guarantees this). 400/401/404 are deterministic — never retry.

class AdminPlaneError extends Error {
  constructor(status, code, message, requestId) {
    super(message);
    this.name = 'AdminPlaneError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.retryable = status === 500;
  }
}

async function parseErrorResponse(res) {
  try {
    const body = await res.json();
    return new AdminPlaneError(
      res.status,
      body.error_code || 'UNKNOWN',
      body.message || `HTTP ${res.status}`,
      body.request_id || '',
    );
  } catch {
    const text = await res.text().catch(() => '');
    return new AdminPlaneError(res.status, 'UNKNOWN', text.slice(0, 512) || `HTTP ${res.status}`, '');
  }
}

/**
 * Register a public key with the control plane admin API.
 *
 * POST /admin/v1/tenants/{tenant}/agents/{agent}/keys
 *
 * Body: { kid, alg: "Ed25519", pubkey_b64 }
 *   - kid: non-empty string, max 128 chars
 *   - alg: must be exactly "Ed25519" (capital E; 400 otherwise)
 *   - pubkey_b64: standard base64 of the 32-byte raw Ed25519 public key
 *   - No other fields allowed (additionalProperties=false; prevents confused
 *     deputy and private key upload)
 *
 * Idempotent upsert: same (tenant, agent, kid) overwrites and REVIVES a
 * previously revoked kid. Different kid appends and coexists (make-before-break).
 *
 * Response 201: { tenant_id, agent_id, kid, alg, pubkey_b64, fingerprint, registered_at }
 *   - fingerprint: SHA-256 of the decoded 32-byte raw public key, lowercase hex (64 chars)
 *   - registered_at: ISO 8601 with timezone
 *
 * Errors: 400 INVALID_PARAM (bad input), 401 AUTH_FAILED (ops session),
 *         500 INTERNAL (retryable — operation did NOT execute)
 *
 * @param {object} opts
 * @param {string} opts.controlPlaneUrl
 * @param {string} opts.tenantId
 * @param {string} opts.agentId
 * @param {string} opts.kid - max 128 chars
 * @param {crypto.KeyObject} opts.publicKey
 * @param {string} [opts.opsToken] - admin session token
 * @returns {Promise<object>} registration response
 * @throws {AdminPlaneError}
 */
export async function registerKey({ controlPlaneUrl, tenantId, agentId, kid, publicKey, opsToken, _fetch }) {
  const fetchFn = _fetch || fetch;
  const url = `${controlPlaneUrl}/admin/v1/tenants/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentId)}/keys`;

  const headers = { 'Content-Type': 'application/json' };
  if (opsToken) headers['Authorization'] = `Bearer ${opsToken}`;

  const res = await fetchFn(url, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      kid,
      alg: REGISTER_ALG,
      pubkey_b64: exportPublicKeyBase64(publicKey),
    }),
  });

  if (!res.ok) throw await parseErrorResponse(res);
  return res.json();
}

/**
 * Revoke a key from the control plane (soft delete, immediate effect on cloud side).
 *
 * DELETE /admin/v1/tenants/{tenant}/agents/{agent}/keys/{kid}
 *
 * kid-level immediate effect: the next request using this kid fails signature
 * verification on the control plane with 401. The gateway's public key is
 * configured independently — cloud-side revocation does NOT revoke the gateway
 * trust anchor (dual independent trust roots by design).
 *
 * Response 200: { request_id, agent_id, kid, revoked: true }
 * Errors: 400 INVALID_PARAM, 401 AUTH_FAILED, 404 QUERY_NOT_FOUND (kid doesn't exist),
 *         500 INTERNAL (retryable — operation did NOT execute)
 *
 * @param {object} opts
 * @param {string} opts.controlPlaneUrl
 * @param {string} opts.tenantId
 * @param {string} opts.agentId
 * @param {string} opts.kid
 * @param {string} [opts.opsToken]
 * @returns {Promise<object>} revocation response
 * @throws {AdminPlaneError}
 */
export async function revokeKey({ controlPlaneUrl, tenantId, agentId, kid, opsToken, _fetch }) {
  const fetchFn = _fetch || fetch;
  const url = `${controlPlaneUrl}/admin/v1/tenants/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentId)}/keys/${encodeURIComponent(kid)}`;

  const headers = {};
  if (opsToken) headers['Authorization'] = `Bearer ${opsToken}`;

  const res = await fetchFn(url, { method: 'DELETE', headers });

  if (!res.ok) throw await parseErrorResponse(res);
  return res.json();
}

/**
 * List registered (non-revoked) public keys for an agent.
 *
 * GET /admin/v1/tenants/{tenant}/agents/{agent}/keys
 *
 * Returns a bare JSON array (no envelope, no request_id) of non-revoked keys,
 * sorted by kid ascending. Each entry: { tenant_id, agent_id, kid, alg,
 * pubkey_b64, fingerprint, registered_at }.
 *
 * Empty agent = [] (200), not 404. Only a nonexistent TENANT returns 404.
 *
 * Errors: 400 INVALID_PARAM, 401 AUTH_FAILED, 404 QUERY_NOT_FOUND (tenant),
 *         500 INTERNAL (retryable)
 *
 * @param {object} opts
 * @param {string} opts.controlPlaneUrl
 * @param {string} opts.tenantId
 * @param {string} opts.agentId
 * @param {string} [opts.opsToken]
 * @returns {Promise<Array<object>>} list of key records
 * @throws {AdminPlaneError}
 */
export async function listKeys({ controlPlaneUrl, tenantId, agentId, opsToken, _fetch }) {
  const fetchFn = _fetch || fetch;
  const url = `${controlPlaneUrl}/admin/v1/tenants/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentId)}/keys`;

  const headers = {};
  if (opsToken) headers['Authorization'] = `Bearer ${opsToken}`;

  const res = await fetchFn(url, { headers });

  if (!res.ok) throw await parseErrorResponse(res);
  return res.json();
}

export { AdminPlaneError, REGISTER_ALG };
