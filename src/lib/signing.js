import crypto from 'node:crypto';

// Protocol-fixed covered components (order matches Go agentsig.coveredComponents).
const COVERED_COMPONENTS = ['@method', '@path', 'content-digest', 'tenant_id', 'agent_id'];

// Canonical covered list for signature-params line.
const COVERED_LIST = '("@method" "@path" "content-digest" "tenant_id" "agent_id")';

// Protocol-locked algorithm identifier.
const ALG = 'ed25519';

// Signature label (single-member, must match between Signature-Input and Signature).
const SIG_LABEL = 'sig1';

/**
 * Compute Content-Digest header per RFC-9530 (sha-256, standard base64).
 *
 * Uses standard base64 (with + and /), NOT URL-safe base64.
 * This matches Go's base64.StdEncoding.
 *
 * @param {Buffer|Uint8Array} body - request body bytes
 * @returns {string} Content-Digest header value, e.g. "sha-256=:<base64>:"
 */
export function contentDigest(body) {
  const hash = crypto.createHash('sha256').update(body).digest('base64');
  return `sha-256=:${hash}:`;
}

/**
 * Encode a URL path to match Go's url.URL.EscapedPath() output.
 *
 * Node's `new URL(url).pathname` and Go's `url.URL.EscapedPath()` agree on
 * most characters but diverge on two: `|` and `^`. Go percent-encodes them
 * (%7C and %5E respectively); Node keeps them raw.
 *
 * This function supplements Node's pathname by encoding only those two chars.
 * The invariant: the signed content must equal what Go's EscapedPath()
 * produces from the wire bytes. Go's verify side also normalizes (literal
 * `|` on the wire → `%7C` via EscapedPath), so Node sending raw `|` on
 * the wire still passes verification — but signing the encodePath'd form
 * proactively matches what Go will compute, which is the correct approach.
 *
 * Does NOT replicate Go's `validEncoded` two-branch fallback logic — that
 * would be error-prone and unnecessary. In production (Model B), Node's
 * pathname encodes backtick/braces before they reach the wire, so Go receives
 * a string where all chars pass `validEncoded` and returns it as-is. The
 * conditional bracket-cascade (Model A, seen only when both languages
 * independently parse the same raw URL) never fires in production.
 *
 * @param {string} pathname - URL pathname (from `new URL(url).pathname`)
 * @returns {string} path matching Go EscapedPath() output
 */
export function encodePath(pathname) {
  // Query string must be excluded — only the path component is signed.
  // Callers should pass pathname (not href or full URL).
  // Supplement: encode | → %7C, ^ → %5E to match Go.
  return pathname.replace(/\|/g, '%7C').replace(/\^/g, '%5E');
}

/**
 * Build the canonical signature-params string.
 *
 * Format: (<covered-list>);created=<int>;nonce="<nonce>";keyid="<kid>";alg="ed25519"
 * - created is a bare decimal integer (not quoted, not floating-point)
 * - nonce and keyid are quoted strings
 * - alg is always the literal "ed25519" (never echoed from message)
 *
 * @param {object} params
 * @param {number} params.created - unix timestamp (integer seconds)
 * @param {string} params.nonce - per-request unique nonce
 * @param {string} params.kid - key identifier
 * @returns {string}
 */
export function signatureParams({ created, nonce, kid }) {
  return `${COVERED_LIST};created=${created};nonce="${nonce}";keyid="${kid}";alg="${ALG}"`;
}

/**
 * Build the RFC-9421-shaped signing base.
 *
 * Produces a byte sequence that must be identical to Go's agentsig.SigningBase().
 * Format: one line per `"<component>": <value>`, final line `"@signature-params": <params>`,
 * lines joined by LF (\n), NO trailing newline.
 *
 * @param {object} material
 * @param {string} material.method - HTTP method (uppercase)
 * @param {string} material.path - URL path (percent-encoded, no query)
 * @param {string} material.contentDigest - Content-Digest header value
 * @param {string} material.tenantId - tenant identity
 * @param {string} material.agentId - agent identity
 * @param {number} material.created - unix timestamp (integer seconds)
 * @param {string} material.nonce - per-request nonce
 * @param {string} material.kid - key identifier
 * @returns {Buffer} signing base bytes
 */
export function signingBase({ method, path, contentDigest: digest, tenantId, agentId, created, nonce, kid }) {
  const params = signatureParams({ created, nonce, kid });
  const lines = [
    `"@method": ${method}`,
    `"@path": ${path}`,
    `"content-digest": ${digest}`,
    `"tenant_id": ${tenantId}`,
    `"agent_id": ${agentId}`,
    `"@signature-params": ${params}`,
  ];
  return Buffer.from(lines.join('\n'));
}

/**
 * Compute the SHA-256 digest of the signing base (standard base64).
 *
 * Used for the tunnel req frame's signing_base_digest — both verification
 * points cross-check that they agree on the same signing base bytes.
 *
 * @param {Buffer} base - signing base bytes from signingBase()
 * @returns {string} base64-encoded SHA-256
 */
export function signingBaseDigest(base) {
  return crypto.createHash('sha256').update(base).digest('base64');
}

/**
 * Sign the signing base with an Ed25519 private key.
 *
 * @param {crypto.KeyObject} privateKey - Ed25519 private key
 * @param {Buffer} base - signing base bytes
 * @returns {Buffer} 64-byte Ed25519 signature
 */
export function sign(privateKey, base) {
  return Buffer.from(crypto.sign(null, base, privateKey));
}

/**
 * Build all signature headers for an outgoing request.
 *
 * Returns an object with headers to set on the request:
 * - Content-Digest
 * - X-Openmax-Tenant
 * - X-Openmax-Agent
 * - Signature-Input
 * - Signature
 *
 * @param {object} opts
 * @param {crypto.KeyObject} opts.privateKey - Ed25519 private key
 * @param {string} opts.method - HTTP method (uppercase)
 * @param {string} opts.url - full request URL (path extracted, query stripped)
 * @param {Buffer|Uint8Array|string} opts.body - request body
 * @param {string} opts.tenantId - tenant identity
 * @param {string} opts.agentId - agent identity
 * @param {string} opts.kid - key identifier
 * @param {number} [opts.created] - unix timestamp (defaults to now)
 * @param {string} [opts.nonce] - per-request nonce (defaults to random 16-byte hex)
 * @param {string} [opts.pathPrefix] - prefix the reverse proxy strips (e.g. "/ajj/agent"); signature covers the internal path after stripping
 * @returns {object} headers object
 */
export function signRequest({ privateKey, method, url, body, tenantId, agentId, kid, created, nonce, pathPrefix }) {
  const bodyBuf = Buffer.isBuffer(body) ? body : Buffer.from(body || '');

  const parsedUrl = new URL(url, 'https://placeholder');
  let pathname = parsedUrl.pathname;
  if (pathPrefix && pathname.startsWith(pathPrefix)) {
    pathname = pathname.slice(pathPrefix.length) || '/';
  }
  const path = encodePath(pathname);

  const digest = contentDigest(bodyBuf);
  const ts = created ?? Math.floor(Date.now() / 1000);
  const nc = nonce ?? crypto.randomBytes(16).toString('hex');

  const base = signingBase({
    method: method.toUpperCase(),
    path,
    contentDigest: digest,
    tenantId,
    agentId,
    created: ts,
    nonce: nc,
    kid,
  });

  const sig = sign(privateKey, base);
  const params = signatureParams({ created: ts, nonce: nc, kid });

  return {
    'Content-Digest': digest,
    'X-Openmax-Tenant': tenantId,
    'X-Openmax-Agent': agentId,
    'Signature-Input': `${SIG_LABEL}=${params}`,
    'Signature': `${SIG_LABEL}=:${sig.toString('base64')}:`,
  };
}

// Ingest signing constants — protocol-fixed, held independently by both
// verification points. NOT carried in the frame (if the cloud provided the
// path, a captured signature could be replayed against a different path).
const INGEST_METHOD = 'POST';
const INGEST_PATH = '/api/v1/do/ingest';

/**
 * Sign an ingest request (DO tracking write).
 *
 * Separate from signRequest — method and path are compile-time constants,
 * not derived from a URL. This mirrors Go's VerifyIngest being separate
 * from VerifyReq: a generalized "pass any method/path" function would
 * reopen the path injection hole that fixed constants close.
 *
 * @param {object} opts
 * @param {crypto.KeyObject} opts.privateKey - Ed25519 private key
 * @param {Buffer|Uint8Array|string} opts.body - ingest request body
 * @param {string} opts.tenantId - tenant identity
 * @param {string} opts.agentId - agent identity (self-declared, in signature coverage)
 * @param {string} opts.kid - key identifier
 * @param {number} [opts.created] - unix timestamp (defaults to now)
 * @param {string} [opts.nonce] - per-request nonce (defaults to random 16-byte hex)
 * @returns {object} { headers, signingBaseDigest }
 */
export function signIngestRequest({ privateKey, body, tenantId, agentId, kid, created, nonce }) {
  const bodyBuf = Buffer.isBuffer(body) ? body : Buffer.from(body || '');
  const digest = contentDigest(bodyBuf);
  const ts = created ?? Math.floor(Date.now() / 1000);
  const nc = nonce ?? crypto.randomBytes(16).toString('hex');

  const base = signingBase({
    method: INGEST_METHOD,
    path: INGEST_PATH,
    contentDigest: digest,
    tenantId,
    agentId,
    created: ts,
    nonce: nc,
    kid,
  });

  const sig = sign(privateKey, base);
  const params = signatureParams({ created: ts, nonce: nc, kid });
  const sbd = signingBaseDigest(base);

  return {
    headers: {
      'Content-Digest': digest,
      'X-Openmax-Tenant': tenantId,
      'X-Openmax-Agent': agentId,
      'Signature-Input': `${SIG_LABEL}=${params}`,
      'Signature': `${SIG_LABEL}=:${sig.toString('base64')}:`,
    },
    signingBaseDigest: sbd,
  };
}

export { COVERED_COMPONENTS, COVERED_LIST, ALG, SIG_LABEL, INGEST_METHOD, INGEST_PATH };
