import crypto from 'node:crypto';
import { signRequest } from './signing.js';
import { loadPrivateKey } from './keygen.js';

/**
 * AgentSigner — per-instance signing client.
 *
 * Each agent instance is bound to a single (tenant_id, agent_id, kid).
 * The private key is loaded once at construction and held in memory;
 * it never leaves this process.
 */
export class AgentSigner {
  #privateKey;
  #tenantId;
  #agentId;
  #kid;
  #pathPrefix;

  /**
   * @param {object} opts
   * @param {crypto.KeyObject} opts.privateKey - Ed25519 private key
   * @param {string} opts.tenantId
   * @param {string} opts.agentId
   * @param {string} opts.kid - key identifier
   * @param {string} [opts.pathPrefix] - prefix the reverse proxy strips (e.g. "/ajj/agent")
   */
  constructor({ privateKey, tenantId, agentId, kid, pathPrefix }) {
    if (!privateKey || privateKey.asymmetricKeyType !== 'ed25519') {
      throw new Error('AgentSigner requires an Ed25519 private key');
    }
    if (!tenantId || !agentId || !kid) {
      throw new Error('AgentSigner requires tenantId, agentId, and kid');
    }
    this.#privateKey = privateKey;
    this.#tenantId = tenantId;
    this.#agentId = agentId;
    this.#kid = kid;
    this.#pathPrefix = pathPrefix || '';
  }

  /**
   * Sign an outgoing request and return the headers to attach.
   *
   * @param {string} method - HTTP method
   * @param {string} url - full request URL
   * @param {Buffer|string} body - request body
   * @returns {object} headers to set on the request
   */
  sign(method, url, body) {
    return signRequest({
      privateKey: this.#privateKey,
      method,
      url,
      body,
      tenantId: this.#tenantId,
      agentId: this.#agentId,
      kid: this.#kid,
      pathPrefix: this.#pathPrefix,
    });
  }

  get tenantId() { return this.#tenantId; }
  get agentId() { return this.#agentId; }
  get kid() { return this.#kid; }
  get pathPrefix() { return this.#pathPrefix; }
}

/**
 * Create an AgentSigner from a config object.
 *
 * @param {object} config
 * @param {string} config.private_key_path - path to PKCS8 PEM file
 * @param {string} config.tenant_id
 * @param {string} config.agent_id
 * @param {string} config.key_id
 * @param {string} [config.path_prefix] - prefix the reverse proxy strips (e.g. "/ajj/agent")
 * @returns {AgentSigner}
 */
export function createSigner(config) {
  const privateKey = loadPrivateKey(config.private_key_path);
  return new AgentSigner({
    privateKey,
    tenantId: config.tenant_id,
    agentId: config.agent_id,
    kid: config.key_id,
    pathPrefix: config.path_prefix,
  });
}
