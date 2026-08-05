#!/usr/bin/env node
import { getConfig, watchConfig, DATA_DIR, KEYS_DIR } from './lib/config.js';
import { createSigner, AgentSigner } from './lib/client.js';
import fs from 'node:fs';

console.log(`[agentgate] Starting...`);
console.log(`[agentgate] Data directory: ${DATA_DIR}`);

let config = getConfig();

if (!config.enabled) {
  console.log(`[agentgate] Disabled in config, exiting.`);
  process.exit(0);
}

fs.mkdirSync(KEYS_DIR, { recursive: true, mode: 0o700 });

let signer = null;

if (config.private_key_path && config.tenant_id && config.agent_id && config.key_id) {
  try {
    signer = createSigner(config);
    console.log(`[agentgate] Signer ready: tenant=${signer.tenantId} agent=${signer.agentId} kid=${signer.kid}`);
  } catch (err) {
    console.error(`[agentgate] Failed to initialize signer: ${err.message}`);
    console.log(`[agentgate] Running without signer — use CLI to generate/configure keys.`);
  }
} else {
  console.log(`[agentgate] No key configured — use CLI to generate and register keys.`);
}

watchConfig((newConfig) => {
  console.log(`[agentgate] Config reloaded`);
  config = newConfig;
  if (!newConfig.enabled) {
    shutdown();
    return;
  }
  if (newConfig.private_key_path && newConfig.tenant_id && newConfig.agent_id && newConfig.key_id) {
    try {
      signer = createSigner(newConfig);
      console.log(`[agentgate] Signer reloaded: kid=${signer.kid}`);
    } catch (err) {
      console.error(`[agentgate] Failed to reload signer: ${err.message}`);
    }
  }
});

console.log(`[agentgate] Running`);

function shutdown() {
  console.log(`[agentgate] Shutting down...`);
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

export { signer, AgentSigner };
export { signRequest, signIngestRequest, contentDigest, signingBase, signingBaseDigest, encodePath, INGEST_METHOD, INGEST_PATH } from './lib/signing.js';
export { generateKeyPair, exportPublicKeyBase64, publicKeyFingerprint, savePrivateKey, loadPrivateKey, privateKeyFromSeed } from './lib/keygen.js';
export { registerKey, revokeKey, listKeys } from './lib/register.js';
export { createSigner } from './lib/client.js';
export { VERSION } from './lib/version.js';
