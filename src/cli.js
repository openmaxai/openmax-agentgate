#!/usr/bin/env node
import { VERSION, checkUpgrade } from './lib/version.js';
import { generateKeyPair, exportPublicKeyBase64, publicKeyFingerprint, savePrivateKey, defaultKeyPath } from './lib/keygen.js';
import { registerKey, revokeKey, listKeys } from './lib/register.js';
import crypto from 'node:crypto';

const args = process.argv.slice(2);
const command = args[0] || '';

function flag(name) {
  const idx = args.indexOf(name);
  if (idx === -1) return undefined;
  return args[idx + 1];
}

function hasFlag(name) {
  return args.includes(name);
}

function requiredFlag(name, label) {
  const val = flag(name);
  if (!val) {
    console.error(`Error: ${label || name} is required`);
    process.exit(1);
  }
  return val;
}

function getOpsToken() {
  const token = process.env.AGENTGATE_OPS_TOKEN;
  if (!token) {
    console.error('Error: AGENTGATE_OPS_TOKEN environment variable is required');
    console.error('Set it before running this command (never pass tokens as CLI arguments)');
    process.exit(1);
  }
  return token;
}

async function main() {
  if (command === 'version' || command === '--version' || command === '-v') {
    console.log(VERSION);
    return;
  }

  if (command === 'upgrade') {
    if (!hasFlag('--check')) {
      console.error('Usage: agentgate upgrade --check [--json]');
      process.exit(1);
    }
    const result = await checkUpgrade();
    const json = hasFlag('--json');

    if (json) {
      const output = { current: result.current, latest: result.latest, upgrade_available: result.upgrade_available, source: result.source };
      if (result.error) output.error = result.error;
      console.log(JSON.stringify(output));
    } else {
      if (result.error) {
        console.error(`Upgrade check failed: ${result.error}`);
        console.error(`Installed: ${result.current}`);
      } else if (result.upgrade_available) {
        console.log(`Upgrade available: ${result.current} → ${result.latest}`);
        console.log('Run: npm install openmax-agentgate@latest');
      } else {
        console.log(`Up to date: ${result.current}`);
      }
    }

    if (result.error) process.exit(20);
    if (result.upgrade_available) process.exit(10);
    process.exit(0);
  }

  if (command === 'keygen') {
    const kid = requiredFlag('--kid', '--kid <key-id>');
    const outPath = flag('--out') || defaultKeyPath(kid);

    const { publicKey, privateKey } = generateKeyPair();
    savePrivateKey(privateKey, outPath);

    const pubB64 = exportPublicKeyBase64(publicKey);
    const fp = publicKeyFingerprint(publicKey);

    console.log(`Key pair generated.`);
    console.log(`  kid:         ${kid}`);
    console.log(`  public key:  ${pubB64}`);
    console.log(`  fingerprint: ${fp}`);
    console.log(`  private key: ${outPath} (0600)`);
    return;
  }

  if (command === 'register') {
    const kid = requiredFlag('--kid', '--kid <key-id>');
    const tenant = requiredFlag('--tenant', '--tenant <tenant-id>');
    const agent = requiredFlag('--agent', '--agent <agent-id>');
    const cpUrl = requiredFlag('--cp-url', '--cp-url <control-plane-url>');
    const opsToken = getOpsToken();
    const keyPath = flag('--key') || defaultKeyPath(kid);

    const { loadPrivateKey } = await import('./lib/keygen.js');
    const pk = loadPrivateKey(keyPath);
    const publicKey = crypto.createPublicKey(pk);

    const result = await registerKey({
      controlPlaneUrl: cpUrl,
      tenantId: tenant,
      agentId: agent,
      kid,
      publicKey,
      opsToken,
    });

    console.log(`Key registered.`);
    console.log(`  kid:         ${result.kid}`);
    console.log(`  fingerprint: ${result.fingerprint}`);
    console.log(`  registered:  ${result.registered_at}`);
    return;
  }

  if (command === 'keys') {
    const subCmd = args[1] || '';

    if (subCmd === 'list') {
      const tenant = requiredFlag('--tenant', '--tenant <tenant-id>');
      const agent = requiredFlag('--agent', '--agent <agent-id>');
      const cpUrl = requiredFlag('--cp-url', '--cp-url <control-plane-url>');
      const opsToken = getOpsToken();

      const keys = await listKeys({
        controlPlaneUrl: cpUrl,
        tenantId: tenant,
        agentId: agent,
        opsToken,
      });

      if (keys.length === 0) {
        console.log('No keys registered.');
      } else {
        for (const k of keys) {
          console.log(`  ${k.kid}  ${k.fingerprint}  ${k.registered_at}`);
        }
      }
      return;
    }

    if (subCmd === 'revoke') {
      const kid = requiredFlag('--kid', '--kid <key-id>');
      const tenant = requiredFlag('--tenant', '--tenant <tenant-id>');
      const agent = requiredFlag('--agent', '--agent <agent-id>');
      const cpUrl = requiredFlag('--cp-url', '--cp-url <control-plane-url>');
      const opsToken = getOpsToken();

      const result = await revokeKey({
        controlPlaneUrl: cpUrl,
        tenantId: tenant,
        agentId: agent,
        kid,
        opsToken,
      });

      console.log(`Key revoked: ${kid}`);
      return;
    }

    console.error('Usage: agentgate keys <list|revoke> [options]');
    process.exit(1);
  }

  // Help / unknown command
  console.log(`agentgate v${VERSION}

Usage:
  agentgate --version                    Print installed version
  agentgate version                      Print installed version
  agentgate upgrade --check [--json]     Check for upgrades (GitHub Releases)
  agentgate keygen --kid <id> [--out <path>]
                                         Generate Ed25519 key pair
  agentgate register --kid <id> --tenant <t> --agent <a> --cp-url <url>
                                         Register public key with control plane
  agentgate keys list --tenant <t> --agent <a> --cp-url <url>
                                         List registered keys
  agentgate keys revoke --kid <id> --tenant <t> --agent <a> --cp-url <url>
                                         Revoke a key

Environment:
  AGENTGATE_OPS_TOKEN    Admin/ops token for register, keys list, keys revoke
                         (never pass tokens as CLI arguments)

Exit codes (upgrade --check):
  0   Up to date
  10  Upgrade available
  20  Check failed (network error, rate limit, no releases)`);
}

main().catch(err => {
  console.error(err.message || err);
  process.exit(1);
});
