#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { signRequest, encodePath } from '../src/lib/signing.js';
import { privateKeyFromSeed, exportPublicKeyBase64 } from '../src/lib/keygen.js';
import crypto from 'node:crypto';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.join(__dirname, '..', 'testdata', 'vectors.json');
const outputPath = path.join(__dirname, '..', 'testdata', 'node-signed-requests.json');

const data = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));
const seed = Buffer.from(data.key_seed_hex, 'hex');
const privateKey = privateKeyFromSeed(seed);

const BASE_URL = 'https://cp.example';

// Fixed timestamp — Go test uses time.Unix(created, 0) as the verify clock.
// Never use Date.now(): deterministic output, no diff noise, reproducible.
const CREATED = 1785000000;

const cases = data.vectors.map(v => {
  const url = v.input.request_url || `${BASE_URL}${v.input.path}`;
  const parsedUrl = new URL(url);
  const wirePath = encodePath(parsedUrl.pathname);
  const nonce = `interop-${v.id}`;

  const headers = signRequest({
    privateKey,
    method: v.input.method,
    url,
    body: v.input.body,
    tenantId: v.input.tenant_id,
    agentId: v.input.agent_id,
    kid: v.input.kid,
    created: CREATED,
    nonce,
  });

  return {
    id: v.id,
    method: v.input.method,
    wire_path: wirePath,
    body: v.input.body,
    headers: {
      'Content-Digest': headers['Content-Digest'],
      'X-Openmax-Tenant': headers['X-Openmax-Tenant'],
      'X-Openmax-Agent': headers['X-Openmax-Agent'],
      'Signature-Input': headers['Signature-Input'],
      'Signature': headers['Signature'],
    },
  };
});

const output = {
  created: CREATED,
  pubkey: data.public_key,
  cases,
};

fs.writeFileSync(outputPath, JSON.stringify(output, null, 2) + '\n');
console.log(`Generated ${cases.length} signed requests → ${outputPath}`);
