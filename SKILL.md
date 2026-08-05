---
name: agentgate
version: 0.2.0
description: >
  Agent identity and per-request Ed25519 signing for zylos agents. Manages
  Ed25519 key pairs (keygen, registration, rotation) and signs outgoing HTTP
  requests with RFC-9421-shaped signatures that are byte-identical to the Go
  agentsig verifier. Use when: an agent needs to authenticate requests to the
  control plane, manage agent identity keys, sign API requests, rotate keys
  (make-before-break), register public keys with the admin plane, or check
  for available upgrades.
type: capability

lifecycle:
  npm: true
  service:
    type: pm2
    name: openmax-agentgate
    entry: src/index.js
  data_dir: ~/zylos/components/agentgate
  hooks:
    configure: hooks/configure.js
    post-install: hooks/post-install.js
    pre-upgrade: hooks/pre-upgrade.js
    post-upgrade: hooks/post-upgrade.js
  preserve:
    - config.json
    - keys/

upgrade:
  repo: openmaxai/openmax-agentgate
  branch: main

config:
  required:
    - name: AGENTGATE_TENANT_ID
      description: Tenant identity for signing (e.g. "my-tenant")
      sensitive: false
    - name: AGENTGATE_AGENT_ID
      description: Agent identity (e.g. "my-agent")
      sensitive: false
    - name: AGENTGATE_CONTROL_PLANE_URL
      description: Control plane base URL for key registration
      sensitive: false
  optional:
    - name: AGENTGATE_KEY_ID
      description: Key identifier (auto-generated if not set)
      default: ""
    - name: AGENTGATE_OPS_TOKEN
      description: Admin/ops token for register, keys list, keys revoke (read from env, never CLI args)
      sensitive: true
    - name: AGENTGATE_PATH_PREFIX
      description: Path prefix the reverse proxy strips (e.g. "/ajj/agent") — signature covers the internal path
      default: ""

dependencies: []
---

# Agentgate

## CLI

```bash
agentgate --version                    # Print installed version
agentgate upgrade --check [--json]     # Check for upgrades via GitHub Releases
agentgate keygen --kid <id> [--out <path>]  # Generate Ed25519 key pair
agentgate register --kid <id> --tenant <t> --agent <a> --cp-url <url>
agentgate keys list --tenant <t> --agent <a> --cp-url <url>
agentgate keys revoke --kid <id> --tenant <t> --agent <a> --cp-url <url>
```

Ops token: set `AGENTGATE_OPS_TOKEN` env var (never pass as CLI argument).

## Library

```js
import { createSigner } from 'openmax-agentgate/client';

const signer = createSigner({
  private_key_path: '/path/to/key.pem',
  tenant_id: 'my-tenant',
  agent_id: 'my-agent',
  key_id: 'my-agent-2026a',
  path_prefix: '/ajj/agent',
});

const headers = signer.sign('POST', 'https://gw.example/ajj/agent/api/v1/query', body);
```

## Signing Path Prefix

When a reverse proxy strips `/ajj/agent` before forwarding, set `path_prefix`
so the signature covers the internal path. Without this, requests get silent
401 errors.
