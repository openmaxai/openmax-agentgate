---
name: agentgate
version: 0.1.0
description: >
  Agent identity and per-request Ed25519 signing for zylos agents. Manages
  Ed25519 key pairs (keygen, registration, rotation) and signs outgoing HTTP
  requests with RFC-9421-shaped signatures that are byte-identical to the Go
  agentsig verifier. Use when: an agent needs to authenticate requests to the
  control plane, manage agent identity keys, sign API requests, rotate keys
  (make-before-break), or register public keys with the admin plane.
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

dependencies: []
---

# Agentgate

```bash
# Sign a request (library usage from another component)
import { createSigner } from 'openmax-agentgate';
const signer = await createSigner({ configPath: '...' });
const headers = await signer.sign('POST', '/api/v1/query', body);

# Generate a new key pair
node src/cli.js keygen

# Register public key with control plane
node src/cli.js register

# Rotate keys (make-before-break)
node src/cli.js rotate
```
