# openmax-agentgate

Agent identity and per-request Ed25519 signing for zylos agents.

Manages Ed25519 key pairs (keygen, registration, rotation) and signs outgoing
HTTP requests with RFC-9421-shaped signatures that are byte-identical to the Go
`agentsig` verifier in `platform/internal/agentsig`.

## Status

**Skeleton** — signing core implemented and verified against 15 golden vectors.
Key management, registration, and rotation are scaffolded but not yet end-to-end
tested.

## Architecture

Each agent instance is bound to a single `(tenant_id, agent_id, kid)`. The
private key is generated locally, stored with 0600 permissions, and never leaves
the agent runtime.

```
openmax-agentgate/
├── src/lib/signing.js   # Signing base + Ed25519 signing (byte-identical to Go)
├── src/lib/keygen.js    # Ed25519 key generation, PEM load/save
├── src/lib/register.js  # Control plane key registration API
├── src/lib/client.js    # AgentSigner class (high-level signing client)
├── src/lib/config.js    # Config loader with hot-reload
└── src/index.js         # PM2 service entry point
```

## Usage

```js
import { createSigner } from 'openmax-agentgate/client';

const signer = createSigner({
  private_key_path: '/path/to/key.pem',
  tenant_id: 'my-tenant',
  agent_id: 'my-agent',
  key_id: 'my-agent-2026a',
});

const headers = signer.sign('POST', 'https://cp.example/api/v1/query', body);
// headers: Content-Digest, X-Openmax-Tenant, X-Openmax-Agent,
//          Signature-Input, Signature
```

## Testing

```bash
node --test test/signing.test.js
```

Runs 83 subtests against the frozen golden vectors from
`platform/internal/agentsig/testdata/vectors.json`.

## Path Encoding

Node's `new URL().pathname` and Go's `url.URL.EscapedPath()` diverge on two
characters: `|` (→ `%7C`) and `^` (→ `%5E`). The `encodePath()` function
supplements Node's pathname by encoding only those two.

It does NOT replicate Go's `validEncoded` two-branch fallback. In production
(Model B: Node puts pathname on the wire, Go parses the wire string), Node's
pathname encodes backtick/braces before they reach Go, so Go receives a string
where all chars pass `validEncoded` — the conditional bracket cascade never fires.
