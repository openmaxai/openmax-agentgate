# Changelog

## [0.2.0] - 2026-08-05

### Added
- **CLI** (`agentgate` bin): `--version`, `upgrade --check [--json]`, `keygen`,
  `register`, `keys list`, `keys revoke`
- **Version check**: `agentgate upgrade --check` queries GitHub Releases for the
  latest version; exit codes `0` (up to date), `10` (upgrade available),
  `20` (check failed); graceful degradation on network errors, rate limits, and
  missing releases
- **`VERSION` export** from `src/index.js`, read from `package.json` (single
  source of truth)
- **`pathPrefix`** option on `signRequest`, `AgentSigner`, and `createSigner` —
  when a reverse proxy strips a path prefix (e.g. `/ajj/agent`), the signature
  covers the internal path, not the public URL. Eliminates silent 401 errors
  that every customer agent would otherwise hit
- **keygen tests** (`test/keygen.test.js`): key type, base64 export round-trip,
  fingerprint, save/load round-trip, 0600 permission enforcement, seed
  determinism, path sanitization
- **register tests** (`test/register.test.js`): URL construction, body shape
  (`kid`/`alg`/`pubkey_b64` only), `alg` = `"Ed25519"`, error code mapping
  (only 500 retryable), `request_id` pass-through, revoke/list operations
- **pathPrefix tests** (`test/client.test.js`): signed path ≠ requested path,
  prefix stripping, fallback to `/`, non-matching prefix is no-op

### Changed
- `signRequest` accepts optional `pathPrefix` parameter
- `AgentSigner` constructor accepts optional `pathPrefix`
- `createSigner` reads `path_prefix` from config
- `registerKey`, `revokeKey`, `listKeys` accept optional `_fetch` for
  dependency injection in tests

## [0.1.0] - 2026-08-04

### Added
- Project skeleton: signing, keygen, registration modules
- Golden vectors test suite (15 vectors from agentsig)
- Component template hooks (configure, post-install, pre/post-upgrade)
- Path encoding with `|`/`^` supplemental percent-encoding
- AgentSigner client class
