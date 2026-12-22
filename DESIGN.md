# SPIFFE/SVID Verification — Custom PDK Policy — Design

**Status:** design for review (not yet implemented)
**RFI link:** #22 (Workload Identity) + scenario 6 of Anaxi's #34 email ("Assinatura + Workload Identity / SPIFFE").
**Goal:** a production-grade custom Omni Gateway (PDK, Rust→WASM) policy that **verifies the caller's SPIFFE
identity (SVID)** at the gateway, extracts the `spiffe://` ID, and makes it available to the authorization
layer (MCP ABAC / Cedar). Delivered in the PoC bundle and published to P4A.

## 1. Scope & placement

- **Context:** INBOUND (consumer-facing API). It authenticates the **caller's** workload identity.
- **Phase:** REQUEST for verification (`on_request`) + an **optional audit RESPONSE hook** (`on_response`,
  config-gated) that logs/echoes the verified `spiffe://` id for traceability (banking audit). The response
  hook does NOT affect the auth decision (that's final in the request phase); it's observability only.
- **Chain position:** before MCP Access Control (identity established → then authorize). Recommended:
  `SPIFFE/SVID Verification → MCP Access Control`.
- **Phase 2 (after this policy is built + validated):** a separate OUTBOUND "present-SVID-upstream" credential
  injector (gateway proving ITS identity to the backend — mint/fetch SVID via SPIFFE Workload API/SPIRE +
  inject into the gateway→upstream leg). Deferred: needs a Workload-API/SPIRE dependency whose WASM
  feasibility is unproven. Investigate after inbound verify ships.

## 2. Two SVID types (both in this policy, selectable)

Config `svidType`: `jwt` | `x509` | `both`.

### 2a. JWT-SVID (SPIFFE spec: standards/JWT-SVID.md)
A JWT-SVID is a JWS (compact serialization). Verification steps:
1. Extract the token from a configurable source (default `Authorization: Bearer <jwt-svid>`).
2. Reject unless `alg` ∈ allowed set (RS256/384/512, ES256/384/512; never `none`).
3. Resolve signing keys from the **SPIFFE trust bundle** (a JWKS). Filter to entries with `use: jwt-svid`
   (per spec; ignore other `use`). **Reuses the signature PoC's proven Mode-B JWKS fetch + cache +
   rotation** (cache-first, TTL refresh, serve-stale-on-error).
4. Verify the JWS signature.
5. Mandatory claims: `exp` (reject if absent/expired), `aud` (reject if absent or if our configured audience
   isn't in it). `sub` MUST be a valid `spiffe://<trust-domain>/<path>` with a non-root path.
6. Optional: `trustDomainAllowlist` — the `spiffe://` host must be in the allowlist.
7. On success → the `spiffe://` ID is the verified identity.

### 2b. X.509-SVID (SPIFFE spec: standards/X509-SVID.md)
SPIFFE ID = the URI SAN (`spiffe://…`) of the client cert presented via mTLS.
1. The Flex listener terminates TLS with the `tls` policy (`requireClientCertificate: true`, `trustedCA` = the
   SPIFFE CA). Chain validation therefore happens at the TLS handshake; bad/missing certs never reach the policy.
2. The policy reads the **TLS-session attributes** through the proxy-wasm stream properties
   (`connection.mtls`, `connection.uri_san_peer_certificate`) — unforgeable by the client. No cert parsing, no
   `x509-parser` dependency.
3. **Headers are never trusted.** Empirically (Flex 1.13.0) a self-managed Flex neither sets nor strips
   `x-ssl-client-verify` / `x-ssl-client-cert` (they are a Managed Omni "Forward SSL Session" feature), so the
   policy ignores them and removes client-supplied copies before the request goes upstream.
4. No mTLS session → reject (`no_client_cert`); no URI SAN → reject (`no_uri_san`).
5. Only the first URI SAN is exposed to policies; "exactly one URI SAN" is guaranteed by the issuing CA (SPIRE).
6. Optional: `trustDomainAllowlist`. On success → the `spiffe://` ID is the verified identity.

> Note on trust-bundle rotation for X.509: chain validation is done by the gateway's mTLS trust context
> (`trustedCA`), not in-policy. CA rotation is a deployment concern. The policy enforces the SPIFFE-specific
> leaf rules (`spiffe://` format, trust-domain allowlist).

## 3. Config schema (draft)

| Field | Type | Default | Notes |
|---|---|---|---|
| `svidType` | enum jwt\|x509\|both | `jwt` | which SVID type(s) to accept |
| `tokenSource` | enum bearer\|customHeader | `bearer` | JWT-SVID location |
| `tokenHeaderName` | string | `Authorization` | when customHeader |
| `allowedAlgorithms` | string[] | `[ES256,ES384,RS256,RS384,RS512,ES512]` | JWT-SVID `alg` allowlist (no `none`) |
| `bundleJwksUrl` | service/URL | — | SPIFFE trust bundle (JWKS) endpoint for JWT-SVID |
| `jwksCacheTtlSeconds` | int | 300 | bundle refresh (SPIFFE default refresh hint ~5 min) |
| `jwksServeStaleOnError` | bool | true | resilience |
| `audience` | string | — | required `aud` value for JWT-SVID |
| `trustDomainAllowlist` | string[] | `[]` (any) | allowed `spiffe://<host>` trust domains |
| `enforcement` | enum enforce\|observe | `enforce` | observe = log only, pass through |
| `rejectStatusCode` | int | 401 | deny status |
| **`propagateAsClaim`** | bool | **true** | expose spiffe id to Cedar |
| `claimName` | string | `spiffe_id` | → `principal.properties.claims.<claimName>` |
| **`propagateAsHeader`** | bool | **false** | opt-in (adds an on-the-wire header) |
| `headerName` | string | `x-spiffe-id` | when propagateAsHeader |
| `auditResponseHook` | bool | `false` | opt-in: on the response, log/echo the verified spiffe id (observability; no decision impact) |
| `auditResponseHeader` | string | `x-spiffe-id-verified` | response header name when auditResponseHook |

Validation: at least one of `propagateAsClaim`/`propagateAsHeader` must be true. `bundleJwksUrl`+`audience`
required when svidType includes jwt.

## 4. Output / authorization

- No RFC defines how a verified SPIFFE ID is propagated to an authz engine → **configurable** (above).
- **Default = claim only** (`principal.properties.claims.spiffe_id`). This is the gateway's internal auth
  context (policy→policy), NOT an outbound HTTP header — safer (doesn't leak on the wire). MCP ABAC/Cedar then
  authorizes on it, e.g. `principal.properties.claims.spiffe_id like "spiffe://partner.com/*"` (wildcard
  `like` already proven working on string claims, 2026-12-02).
- Header propagation is opt-in for non-Cedar consumers / logging.

## 5. Reuse from the signature PoC (don't rebuild)

- `jwk.rs` — JWK parse/select + `jwk_to_pem` (RSA/EC).
- Mode-B JWKS fetch + cache + rotation (the `KeySource::Jwks` path).
- JWS signature verification + crypto stack (rsa 0.9, p256/p384 0.14, sha2, base64).
- Build/test/publish scaffold (Makefile, definition/gcl.yaml, PDK 1.11, cargo-anypoint).

## 6. Test plan (production-grade)

**Unit (pdk-unit, in-process, real wired policy):**
- JWT-SVID: valid→allow; bad sig→deny; `alg:none`→deny; expired→deny; missing/wrong `aud`→deny;
  `sub` not `spiffe://`→deny; root-path spiffe id→deny; trust-domain not in allowlist→deny; key rotation
  (new kid in bundle)→allow; scalar claim propagation to `claims.spiffe_id`.
- X.509-SVID: mTLS session + spiffe URI SAN→allow; no mTLS→deny; no URI SAN→deny; non-spiffe URI→deny;
  forged `x-ssl-client-*` headers ignored + stripped; trust-domain allowlist.
- Config: enforce vs observe; propagation claim/header/both; validation errors.

**Integration (pdk-test, real `mulesoft/flex-gateway:1.13.0` in Docker):**
- JWT-SVID end-to-end: mint a JWT-SVID signed by a test trust-domain key; serve bundle via JWKS; valid→200,
  tampered/expired/wrong-aud→401; verify `claims.spiffe_id` reaches a downstream MCP ABAC rule.
- X.509-SVID end-to-end through REAL mTLS (`tls` policy listeners, throwaway PKI): valid SVID→200; no cert /
  untrusted CA→handshake refused; no-SAN / non-spiffe SAN→401; forged `x-ssl-client-*` never trusted.

**Live validation:** apply on the connected gateway + run both flows (as we did for the signature + ABAC
policies), capture evidence.

## 7. Deliverables

- `labs/policies/spiffe-svid-verification/` — full source, tests, Makefile, README (secret-free, bundle-ready).
- Zip bundle `spiffe-svid-verification.zip` added to `poc-deliverables/bundles/`.
- Published to P4A (Exchange) as `spiffe-svid-verification` + `-flex` impl.
- Then (separate step): finalize customer #34 (7-scenario table), #22 roadmap row, product #21 with the
  proven results.
