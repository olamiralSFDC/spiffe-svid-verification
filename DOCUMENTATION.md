# SPIFFE/SVID Verification — Policy Documentation

Workload identity verification at the gateway — authenticates the caller's SPIFFE SVID and exposes the verified `spiffe://` ID to the authorization layer.

---

## Table of contents

1. [Overview](#overview)
2. [Protocol and version compatibility](#protocol-and-version-compatibility)
3. [How it works](#how-it-works)
4. [Prerequisites](#prerequisites)
4. [Configuration reference](#configuration-reference)
   - [SVID type and token source](#svid-type-and-token-source)
   - [JWT-SVID trust bundle](#jwt-svid-trust-bundle)
   - [Trust domain allowlist](#trust-domain-allowlist)
   - [ID propagation](#id-propagation)
   - [Audit response hook](#audit-response-hook)
   - [Failure behaviour](#failure-behaviour)
5. [SVID types](#svid-types)
   - [JWT-SVID](#jwt-svid)
   - [X.509-SVID](#x509-svid)
6. [ID propagation and downstream authorization](#id-propagation-and-downstream-authorization)
7. [Examples](#examples)
   - [JWT-SVID with trust bundle](#jwt-svid-with-trust-bundle)
   - [X.509-SVID via mTLS](#x509-svid-via-mtls)
   - [Accept both SVID types](#accept-both-svid-types)
   - [Trust domain allowlist](#trust-domain-allowlist-example)
   - [Propagate as header for upstream logging](#propagate-as-header-for-upstream-logging)
   - [With MCP ABAC — per-workload tool access](#with-mcp-abac--per-workload-tool-access)
   - [A2A — X.509-SVID (recommended for agent workloads)](#a2a--x509-svid-recommended-for-agent-workloads)
   - [A2A — JWT-SVID with a custom header](#a2a--jwt-svid-with-a-custom-header)
   - [Safe rollout with observe mode](#safe-rollout-with-observe-mode)
8. [Build and publish](#build-and-publish)
9. [FAQ & See Also](#faq--see-also)
10. [Troubleshooting](#troubleshooting)

---

## Overview

**SPIFFE/SVID Verification** implements the workload identity layer for any proxy on the Omni Gateway — MCP, REST API, LLM, or HTTP. The policy is protocol-agnostic: it operates entirely at the HTTP layer, reads from headers or the mTLS certificate, and has no dependency on the request body format. It verifies that the calling workload holds a valid [SPIFFE](https://spiffe.io) (Secure Production Identity Framework for Everyone) identity issued by a trusted authority, then propagates the verified `spiffe://` ID as a claim so downstream policies — such as MCP Simplified ABAC or Cedar-based access control — can make authorization decisions keyed on workload identity.

SPIFFE is an open standard for workload identity in distributed systems. A SPIFFE Verifiable Identity Document (SVID) is the cryptographic proof of that identity, issued by a SPIFFE-compliant runtime such as [SPIRE](https://spiffe.io/docs/latest/spire-about/).

---

## How it works

```
Calling workload (holds a SPIFFE SVID)
        │
        ▼ JWT-SVID: Authorization: Bearer <jwt-svid>
          X.509-SVID: mTLS client certificate
        │
        ▼
  SPIFFE/SVID Verification  (inbound, request phase)
        │
        ├─ JWT-SVID path:
        │    1. Read JWT from configured header
        │    2. Fetch / use cached SPIFFE trust bundle (JWKS)
        │    3. Verify signature, aud, exp, sub = valid spiffe:// ID
        │
        └─ X.509-SVID path:
             1. Read x-ssl-client-verify (must be SUCCESS)
             2. Read x-ssl-client-cert (PEM, URL-encoded)
             3. Parse leaf cert, extract single URI SAN = spiffe:// ID
        │
        ▼ (both paths converge)
  Trust domain allowlist check
        │
        ▼
  Propagate verified spiffe:// ID
    → principal.properties.claims.<claimName>  (for Cedar / MCP ABAC)
    → x-spiffe-id header (opt-in, for upstream)
        │
        ▼
  Next policy (e.g. MCP Simplified ABAC)
```

---

## Protocol and version compatibility

The policy operates entirely at the HTTP transport layer and does not inspect the request body. It is compatible with any HTTP-based proxy type and any protocol version:

| Proxy type | Compatible | Notes |
|---|---|---|
| MCP (all versions) | ✅ | Full support |
| REST API | ✅ | Full support |
| LLM proxy | ✅ | Full support |
| A2A v0.3 | ✅ | Full support — see [A2A note](#a2a-note) |
| A2A v1 | ✅ | Full support — see [A2A note](#a2a-note) |
| Any HTTP proxy | ✅ | Full support |

### A2A note

A2A (Agent-to-Agent) traffic is standard HTTP regardless of spec version (v0.3 or v1). The SPIFFE/SVID policy is fully compatible with both. One practical consideration:

**JWT-SVID + A2A OAuth:** A2A typically uses `Authorization: Bearer <oauth-token>` for agent authentication. The JWT-SVID default (`tokenSource: bearer`) also reads from `Authorization`. To avoid the conflict, set `tokenSource: customHeader` and choose a distinct header name (e.g. `x-spiffe-token`) for the JWT-SVID. The A2A client must then present the SVID in that header.

**X.509-SVID + A2A:** No conflict. The SPIFFE identity comes from the mTLS certificate (a separate TLS layer concern), and the A2A `Authorization` header carries the OAuth token as usual. This is the recommended approach for A2A workloads in environments with a SPIFFE runtime.

---

## Prerequisites

| Requirement | Details |
|---|---|
| **SPIFFE runtime** | The calling workload must hold a valid SVID issued by a SPIFFE-compliant runtime (e.g. SPIRE). The gateway does not issue SVIDs. |
| **JWT-SVID** | A reachable SPIFFE trust bundle endpoint (`bundleJwksUrl`). The bundle is a JWKS; keys with `"use": "jwt-svid"` are used for verification. |
| **X.509-SVID** | mTLS configured on the gateway so the client certificate is forwarded by the TLS terminator in `x-ssl-client-cert` (PEM, URL-percent-encoded) and the chain verification result in `x-ssl-client-verify` (`SUCCESS` = valid chain). **⚠️ Security requirement:** the gateway MUST strip client-supplied `x-ssl-client-cert` and `x-ssl-client-verify` headers and only set them after mTLS certificate verification. Without this, a caller could forge their SPIFFE identity by sending these headers directly. |
| **Omni Gateway** | Flex gateway v1.11.0 or later. |

---

## Configuration reference

### SVID type and token source

| Field | Type | Default | Description |
|---|---|---|---|
| `svidType` | `jwt` \| `x509` \| `both` | `jwt` | Which SVID type(s) to verify. `both` tries JWT-SVID first, then X.509-SVID. |
| `tokenSource` | `bearer` \| `customHeader` | `bearer` | Where the JWT-SVID is read from. `bearer` = `Authorization: Bearer <jwt>`. `customHeader` = the header named in `tokenHeaderName`. |
| `tokenHeaderName` | string | `Authorization` | Header name when `tokenSource = customHeader`. |
| `allowedAlgorithms` | string[] | `["ES256","ES384","RS256","RS384","RS512"]` | Accepted JWS `alg` values for JWT-SVID. `none` is never accepted. Per the SPIFFE JWT-SVID spec, only asymmetric algorithms are permitted. |

### JWT-SVID trust bundle

| Field | Type | Default | Description |
|---|---|---|---|
| `bundleJwksUrl` | string | — | **Required for JWT-SVID.** SPIFFE trust bundle endpoint (a JWKS URL). Keys with `"use": "jwt-svid"` are used; others are ignored per spec. |
| `jwksCacheTtlSeconds` | integer | `300` | Trust bundle cache TTL in seconds. The SPIFFE spec recommends ~5 minutes (300 s). |
| `jwksServeStaleOnError` | boolean | `true` | When a bundle refetch fails but an expired copy is cached, use the stale keys and log a warning. `true` = availability; `false` = strict freshness (fail-closed on refetch failure). |
| `audience` | string | — | **Required for JWT-SVID.** Expected `aud` value. Per the SPIFFE JWT-SVID spec the `aud` claim is mandatory and the validator must reject tokens whose `aud` does not include this value. |

### Trust domain allowlist

| Field | Type | Default | Description |
|---|---|---|---|
| `trustDomainAllowlist` | string[] | `[]` | Accepted SPIFFE trust domains (the host part of the `spiffe://` ID, e.g. `example.com`). Empty = accept any trust domain that otherwise verifies. When set, SVIDs from unlisted trust domains are rejected even if the signature is valid. |

### ID propagation

| Field | Type | Default | Description |
|---|---|---|---|
| `propagateAsClaim` | boolean | `true` | Expose the verified `spiffe://` ID as `principal.properties.claims.<claimName>` for downstream Cedar / MCP ABAC. The gateway's internal auth context — not an outbound header. |
| `claimName` | string | `spiffe_id` | Claim name under which the ID is exposed when `propagateAsClaim = true`. |
| `propagateAsHeader` | boolean | `false` | Also inject the verified `spiffe://` ID as an HTTP header toward the upstream service. Opt-in — this puts the ID on the wire. |
| `headerName` | string | `x-spiffe-id` | Header name when `propagateAsHeader = true`. |

> At least one of `propagateAsClaim` or `propagateAsHeader` must be `true`. The policy fails to load otherwise.

### Audit response hook

| Field | Type | Default | Description |
|---|---|---|---|
| `auditResponseHook` | boolean | `false` | On the response, log and echo the verified `spiffe://` ID in a response header for audit and traceability. Does not affect the authorization decision. |
| `auditResponseHeader` | string | `x-spiffe-id-verified` | Response header name when `auditResponseHook = true`. |

### Failure behaviour

| Field | Type | Default | Description |
|---|---|---|---|
| `enforcement` | `enforce` \| `observe` | `enforce` | `enforce` = reject absent/invalid/untrusted SVIDs (fail-closed). `observe` = log the violation but allow (soak testing). |
| `rejectStatusCode` | integer | `401` | HTTP status returned on a rejected, enforced verification. |

---

## SVID types

### JWT-SVID

A JWT-SVID is a compact JWS (JSON Web Signature) that encodes a workload's SPIFFE identity. It is verified against the SPIFFE trust bundle, which is a JWKS endpoint published by the SPIFFE runtime.

**Required JWT claims:**

| Claim | Requirement |
|---|---|
| `sub` | Must be a valid `spiffe://` ID (e.g. `spiffe://example.com/service/payments`). |
| `aud` | Must include the configured `audience` value. |
| `exp` | Must be in the future (token not expired). |

**Key selection:** When the JWT header includes a `kid`, the matching key in the JWKS is used. The policy only uses keys with `"use": "jwt-svid"` from the bundle; keys marked for other uses are ignored per the SPIFFE JWT-SVID specification.

**Trust bundle refresh:** The bundle is fetched once at first use, cached for `jwksCacheTtlSeconds`, then refreshed automatically. This supports key rotation without policy redeployment — publish a new key to the trust bundle and the policy picks it up on the next cache expiry.

**Replay window:** A JWT-SVID can be replayed by anyone who captures it until its `exp` claim expires. The replay window equals `(exp - now)`. To minimize exposure: use short-lived SVIDs (SPIRE default is 1 hour; consider lower for sensitive contexts), always use TLS on the channel, and rotate SVIDs frequently. The policy also enforces the `nbf` (not-before) claim when present: a token whose `nbf` is in the future is rejected with `jws_not_yet_valid`.

### X.509-SVID

An X.509-SVID is an mTLS client certificate whose workload identity is encoded in a URI Subject Alternative Name (SAN). The SPIFFE specification requires exactly one URI SAN in the leaf certificate, and that URI must be a valid `spiffe://` ID.

**Verification steps:**
1. The gateway's TLS terminator performs the mTLS handshake and chain verification.
2. The result is forwarded in `x-ssl-client-verify`. The policy requires the value `SUCCESS`; any other value (e.g. `FAILED`, `NONE`) rejects the request.
3. The client certificate PEM is forwarded in `x-ssl-client-cert` (URL-percent-encoded by the gateway).
4. The policy parses the leaf certificate, extracts the URI SAN, and validates it is a well-formed `spiffe://` ID.
5. Zero URI SANs or more than one URI SAN in the leaf certificate → rejected (not a valid SVID).

---

## ID propagation and downstream authorization

After verification, the `spiffe://` ID is propagated so other policies can use it for access control decisions.

**As a claim (`propagateAsClaim = true`, default):**

The ID is set on `principal.properties.claims.<claimName>` (default: `spiffe_id`). This is the same path that JWT Validation uses for JWT claims, so Cedar rules and MCP ABAC policies can key on it directly:

```json
{
  "claims": [
    {
      "claim": "claims.spiffe_id",
      "rules": [
        {
          "name": "spiffe://example.com/service/payments",
          "effect": "allow",
          "scope": "specific",
          "tools": "get_item,create_item"
        }
      ]
    }
  ]
}
```

**As a header (`propagateAsHeader = true`, opt-in):**

The ID is injected as an HTTP header toward the upstream service (default: `x-spiffe-id`). Useful for non-Cedar consumers that read identity from headers, or for structured logging at the upstream.

---

## Examples

### JWT-SVID with trust bundle

Verify inbound JWT-SVIDs against a SPIFFE trust bundle:

```json
{
  "svidType": "jwt",
  "tokenSource": "bearer",
  "bundleJwksUrl": "https://spire.example.com/bundle/jwt",
  "audience": "https://mcp-proxy.example.com",
  "allowedAlgorithms": ["ES256", "RS256"],
  "jwksCacheTtlSeconds": 300,
  "jwksServeStaleOnError": true,
  "propagateAsClaim": true,
  "claimName": "spiffe_id",
  "enforcement": "enforce",
  "rejectStatusCode": 401
}
```

### X.509-SVID via mTLS

Verify workload identity from an mTLS client certificate:

```json
{
  "svidType": "x509",
  "propagateAsClaim": true,
  "claimName": "spiffe_id",
  "enforcement": "enforce",
  "rejectStatusCode": 401
}
```

> mTLS must be configured on the gateway so the client certificate is forwarded in `x-ssl-client-cert` and the verification result in `x-ssl-client-verify`.

### Accept both SVID types

Accept either a JWT-SVID or an X.509-SVID. JWT is tried first; if absent, X.509 is checked:

```json
{
  "svidType": "both",
  "tokenSource": "bearer",
  "bundleJwksUrl": "https://spire.example.com/bundle/jwt",
  "audience": "https://mcp-proxy.example.com",
  "propagateAsClaim": true,
  "claimName": "spiffe_id",
  "enforcement": "enforce"
}
```

### Trust domain allowlist

Restrict accepted SVIDs to two known trust domains:

```json
{
  "svidType": "jwt",
  "bundleJwksUrl": "https://spire.example.com/bundle/jwt",
  "audience": "https://mcp-proxy.example.com",
  "trustDomainAllowlist": ["prod.example.com", "staging.example.com"],
  "propagateAsClaim": true,
  "enforcement": "enforce"
}
```

SVIDs from any other trust domain are rejected even if the signature is cryptographically valid.

### Propagate as header for upstream logging

Propagate the verified `spiffe://` ID both as a claim (for Cedar) and as an upstream header (for structured logging at the MCP server):

```json
{
  "svidType": "jwt",
  "bundleJwksUrl": "https://spire.example.com/bundle/jwt",
  "audience": "https://mcp-proxy.example.com",
  "propagateAsClaim": true,
  "claimName": "spiffe_id",
  "propagateAsHeader": true,
  "headerName": "x-spiffe-id",
  "enforcement": "enforce"
}
```

### With MCP ABAC — per-workload tool access

Combine SPIFFE/SVID Verification with MCP Simplified ABAC to grant each workload access to specific tools based on its `spiffe://` ID. Apply SPIFFE/SVID Verification first (order 1) so the claim is available:

**Policy chain:**
1. SPIFFE/SVID Verification (order 1) — verifies the SVID and sets `claims.spiffe_id`
2. MCP Simplified ABAC (order 2) — gates tool access by `claims.spiffe_id`

**MCP Simplified ABAC config:**
```json
{
  "enforcement": "enforce",
  "claims": [
    {
      "claim": "claims.spiffe_id",
      "rules": [
        {
          "name": "spiffe://prod.example.com/service/payments",
          "effect": "allow",
          "scope": "specific",
          "tools": "get_item,create_item"
        },
        {
          "name": "spiffe://prod.example.com/service/reporting",
          "effect": "allow",
          "scope": "specific",
          "tools": "get_item,list_items"
        },
        {
          "name": "spiffe://prod.example.com/service/admin",
          "effect": "allow",
          "scope": "all"
        }
      ]
    }
  ]
}
```

### A2A — X.509-SVID (recommended for agent workloads)

For A2A proxies where agents run with a SPIFFE runtime, X.509-SVID is the cleanest option — no header conflict with the A2A OAuth `Authorization` header:

```json
{
  "svidType": "x509",
  "trustDomainAllowlist": ["agents.example.com"],
  "propagateAsClaim": true,
  "claimName": "spiffe_id",
  "enforcement": "enforce",
  "rejectStatusCode": 401
}
```

### A2A — JWT-SVID with a custom header

When using JWT-SVID alongside A2A OAuth, use a separate header to avoid the `Authorization` conflict:

```json
{
  "svidType": "jwt",
  "tokenSource": "customHeader",
  "tokenHeaderName": "x-spiffe-token",
  "bundleJwksUrl": "https://spire.example.com/bundle/jwt",
  "audience": "https://a2a-proxy.example.com",
  "trustDomainAllowlist": ["agents.example.com"],
  "propagateAsClaim": true,
  "claimName": "spiffe_id",
  "enforcement": "enforce"
}
```

The calling agent presents its JWT-SVID in `x-spiffe-token` and its A2A OAuth token in `Authorization: Bearer` as usual.

### Safe rollout with observe mode

Validate the configuration against real traffic before enforcing. All calls pass through; violations are logged:

```json
{
  "svidType": "jwt",
  "bundleJwksUrl": "https://spire.example.com/bundle/jwt",
  "audience": "https://mcp-proxy.example.com",
  "propagateAsClaim": true,
  "enforcement": "observe"
}
```

Switch to `"enforcement": "enforce"` once the logs confirm expected behavior.

---

## Build and publish

### Requirements

- Rust toolchain 1.97.0 (`rust-toolchain.toml` pins this automatically)
- `wasm32-wasip1` target: `rustup target add --toolchain 1.97.0 wasm32-wasip1`
- `cargo-anypoint` and `anypoint-cli-v4`: `make setup`

### Commands

```bash
# Build (compiles to WASM, generates definition + implementation GCL)
make build

# Run unit tests (no gateway required)
cargo +1.97.0 test --lib

# Regenerate JWT-SVID test fixtures after trust bundle or key changes
cargo +1.97.0 run --example mint_fixtures

# Regenerate X.509-SVID test fixtures (PEM certs with SPIFFE URI SANs)
bash gen-x509-fixtures.sh

# Publish a release version to Exchange
make release
```

`make release` publishes two Exchange assets:

- **`spiffe-svid-verification`** — the definition (config form schema)
- **`spiffe-svid-verification-flex`** — the implementation (WASM binary)

Apply the **definition** asset in API Manager, not the `-flex` implementation asset.

### Applying in API Manager

1. Add **SPIFFE/SVID Verification** at order 1 in the policy chain.
2. Configure `bundleJwksUrl` and `audience` for JWT-SVID, or ensure mTLS forwarding is set up for X.509-SVID.
3. Set `propagateAsClaim = true` (default) so the verified `spiffe://` ID is available to downstream policies.
4. Add MCP Simplified ABAC at order 2 to gate tool access by `claims.spiffe_id`.
5. Start with `enforcement: observe`, validate the logs, then switch to `enforce`.

---

## FAQ & See Also

### Frequently asked questions

**Q: Where does the caller get a SPIFFE SVID?**

A: From a SPIFFE-compliant runtime such as [SPIRE](https://spiffe.io/docs/latest/spire-about/). This policy *verifies* a SVID that the calling workload already holds; it does not issue SVIDs. The workload must be enrolled with a SPIFFE runtime before it can present a verifiable identity to the gateway.

---

**Q: What happens when the trust bundle endpoint is down?**

A: If `jwksServeStaleOnError = true` (the default), the policy serves the last cached copy of the trust bundle and logs a warning. Verification continues using the stale keys. The stale bundle expires after `bundleMaxStaleSecs` (default 86400 seconds / 24 hours); once the stale window is exceeded the policy falls back to its `enforcement` setting — it fails closed in `enforce` mode. Set `jwksServeStaleOnError = false` for strict freshness: any refetch failure is treated as unavailability and the request is rejected.

---

**Q: Why does X.509-SVID trust the `x-ssl-*` headers?**

A: Those headers are set by the gateway's own TLS terminator after it completes the mTLS handshake and verifies the client certificate chain. The policy trusts them because they originate from within the gateway infrastructure. **The gateway must be configured to strip any client-supplied `x-ssl-client-verify` and `x-ssl-client-cert` headers from inbound requests** before the TLS terminator adds its own. Without that stripping, an attacker could forge a passing `x-ssl-client-verify: SUCCESS` header and bypass mTLS verification. This is a standard SSL-forwarding security requirement in Flex Gateway.

---

**Q: What about a conflict with the A2A OAuth `Authorization` header?**

A: A2A uses `Authorization: Bearer <oauth-token>` and JWT-SVID defaults to the same header (`tokenSource: bearer`). To avoid the conflict, set `tokenSource: customHeader` and choose a distinct header name (e.g. `x-spiffe-token`) for the JWT-SVID. The A2A client must then present the SVID in that header. Alternatively, use X.509-SVID (mTLS) for A2A workloads — it has no header conflict and is the recommended approach in environments with a SPIFFE runtime.

---

**Q: Can I combine SPIFFE/SVID Verification with other policies?**

A: Yes. The typical chain is SPIFFE/SVID Verification at order 1 followed by an access-control policy (e.g. MCP Simplified ABAC or a Cedar policy) at order 2. The SPIFFE policy propagates the verified `spiffe://` ID as `claims.spiffe_id` (by default), which the access-control policy then uses to gate tool or resource access.

---

**Q: What does `observe` mode actually log?**

A: In `observe` mode a violation (missing SVID, invalid signature, expired token, untrusted trust domain, etc.) is recorded in the Flex Gateway application log at `WARN` level with a structured message that includes the rejection reason. The request is then allowed through. This lets you validate the policy configuration against real traffic before switching to `enforce` mode.

---

**Q: Can I gate access to specific tools based on the `spiffe://` ID?**

A: Yes — combine this policy (order 1) with MCP Simplified ABAC (order 2). Configure the ABAC policy to key on `claims.spiffe_id` (see [With MCP ABAC — per-workload tool access](#with-mcp-abac--per-workload-tool-access)). Each `spiffe://` ID can be granted a different set of tools.

---

**Q: Does the policy support JWT algorithm `none`?**

A: No. The `none` algorithm is never accepted regardless of the `allowedAlgorithms` configuration. Only asymmetric signature algorithms (ECDSA and RSA families) are permitted, per the SPIFFE JWT-SVID specification.

---

### See Also

| Resource | URL |
|---|---|
| SPIFFE specification (standards) | https://github.com/spiffe/spiffe/tree/main/standards |
| SPIFFE JWT-SVID specification | https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md |
| SPIFFE X.509-SVID specification | https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md |
| SPIRE (SPIFFE runtime) | https://spiffe.io/docs/latest/spire-about/ |
| MuleSoft PDK overview | https://docs.mulesoft.com/pdk/latest/policies-pdk-overview |
| Flex Gateway — custom policies | https://docs.mulesoft.com/gateway/latest/policies-custom-overview |
| Flex Gateway — TLS (SSL-forwarding / mTLS) | https://docs.mulesoft.com/gateway/latest/flex-gateway-secure-api-with-mtls |
| MCP Simplified ABAC policy | (see Exchange — `mcp-simplified-abac`) |

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| All requests rejected (401) | No valid SVID presented, or the trust bundle URL is unreachable at load time. | Verify the calling workload is presenting a SVID in the correct header. Check gateway logs for the specific rejection reason. |
| `aud mismatch` rejection | The JWT-SVID `aud` claim does not include the configured `audience` value. | Ensure the SPIFFE runtime is issuing SVIDs with the correct audience for this gateway. |
| `token expired` rejection | The JWT-SVID `exp` claim is in the past. | The SPIFFE runtime must issue short-lived SVIDs (typically 1 hour) and rotate them before expiry. Check the runtime's rotation schedule. |
| `invalid spiffe id` rejection | The JWT `sub` or X.509 URI SAN is not a well-formed `spiffe://` ID. | Verify the SPIFFE runtime is configured to issue leaf SVIDs with a valid path component (e.g. `spiffe://example.com/service/name`, not just `spiffe://example.com`). |
| `trust domain not allowed` rejection | The SVID's trust domain is not in `trustDomainAllowlist`. | Add the trust domain to the allowlist, or leave the allowlist empty to accept any verified trust domain. |
| `x-ssl-client-verify` not `SUCCESS` | mTLS chain verification failed or the header is absent. | Verify mTLS is configured on the gateway and the calling workload presents a valid X.509-SVID during the TLS handshake. |
| Zero or multiple URI SANs (X.509) | The client certificate is not a valid X.509-SVID. | The SPIFFE specification requires exactly one URI SAN in the leaf certificate. Verify the SPIFFE runtime is issuing correctly formed certificates. |
| `kid not found in bundle` | The JWT-SVID was signed with a key not present in the cached trust bundle. | The bundle may be stale. Wait for `jwksCacheTtlSeconds` to expire and retry. If the key is genuinely absent, check the SPIFFE runtime's key publication. |
| Policy refuses to load | Both `propagateAsClaim` and `propagateAsHeader` are `false`, or `bundleJwksUrl` is missing for JWT-SVID. | Ensure at least one propagation option is enabled, and `bundleJwksUrl` + `audience` are set when `svidType` includes `jwt`. |
| Config change does not take effect immediately | The gateway polls for config updates. | Wait ~15–30 seconds after saving and retry. |
