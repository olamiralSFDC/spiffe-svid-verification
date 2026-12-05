# SPIFFE/SVID Verification

Workload identity verification at the gateway — authenticates the caller's SPIFFE SVID and exposes the verified `spiffe://` ID to the authorization layer.

## Overview

**SPIFFE/SVID Verification** implements the inbound workload identity layer for any proxy on the Omni Gateway — MCP, REST API, LLM, or HTTP. It operates at the HTTP layer and is protocol-agnostic: it does not inspect the request body or look for MCP-specific constructs. It verifies that the calling workload holds a valid [SPIFFE](https://spiffe.io) identity issued by a trusted authority, then propagates the verified `spiffe://` ID as a claim for the downstream authorization layer (e.g. MCP ABAC / Cedar).

The policy supports two SVID types, both converging on a verified `spiffe://` ID:

- **JWT-SVID** — a JSON Web Signature presented in a header (default: `Authorization: Bearer`). Verified against the SPIFFE trust bundle (a JWKS endpoint), with mandatory `aud`, `exp`, and a `sub` that must be a valid `spiffe://` ID.
- **X.509-SVID** — an mTLS client certificate. The `spiffe://` ID is the single URI Subject Alternative Name (SAN) in the leaf certificate, extracted from the gateway's SSL-forwarding headers after the mTLS handshake.

## Key capabilities

- **Dual SVID types** — accept JWT-SVID, X.509-SVID, or both on the same proxy instance
- **Trust bundle caching** — JWKS-based trust bundle is fetched, cached, and refreshed automatically; supports key rotation without policy redeployment
- **Trust domain allowlist** — restrict accepted identities to a named set of SPIFFE trust domains
- **Claim propagation** — the verified `spiffe://` ID is exposed as `principal.properties.claims.<claimName>` for downstream Cedar / MCP ABAC rules, enabling attribute-based access control keyed on workload identity
- **Optional header propagation** — also inject the verified ID as an upstream HTTP header for non-Cedar consumers or audit logging
- **Fail-closed** — absent, invalid, expired, or untrusted SVIDs are rejected; the policy never fails open
- **Safe rollout** — `observe` mode logs violations without blocking, for soak testing before enforcement

## Compatibility

| Proxy type | Compatible | Notes |
|---|---|---|
| MCP | ✅ | Full support |
| REST API | ✅ | Full support |
| LLM proxy | ✅ | Full support |
| A2A (v0.3 and v1) | ✅ | Full support — see note below |
| Any HTTP proxy | ✅ | Full support |

**A2A compatibility note:** The policy is compatible with both A2A v0.3 and v1 because it operates at the HTTP transport layer and does not inspect the A2A message body or agent card format. However, A2A commonly uses the `Authorization` header for OAuth bearer tokens. If the calling agent presents both an A2A OAuth token and a JWT-SVID in the same header, set `tokenSource: customHeader` and choose a distinct header name for the SVID (e.g. `x-spiffe-token`). X.509-SVID (mTLS) has no such conflict and is the recommended approach for A2A workloads in environments with a SPIFFE runtime.

## Scope and prerequisites

> **Scope:** Inbound, request phase. Protocol-agnostic — works on any proxy type (MCP, REST, LLM, HTTP). Authenticates the **caller's** workload identity only; does not gate resource-level or tool-level access (combine with an access control policy for that). Does not issue SVIDs — the calling workload must already hold a valid SVID from a SPIFFE-compliant runtime (e.g. SPIRE).

> **Prerequisites for JWT-SVID:** A reachable SPIFFE trust bundle endpoint (`bundleJwksUrl`). The calling workload must present a valid JWT-SVID in the configured header.

> **Prerequisites for X.509-SVID:** mTLS configured on the gateway so the client certificate is forwarded in `x-ssl-client-cert` and the verification result in `x-ssl-client-verify`. The calling workload must present a valid X.509-SVID during the TLS handshake.
