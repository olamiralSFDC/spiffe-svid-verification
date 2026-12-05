# SPIFFE/SVID Verification

Workload identity verification at the gateway — authenticates the caller's SPIFFE SVID and exposes the verified `spiffe://` ID to the authorization layer.

## Overview

**SPIFFE/SVID Verification** implements the inbound workload identity layer for MCP and API proxies. It verifies that the calling workload holds a valid [SPIFFE](https://spiffe.io) identity issued by a trusted authority, then propagates the verified `spiffe://` ID to the downstream authorization layer (e.g. MCP ABAC / Cedar) as a claim.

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

## Scope and prerequisites

> **Scope:** Inbound, request phase. Authenticates the **caller's** workload identity. Does not gate tool-level access (use MCP Simplified ABAC or the native MCP Access Control for that). Does not issue SVIDs — the calling workload must already hold a valid SVID from a SPIFFE-compliant runtime (e.g. SPIRE).

> **Prerequisites for JWT-SVID:** A reachable SPIFFE trust bundle endpoint (`bundleJwksUrl`). The calling workload must present a valid JWT-SVID in the configured header.

> **Prerequisites for X.509-SVID:** mTLS configured on the gateway so the client certificate is forwarded in `x-ssl-client-cert` and the verification result in `x-ssl-client-verify`. The calling workload must present a valid X.509-SVID during the TLS handshake.
