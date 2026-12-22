# SPIFFE/SVID Verification — custom Omni Gateway policy 

A **production-structured** MuleSoft Omni Gateway custom policy (Rust → WASM, built with the PDK) that
authenticates the **caller's workload identity** at the gateway by verifying a **SPIFFE SVID**, then exposes
the verified `spiffe://` ID to the authorization layer (MCP ABAC / Cedar). This is the gateway-side piece of
**workload identity** — the one trust scenario (Signature + Workload Identity, #34 scenario 6) not covered by
the stock policies.

> **Status: PROVEN.** Compiles to WASM; **35 native unit tests + 14 X.509-SVID in-process pdk-unit tests + 2 Docker
> integration suites against a real Flex Gateway** (JWT-SVID: 8 cases; X.509-SVID through **real mTLS**: 11 cases)
> all pass, consistently, via `make test`. JWT-SVID was also validated end-to-end on a live connected Flex 1.13.0
> gateway. This moves #34 scenario 6 from "achievable via custom policy" to
> **"proven via custom policy."** (Validated in our PoC lab, 2026-12-02.)

---

## What it does
A caller presents a **SPIFFE SVID** — either type — and the policy verifies it and extracts the `spiffe://` ID:

**JWT-SVID** (a JWS, default in the `Authorization: Bearer` header):
1. parses the JOSE header → reads `alg`/`kid`;
2. enforces an **algorithm allowlist** (anti-downgrade; `none` never accepted);
3. fetches the **SPIFFE trust bundle** (a JWKS at `bundleJwksUrl`), selecting keys with `use: jwt-svid`
   (cached, refreshed, rotation-aware, serve-stale-on-error — the proven JWKS path);
4. **verifies the signature** against the bundle key (via MuleSoft's own `pdk-jwt-lib`);
5. enforces the **mandatory `exp` and `aud`** claims (per the SPIFFE JWT-SVID spec);
6. requires the **`sub`** to be a valid `spiffe://` ID.

**X.509-SVID** (the mTLS client certificate of the TLS session):
1. the Flex listener (`tls` policy, `requireClientCertificate: true`, `trustedCA`) verifies the client cert at the
   TLS handshake — bad/missing certs never reach the policy;
2. the policy reads the **TLS-session attributes** (mTLS established + peer-cert URI SAN) — never request headers;
   any client-supplied `x-ssl-client-verify` / `x-ssl-client-cert` is **ignored and stripped**;
3. the URI SAN must be a well-formed `spiffe://` ID (no SAN / non-`spiffe://` is rejected).

Both paths then apply an optional **trust-domain allowlist** and propagate the verified ID. Anything absent /
malformed / wrong-alg / untrusted-key / expired / wrong-aud / non-spiffe / wrong-trust-domain is **rejected**
(fail-closed, HTTP 401 + JSON reason) when `enforcement: enforce`; in `observe` mode the violation is logged
but allowed (for rollout/soak).

## Why a separate policy (not merged with signature verification)
These are **different trust layers** (they are even separate rows in the customer's own #34 trust table):
- **Signature verification** proves the **server/publisher** is authentic (response-side / supply-chain).
- **SPIFFE/SVID** proves the **caller's workload identity** (inbound request-side).

They compose freely on one proxy but have independent config, lifecycles, and failure semantics — so they are
two policies. See `DESIGN.md` for the full rationale.

## Identity propagation (configurable — no RFC defines it)
The verified `spiffe://` ID is handed to the authorization layer. At least one channel must be enabled:
- **`propagateAsClaim`** (default **on**) → `principal.properties.claims.<claimName>` (default `spiffe_id`).
  This is the gateway's **internal auth context** — consumed by MCP ABAC / Cedar, **not** put on the wire.
  Safer default (the identity stays inside the trust boundary).
- **`propagateAsHeader`** (default **off**) → injects an HTTP header (default `x-spiffe-id`) toward the
  upstream. Opt-in, for non-Cedar consumers / logging. Both live tests confirmed the upstream receives the
  verified ID (`spiffe://bv.com.br/ns/payments/sa/checkout`).

## Scope (this build) and phase 2
- **Inbound, request-phase verification (DONE):** verify the SVID the caller presents. Both SVID types.
- **Audit response hook (DONE, optional):** `auditResponseHook` logs/echoes the verified ID on the response
  for traceability — **observability only, no decision impact** (the decision is final in the request phase).
- **Outbound "present-SVID-upstream" injection (PHASE 2, deferred):** minting/attaching an SVID when calling
  an upstream needs the SPIRE Workload API; WASM feasibility is unproven. Out of scope here.

## Config schema (`definition/gcl.yaml`)
| Property | Type | Default | Purpose |
|---|---|---|---|
| `svidType` | enum | `jwt` | `jwt`, `x509`, or `both` (JWT checked first) |
| `tokenSource` | enum | `bearer` | JWT-SVID location: `bearer` (Authorization) or `customHeader` |
| `tokenHeaderName` | string | `Authorization` | header when `tokenSource: customHeader` |
| `allowedAlgorithms` | string[] | `[ES256,ES384,RS256,RS384,RS512]` | accepted JWS `alg` (anti-downgrade) |
| `bundleJwksUrl` | service | — | SPIFFE trust bundle (JWKS); **required when `svidType` includes `jwt`** |
| `jwksCacheTtlSeconds` | int | 300 | trust-bundle cache TTL (SPIFFE refresh hint ≈ 5 min) |
| `jwksServeStaleOnError` | bool | true | use an expired cached bundle if a refetch fails (availability) |
| `audience` | string | — | required `aud`; **required when `svidType` includes `jwt`** |
| `trustDomainAllowlist` | string[] | `[]` | allowed trust domains (empty = any that verifies) |
| `enforcement` | enum | `enforce` | `enforce` (reject) or `observe` (log only) |
| `rejectStatusCode` | int | 401 | status on rejection |
| `propagateAsClaim` | bool | true | expose id as `claims.<claimName>` (internal auth ctx) |
| `claimName` | string | `spiffe_id` | claim name for the id |
| `propagateAsHeader` | bool | false | also inject the id as an HTTP header (on the wire) |
| `headerName` | string | `x-spiffe-id` | header name when `propagateAsHeader: true` |
| `auditResponseHook` | bool | false | log/echo the verified id on the response (observability only) |
| `auditResponseHeader` | string | `x-spiffe-id-verified` | response header for the audit hook |

## Build / test
```bash
# one-time toolchain (see "Toolchain gotchas" below)
rustup toolchain install 1.97.0 && rustup target add --toolchain 1.97.0 wasm32-wasip1
cargo install --locked cargo-generate@0.22.0
anypoint-cli-v4 plugins:install anypoint-pdk-plugin        # needs the cafile fix below
make setup                                                 # installs cargo-anypoint + llvm-cov

make gen-keys       # generate throwaway test keys + mTLS PKI + mint signed JWT fixtures
make build          # compile the policy to WASM (target/wasm32-wasip1/release/*.wasm)
cargo +1.97.0 test --lib               # native crypto/logic unit tests (35)
cargo +1.97.0 test --test x509_svid    # X.509-SVID in-process pdk-unit tests (14)
make test                              # everything, serially, incl. the two Docker suites (JWT-SVID 8 cases, real-mTLS X.509 11 cases)
```

> **Integration test entry point: `make test`.** The Docker suites (`tests/jwt_svid.rs`, `tests/x509_mtls.rs`)
> need pre-generated test material — `make test` generates it (`gen-test-keys.sh`, `gen-mtls-certs.sh`,
> `mint_fixtures`) and runs the tests **serially** (`--test-threads=1`). Each suite starts ONE Flex container,
> waits until its listeners actually answer, and retries only connection-level errors (never an HTTP status).
> Do **not** run `cargo test --test jwt_svid` directly on a clean checkout: the fixtures will be absent.

> **CI:** `.github/workflows/test.yml` runs `cargo fmt --check`, `cargo clippy --lib` and `make test` on every push/PR.

> **First run must create test material.** The signing **private** keys and the throwaway mTLS PKI
> (`tests/mtls/`, 2-day validity) are test-only and are **not shipped**. `make gen-keys` creates them and
> re-mints the JWT-SVID / bundle fixtures; `make test` also does this automatically if the material is missing.
> Never reuse these keys.

### Regenerate fixtures (if keys change)
```bash
./gen-test-keys.sh                  # new EC/RSA keypairs in tests/keys/
./gen-mtls-certs.sh                 # new throwaway mTLS PKI (CA, server cert, SVID client certs) in tests/mtls/
cargo run --example mint_fixtures   # re-mint tests/fixtures/{svid-*.jwt, bundle*.json}
```

## Test evidence (2026-12-02)
**Native (`cargo +1.97.0 test --lib`):** 35 passed — SPIFFE ID validation, trust-domain parsing, JWK→PEM
round-trips, key-selection by `kid`/`use`, JWS/claim rules.

**X.509-SVID in-process (`cargo +1.97.0 test --test x509_svid`, pdk-unit):** 14 passed — mTLS session with a
valid SVID / no mTLS session / no URI SAN / non-spiffe URI / trust-domain allow+deny / observe mode / claim and
header propagation / **forged `x-ssl-client-*` headers ignored and stripped**.

**X.509-SVID through real mTLS (`tests/x509_mtls.rs`, real Flex 1.13.0 in Docker, `make test`):** 11 cases on three
real https listeners (`tls` policy):
| Case | Result |
|---|---|
| valid SVID (required-mTLS listener), with and without forged `x-ssl-client-*` headers | **202**, identity forwarded, forged headers **not** forwarded upstream |
| no client cert + forged `x-ssl-client-verify: SUCCESS` / `x-ssl-client-cert` (required listener) | **TLS handshake refused** |
| SVID signed by an untrusted CA | **TLS handshake refused** |
| CA-signed cert without URI SAN / with an `https://` URI SAN | **401** |
| listener with `requireClientCertificate: false`: no cert + forged headers; even a valid cert | **401** (fail closed: policy sees no mTLS session) |
| valid SVID, trust domain not in allowlist | **401** |

Mutation check: disabling the header stripping makes the "forged headers" case fail (the upstream receives them).

**JWT-SVID integration (real `mulesoft/flex-gateway` in Docker, `make test`):** 8 passed —
| Case | Input | Result |
|---|---|---|
| valid JWT-SVID | ES256, `sub=spiffe://…`, in-date, right `aud`, trusted bundle key | **202** (reaches upstream) |
| untrusted key | bundle serves a different key under the `kid` | **401** |
| rotated `kid` | SVID + bundle both under `td-key-2` | **202** |
| expired / wrong-aud / non-spiffe sub / wrong-`use` key / no token | — | **401** |

**Live, connected gateway (Flex 1.13.0):** JWT-SVID **8/8** end-to-end, with identity propagation confirmed —
the upstream received `x-spiffe-id: spiffe://bv.com.br/ns/payments/sa/checkout`. X.509-SVID is validated through
real mTLS in the Docker suite above. Fixtures are **real ES256-signed tokens and real openssl certificates**.

### What round-2 review changed for X.509-SVID
Self-managed Flex 1.13.0 **neither sets nor strips** `x-ssl-client-verify` / `x-ssl-client-cert` (those headers
belong to Managed Omni Gateway's "Forward SSL Session"). The first versions trusted them, which a caller could
forge. The policy now reads the identity from the TLS session itself and strips client copies.

## Toolchain gotchas (carried for the handoff)
1. **Rust version window.** `cargo-anypoint` 1.11 needs rustc **≥1.97**; newer Rust has a `wasm32-wasip1`
   linker regression (`duplicate symbol: _initialize`). Pin **1.97.0** via `rust-toolchain.toml`.
2. **Corporate TLS / cert interception.** The CLI's spawned `yarn`/`cargo` fetches fail with *"unable to get
   local issuer certificate"* until pointed at a CA bundle: `yarn config set cafile <roots.pem>`,
   `export CARGO_HTTP_CAINFO=<pem>`, `NODE_EXTRA_CA_CERTS=<pem>`
   (export macOS roots with `security find-certificate -a -p … > roots.pem`).
3. **PDK plugin name** is `anypoint-pdk-plugin` (installed via `anypoint-cli-v4 plugins:install`).
4. **`pdk-jwt-lib`** supports **RSA (256/384/512)** and **ECDSA (ES256/384)** — not ES512/P-521, not EdDSA.
   So `ES512` is excluded from the alg allowlist and defaults.
5. **X.509-SVID requires mTLS terminated at Flex itself:** the `tls` policy with `requireClientCertificate: true`
   and `trustedCA` = the SPIFFE CA ([policies-included-tls](https://docs.mulesoft.com/gateway/latest/policies-included-tls),
   [local-tls-config](https://docs.mulesoft.com/gateway/latest/local-tls-config)). The policy never trusts
   `x-ssl-client-*` headers. Only the first URI SAN is visible to a policy, so "exactly one URI SAN" is
   guaranteed by the issuing CA (keep `trustedCA` limited to SPIFFE issuers).
6. **Behind a TLS-terminating load balancer** the client cert never reaches Flex → every X.509 request is
   rejected (fail closed). Terminate mTLS at Flex, or use JWT-SVID.

## Security notes
- **Fail-closed by default** (invalid config → won't load; missing/bad SVID → reject in enforce mode).
- **Demo keys only.** `tests/keys/*private*.pem` and `tests/mtls/` are throwaway and gitignored.
  The generated `registration.yaml` (gateway connection token) is gitignored — never commit/share it.
- Algorithm allowlist defends against alg-confusion/downgrade; the trust-domain allowlist restricts which
  SPIFFE trust domains are accepted; claim-based propagation keeps the identity inside the trust boundary.

## Files
| Path | What |
|---|---|
| `DESIGN.md` | Design rationale (two-policy split, inbound/response-hook, propagation, phase 2). |
| `definition/gcl.yaml` | Policy config schema (→ generates `src/generated/config.rs`). |
| `src/lib.rs` | Policy implementation (request/response filters, both SVID flows). |
| `src/spiffe.rs` | SPIFFE ID validation and trust-domain parsing. |
| `src/jwk.rs` | JWK→PEM + JWKS fetch/cache/rotation + `use:jwt-svid` key selection. |
| `tests/x509_svid.rs` | X.509-SVID in-process pdk-unit tests. |
| `tests/jwt_svid.rs` | JWT-SVID integration suite (one real Flex, 4 listeners + mock backend). |
| `tests/x509_mtls.rs` | X.509-SVID integration suite through real mTLS (one real Flex, 3 https listeners). |
| `tests/keys/`, `tests/fixtures/`, `examples/mint_fixtures.rs` | Test keys, SVID/bundle fixtures, and the minter. |
| `gen-test-keys.sh`, `gen-mtls-certs.sh` | Regenerate throwaway keys + mTLS PKI. |
| `rust-toolchain.toml` | Pins Rust 1.97.0 (see gotcha #1). |

## Release

To submit this policy to Anypoint Exchange (P4A), tag a release and pin the `source_ref` in the submission to that tag — do **not** leave it pointing at `main`, which is a moving target.

```bash
git tag v1.0.1
git push origin v1.0.1
```

Then in your P4A / `anypoint-pdk-plugin` submission, set:

```yaml
source_ref: v1.0.1   # pin to the tag, not main
```

The tag is immutable: reviewers and future builds will always build exactly this source tree.

## Official docs
- PDK — https://docs.mulesoft.com/pdk/latest/policies-pdk-overview
- Custom policies on Omni Gateway — https://docs.mulesoft.com/gateway/latest/policies-custom-overview
- SPIFFE / SVID spec — https://github.com/spiffe/spiffe/tree/main/standards
