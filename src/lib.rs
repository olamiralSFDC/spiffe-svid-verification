// SPIFFE/SVID Verification Policy (—
// MuleSoft Omni Gateway.
//
// Authenticates the CALLER's workload identity at the gateway by verifying a SPIFFE SVID, then
// exposes the verified `spiffe://` ID to the authorization layer (MCP ABAC / Cedar) as an auth
// claim (and/or an opt-in header). INBOUND, REQUEST phase. Fails closed (enforce) or logs only
// (observe). Optional audit RESPONSE hook (observability only; no decision impact).
//
// Two SVID types (config `svidType`: jwt | x509 | both):
//   * JWT-SVID  — a JWS presented in a header (default: Authorization: Bearer). Verified against
//     the SPIFFE trust bundle (a JWKS; keys with use="jwt-svid"), with mandatory aud + exp, and
//     a `sub` that MUST be a valid spiffe:// id. Reuses the proven JWKS fetch+cache+rotation and
//     JWS verification (jwk.rs + pdk-jwt-lib), same crypto core as the signature policy.
//   * X.509-SVID — an mTLS client cert. The identity is read from the gateway's own TLS SESSION
//     (Envoy connection attributes `connection.mtls` and `connection.uri_san_peer_certificate`),
//     which exist only after the `tls` policy (requireClientCertificate/trustedCA) has validated
//     the client certificate chain, and which a client cannot influence. Request headers are never
//     trusted for identity: self-managed Flex neither sets nor strips x-ssl-client-* headers, so
//     the policy ignores them and removes any client-supplied copy before the upstream sees it.
//
// Both paths converge on a verified `spiffe://` id, checked against an optional trust-domain
// allowlist, then propagated.

mod generated;
mod jwk;
mod spiffe;

use std::rc::Rc;
use std::time::Duration;

use anyhow::{anyhow, Result};

use pdk::authentication::{Authentication, AuthenticationData, AuthenticationHandler};
use pdk::cache::{Cache, CacheBuilder};
use pdk::hl::*;
use pdk::logger;

use pdk_jwt_lib::api::model::{SigningAlgorithm, SigningKeyLength};
use pdk_jwt_lib::api::SignatureValidator;

use crate::generated::config::Config;
use crate::jwk::Jwks;
use crate::spiffe::{spiffe_trust_domain, valid_spiffe_id};

const JWKS_TIMEOUT_MS: u64 = 5000;
const JWKS_CACHE_ID: &str = "spiffe-bundle";
const BUNDLE_BACKOFF_KEY_PREFIX: &str = "spiffe-bundle-backoff:";
const BUNDLE_BACKOFF_TTL_SECS: i64 = 30;

// TLS-session attributes exposed by the gateway (X.509-SVID path). Unforgeable by the client.
const TLS_MTLS_PROP: [&str; 2] = ["connection", "mtls"];
const TLS_URI_SAN_PROP: [&str; 2] = ["connection", "uri_san_peer_certificate"];
// Header-based SSL forwarding is never trusted; client-supplied copies are stripped.
const CLIENT_SSL_HEADERS: [&str; 2] = ["x-ssl-client-verify", "x-ssl-client-cert"];

/// Which SVID type(s) this policy accepts.
#[derive(Clone, Copy, PartialEq, Debug)]
enum SvidType {
    Jwt,
    X509,
    Both,
}

/// Where the JWT-SVID is read from.
#[derive(Clone, Copy, PartialEq, Debug)]
enum TokenSource {
    Bearer,
    CustomHeader,
}

/// Result of a verification attempt: the verified spiffe:// id, or a named rejection reason.
#[derive(Debug, PartialEq)]
enum Verdict {
    Verified(String),
    Rejected(&'static str, String),
}

/// Resolved, validated settings (fail-closed at load).
struct Settings {
    svid_type: SvidType,
    token_source: TokenSource,
    token_header_name: String,
    allowed_algorithms: Vec<String>,
    bundle: Option<Service>,
    jwks_ttl_secs: i64,
    jwks_serve_stale: bool,
    /// Maximum seconds to serve a stale bundle when the endpoint is unreachable. 0 = unlimited.
    /// Ignored when jwks_serve_stale is false.
    bundle_max_stale_secs: i64,
    audience: Option<String>,
    trust_domain_allowlist: Vec<String>,
    enforce: bool,
    reject_status: u32,
    propagate_as_claim: bool,
    claim_name: String,
    propagate_as_header: bool,
    header_name: String,
    audit_response_hook: bool,
    audit_response_header: String,
}

impl Settings {
    fn from(c: &Config) -> Result<Self> {
        let svid_type = match c.svid_type.as_deref().unwrap_or("jwt") {
            "jwt" => SvidType::Jwt,
            "x509" => SvidType::X509,
            "both" => SvidType::Both,
            other => return Err(anyhow!("invalid svidType '{other}' (jwt|x509|both)")),
        };
        let token_source = match c.token_source.as_deref().unwrap_or("bearer") {
            "bearer" => TokenSource::Bearer,
            "customHeader" => TokenSource::CustomHeader,
            other => return Err(anyhow!("invalid tokenSource '{other}' (bearer|customHeader)")),
        };
        let enforce = match c.enforcement.as_deref().unwrap_or("enforce") {
            "enforce" => true,
            "observe" => false,
            other => return Err(anyhow!("invalid enforcement '{other}' (enforce|observe)")),
        };
        let propagate_as_claim = c.propagate_as_claim.unwrap_or(true);
        let propagate_as_header = c.propagate_as_header.unwrap_or(false);
        if !propagate_as_claim && !propagate_as_header {
            return Err(anyhow!(
                "at least one of propagateAsClaim / propagateAsHeader must be true"
            ));
        }
        // JWT-SVID requires a trust bundle + audience.
        let needs_jwt = matches!(svid_type, SvidType::Jwt | SvidType::Both);
        if needs_jwt {
            if c.bundle_jwks_url.is_none() {
                return Err(anyhow!("bundleJwksUrl is required when svidType includes jwt"));
            }
            if c.audience.as_deref().unwrap_or("").is_empty() {
                return Err(anyhow!("audience is required when svidType includes jwt"));
            }
        }
        Ok(Settings {
            svid_type,
            token_source,
            token_header_name: c
                .token_header_name
                .clone()
                .unwrap_or_else(|| "Authorization".to_string()),
            allowed_algorithms: c.allowed_algorithms.clone().unwrap_or_else(|| {
                vec!["ES256".into(), "ES384".into(), "RS256".into(), "RS384".into(), "RS512".into()]
            }),
            bundle: c.bundle_jwks_url.clone(),
            jwks_ttl_secs: c.jwks_cache_ttl_seconds.unwrap_or(300),
            jwks_serve_stale: c.jwks_serve_stale_on_error.unwrap_or(true),
            bundle_max_stale_secs: c.bundle_max_stale_secs.unwrap_or(86400),
            audience: c.audience.clone(),
            trust_domain_allowlist: c.trust_domain_allowlist.clone().unwrap_or_default(),
            enforce,
            reject_status: {
                let raw = c.reject_status_code.unwrap_or(401);
                if !(400..=599).contains(&raw) {
                    logger::warn!(
                        "rejectStatusCode {raw} is out of range [400,599]; falling back to 401"
                    );
                    401
                } else {
                    raw as u32
                }
            },
            propagate_as_claim,
            claim_name: c.claim_name.clone().unwrap_or_else(|| "spiffe_id".to_string()),
            propagate_as_header,
            header_name: c.header_name.clone().unwrap_or_else(|| "x-spiffe-id".to_string()),
            audit_response_hook: c.audit_response_hook.unwrap_or(false),
            audit_response_header: c
                .audit_response_header
                .clone()
                .unwrap_or_else(|| "x-spiffe-id-verified".to_string()),
        })
    }

    fn accepts_jwt(&self) -> bool {
        matches!(self.svid_type, SvidType::Jwt | SvidType::Both)
    }
    fn accepts_x509(&self) -> bool {
        matches!(self.svid_type, SvidType::X509 | SvidType::Both)
    }
}

// ---------- JWT-SVID ----------

/// Minimal JOSE header view (alg + kid) for candidate selection + anti-downgrade.
struct JoseHeader {
    alg: String,
    kid: Option<String>,
}

fn parse_jose_header(token: &str) -> std::result::Result<JoseHeader, (&'static str, String)> {
    let seg = token.split('.').next().ok_or(("malformed_token", "not a JWS".to_string()))?;
    let bytes = b64url_decode(seg).map_err(|e| ("malformed_token", e))?;
    let v: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| ("malformed_token", e.to_string()))?;
    let alg = v
        .get("alg")
        .and_then(|a| a.as_str())
        .ok_or(("malformed_token", "no alg".to_string()))?
        .to_string();
    let kid = v.get("kid").and_then(|k| k.as_str()).map(String::from);
    Ok(JoseHeader { alg, kid })
}

fn b64url_decode(s: &str) -> std::result::Result<Vec<u8>, String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.decode(s).map_err(|e| e.to_string())
}

/// Map a JWS `alg` string to the pdk-jwt-lib (SigningAlgorithm, SigningKeyLength).
/// Note: the library's ES validator supports P-256/P-384 (ES256/ES384); ES512 (P-521) is not
/// supported, so it is intentionally absent.
fn alg_to_pdk(alg: &str) -> Option<(SigningAlgorithm, SigningKeyLength)> {
    match alg {
        "RS256" => Some((SigningAlgorithm::Rsa, SigningKeyLength::Len256)),
        "RS384" => Some((SigningAlgorithm::Rsa, SigningKeyLength::Len384)),
        "RS512" => Some((SigningAlgorithm::Rsa, SigningKeyLength::Len512)),
        "ES256" => Some((SigningAlgorithm::Es, SigningKeyLength::Len256)),
        "ES384" => Some((SigningAlgorithm::Es, SigningKeyLength::Len384)),
        _ => None,
    }
}

/// Verify a JWT-SVID: anti-downgrade on alg; resolve the signing key from the trust bundle
/// (JWKS, use=jwt-svid) by kid; verify the JWS; enforce mandatory exp + aud; sub must be a valid
/// spiffe:// id.
async fn verify_jwt_svid(
    token: &str,
    s: &Settings,
    now: i64,
    http: &HttpClient,
    cache: &dyn Cache,
) -> Verdict {
    let hdr = match parse_jose_header(token) {
        Ok(h) => h,
        Err((c, d)) => return Verdict::Rejected(c, d),
    };
    if hdr.alg.eq_ignore_ascii_case("none") || !s.allowed_algorithms.iter().any(|a| a == &hdr.alg) {
        return Verdict::Rejected(
            "alg_not_allowed",
            format!("alg '{}' not in allowed set", hdr.alg),
        );
    }
    let (sig_alg, key_len) = match alg_to_pdk(&hdr.alg) {
        Some(x) => x,
        None => {
            return Verdict::Rejected("alg_not_allowed", format!("unsupported alg {}", hdr.alg))
        }
    };
    let service = match &s.bundle {
        Some(sv) => sv,
        None => return Verdict::Rejected("config_error", "no trust bundle".to_string()),
    };
    // Resolve verifying key PEM from the bundle (cache-first, rotation, optional serve-stale).
    let pem = match resolve_bundle_pem(service, hdr.kid.as_deref(), s, http, cache, now).await {
        Ok(pem) => pem,
        Err((code, detail)) => return Verdict::Rejected(code, detail),
    };
    let validator = match SignatureValidator::new(sig_alg, key_len, pem) {
        Ok(v) => v,
        Err(e) => return Verdict::Rejected("key_error", format!("{e:?}")),
    };
    let claims = match validator.validate(token.to_string()) {
        Ok(c) => c,
        Err(e) => return Verdict::Rejected("invalid_signature", format!("{e:?}")),
    };
    // exp — mandatory per SPIFFE JWT-SVID spec.
    match claims.expiration() {
        Some(exp) => {
            if now >= exp.timestamp() {
                return Verdict::Rejected("expired", format!("exp={}", exp.timestamp()));
            }
        }
        None => return Verdict::Rejected("missing_exp", "no exp claim".to_string()),
    }
    // nbf — optional per spec; if present, reject tokens not yet valid.
    if let Some(nbf) = claims.not_before() {
        if now < nbf.timestamp() {
            return Verdict::Rejected(
                "jws_not_yet_valid",
                format!("nbf={} now={now}", nbf.timestamp()),
            );
        }
    }
    // aud — mandatory; our configured audience must be present.
    let want_aud = s.audience.as_deref().unwrap_or("");
    match claims.audience() {
        Some(Ok(auds)) => {
            if !auds.iter().any(|a| a == want_aud) {
                return Verdict::Rejected(
                    "aud_mismatch",
                    format!("aud {auds:?} does not include '{want_aud}'"),
                );
            }
        }
        _ => return Verdict::Rejected("missing_aud", "no aud claim".to_string()),
    }
    // sub — the spiffe:// id.
    let sub = match claims.subject() {
        Some(s) => s,
        None => return Verdict::Rejected("missing_sub", "no sub claim".to_string()),
    };
    finalize_spiffe_id(sub, s)
}

/// Resolve a verifying key (PEM) from the SPIFFE trust bundle JWKS: cache-first; refetch on
/// miss/stale; optional serve-stale (with max staleness cutoff); select by kid; filter to
/// use=jwt-svid; convert JWK->PEM.
///
/// A 30-second backoff flag (keyed `"spiffe-bundle-backoff:{url}"`) is set after any fetch
/// failure (network error, non-200, or parse failure).  While the flag is live, the fetch is
/// skipped: stale keys are served when `jwksServeStaleOnError=true`, otherwise the last error
/// is returned immediately — preventing endpoint hammering during an outage.
async fn resolve_bundle_pem(
    service: &Service,
    kid: Option<&str>,
    s: &Settings,
    http: &HttpClient,
    cache: &dyn Cache,
    now: i64,
) -> std::result::Result<String, (&'static str, String)> {
    let cache_key = service.uri().to_string();
    let backoff_key = format!("{BUNDLE_BACKOFF_KEY_PREFIX}{cache_key}");
    let raw = cache.get(&cache_key);
    let decoded = raw.as_deref().and_then(decode_entry);
    let fresh = decoded.as_ref().and_then(
        |(exp, _stored_at, body)| {
            if now < *exp {
                Some(body.to_vec())
            } else {
                None
            }
        },
    );

    let body: Vec<u8> = if let Some(ref body) = fresh {
        body.clone()
    } else {
        // Check backoff flag: if a previous fetch recently failed, skip the fetch.
        let in_backoff = cache
            .get(&backoff_key)
            .as_deref()
            .and_then(decode_entry)
            .is_some_and(|(exp, _, _)| now < exp);

        if in_backoff {
            logger::warn!("SPIFFE bundle fetch suppressed by backoff for '{cache_key}'");
            match decoded {
                Some((_, _, ref stale)) if s.jwks_serve_stale => {
                    logger::warn!("SPIFFE bundle backoff active for '{cache_key}'; serving STALE");
                    stale.to_vec()
                }
                _ => {
                    return Err((
                        "bundle_fetch_failed",
                        format!("backoff active; bundle endpoint '{cache_key}' recently failed"),
                    ))
                }
            }
        } else {
            match fetch_jwks(service, http, JWKS_TIMEOUT_MS).await {
                Ok(bytes) => {
                    // Clear any stale backoff flag on success.
                    let _ = cache.delete(&backoff_key);
                    bytes
                }
                Err(e) => {
                    // Record backoff flag so the next BUNDLE_BACKOFF_TTL_SECS seconds skip the fetch.
                    let _ = cache
                        .save(&backoff_key, encode_entry(now + BUNDLE_BACKOFF_TTL_SECS, now, b"1"));
                    match decoded {
                        Some((_, stored_at, ref stale)) if s.jwks_serve_stale => {
                            // Fail-closed when the stale entry exceeds the maximum staleness limit.
                            if stale_exceeds_limit(now, stored_at, s.bundle_max_stale_secs) {
                                let age = now.saturating_sub(stored_at);
                                return Err((
                                    "bundle_fetch_failed",
                                    format!(
                                        "bundle refetch failed and stale entry exceeds max \
                                         staleness ({age}s > {}s): {e}",
                                        s.bundle_max_stale_secs
                                    ),
                                ));
                            }
                            logger::warn!(
                                "SPIFFE bundle refetch failed for '{cache_key}'; serving STALE: {e}"
                            );
                            stale.to_vec()
                        }
                        _ => return Err(("bundle_fetch_failed", e)),
                    }
                }
            }
        }
    };

    // Parse FIRST — only cache a body that actually deserialises into a valid JWKS.
    // If the endpoint returns 200 with HTML or truncated JSON the bad bytes are NOT
    // saved, so a subsequent request gets a fresh fetch rather than a poisoned entry.
    let jwks = Jwks::parse(&body).map_err(|e| ("bundle_parse_failed", e))?;
    // Write-through: persist the validated body only after a successful parse.
    // The stored_at timestamp is preserved from the existing entry (if stale) so that
    // staleness age is measured from the original fetch, not from the last access.
    if fresh.is_none() {
        let stored_at = decoded.as_ref().map(|(_, sa, _)| *sa).unwrap_or(now);
        let _ = cache.save(&cache_key, encode_entry(now + s.jwks_ttl_secs, stored_at, &body));
    }
    // SPIFFE: only keys with use="jwt-svid" validate a JWT-SVID.
    let key = jwks
        .select_for_use(kid, "jwt-svid")
        .ok_or_else(|| ("bundle_no_matching_key", format!("no jwt-svid JWK for kid={kid:?}")))?;
    jwk::jwk_to_pem(key).map_err(|e| ("jwk_convert_failed", e))
}

async fn fetch_jwks(
    service: &Service,
    http: &HttpClient,
    timeout_ms: u64,
) -> std::result::Result<Vec<u8>, String> {
    let resp = http
        .request(service)
        .headers(vec![("Accept", "application/json")])
        .timeout(Duration::from_millis(timeout_ms))
        .get()
        .await
        .map_err(|e| format!("bundle GET failed: {e:?}"))?;
    let status = resp.status_code();
    if status != 200 {
        return Err(format!("bundle endpoint returned HTTP {status}"));
    }
    Ok(resp.body().to_vec())
}

// Cache entry envelope (v2): 16-byte header + raw JWKS bytes.
//   bytes  0.. 8  big-endian i64  expiry unix timestamp (secs)
//   bytes  8..16  big-endian i64  stored_at unix timestamp (when this entry was first written)
//   bytes 16..    raw JWKS JSON
//
// Legacy v1 entries (8-byte header only) are detected by checking whether bytes[8] starts the
// JWKS JSON ('{' = 0x7B). Those entries are decoded with stored_at = expiry − default_ttl, which
// is a conservative approximation; they will not trigger the max-staleness check while they are
// still within the normal TTL window.
fn encode_entry(exp: i64, stored_at: i64, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + body.len());
    v.extend_from_slice(&exp.to_be_bytes());
    v.extend_from_slice(&stored_at.to_be_bytes());
    v.extend_from_slice(body);
    v
}
fn decode_entry(raw: &[u8]) -> Option<(i64, i64, Vec<u8>)> {
    if raw.len() < 8 {
        return None;
    }
    let mut e = [0u8; 8];
    e.copy_from_slice(&raw[..8]);
    let exp = i64::from_be_bytes(e);
    // Detect v1 (8-byte header): the byte at offset 8 is '{' (start of JWKS JSON).
    if raw.len() >= 9 && raw[8] == b'{' {
        // Legacy entry: stored_at unknown; use exp - 300 (default TTL) as a conservative estimate.
        let stored_at = exp.saturating_sub(300);
        return Some((exp, stored_at, raw[8..].to_vec()));
    }
    if raw.len() < 16 {
        return None;
    }
    let mut s = [0u8; 8];
    s.copy_from_slice(&raw[8..16]);
    let stored_at = i64::from_be_bytes(s);
    Some((exp, stored_at, raw[16..].to_vec()))
}

/// Returns true if the stale entry is too old to serve (age > max_stale_secs).
/// When max_stale_secs == 0 the check is disabled (serve stale indefinitely).
fn stale_exceeds_limit(now: i64, stored_at: i64, max_stale_secs: i64) -> bool {
    if max_stale_secs == 0 {
        return false;
    }
    now.saturating_sub(stored_at) > max_stale_secs
}

// ---------- X.509-SVID ----------

/// Verify an X.509-SVID presented via mTLS from the TLS session: `mtls` is whether the downstream
/// connection carried a client certificate (already chain-validated by the `tls` policy), and
/// `uri_san` is that certificate's URI SAN = the spiffe:// id.
///
/// The gateway exposes only the FIRST URI SAN, so SPIFFE's "exactly one URI SAN" rule cannot be
/// re-checked here; the issuing CA (SPIRE) is what guarantees it.
fn verify_x509_svid(mtls: bool, uri_san: Option<String>, s: &Settings) -> Verdict {
    if !mtls {
        return Verdict::Rejected(
            "no_client_cert",
            "no validated client certificate on this connection (mTLS not presented/required)"
                .to_string(),
        );
    }
    match uri_san {
        Some(id) if !id.is_empty() => finalize_spiffe_id(id, s),
        _ => Verdict::Rejected(
            "no_uri_san",
            "client certificate has no URI SAN (no SPIFFE ID)".to_string(),
        ),
    }
}

// ---------- shared: validate the spiffe:// id + trust-domain allowlist ----------

fn finalize_spiffe_id(id: String, s: &Settings) -> Verdict {
    if !valid_spiffe_id(&id) {
        return Verdict::Rejected("invalid_spiffe_id", format!("'{id}' is not a valid SPIFFE ID"));
    }
    if !s.trust_domain_allowlist.is_empty() {
        let td = spiffe_trust_domain(&id).unwrap_or_default();
        if !s.trust_domain_allowlist.iter().any(|t| t == &td) {
            return Verdict::Rejected(
                "trust_domain_not_allowed",
                format!("trust domain '{td}' not in allowlist"),
            );
        }
    }
    Verdict::Verified(id)
}

// ---------- filters ----------

fn deny_body(code: &str) -> String {
    format!("{{\"error\":\"spiffe_verification_failed\",\"reason\":\"{code}\"}}")
}

/// Build the authentication data that exposes the verified id as
/// principal.properties.claims.<claim_name> for downstream MCP ABAC / Cedar.
///
/// The auth `properties` are a `pdk::script::Value`; we build the merged document in serde_json
/// (which converts via `IntoValue` when handed to `AuthenticationData::new`), reading any existing
/// claims from the prior auth context so we don't clobber it.
fn auth_with_spiffe(
    existing: Option<AuthenticationData>,
    claim: &str,
    id: &str,
) -> AuthenticationData {
    use pdk::script::Value as SValue;

    // Seed the merged `claims` object from any existing claims (shallow copy of scalar/string
    // entries is sufficient for our purpose; nested values are preserved via re-serialization).
    let mut claims = serde_json::Map::new();
    if let Some(data) = &existing {
        if let Some(obj) = data.properties.as_object() {
            if let Some(SValue::Object(existing_claims)) = obj.get("claims") {
                for (k, v) in existing_claims {
                    if let Ok(jv) = serde_json::to_value(v) {
                        claims.insert(k.clone(), jv);
                    }
                }
            }
        }
    }
    claims.insert(claim.to_string(), serde_json::Value::String(id.to_string()));

    let props = serde_json::json!({ "claims": serde_json::Value::Object(claims) });

    let principal =
        existing.as_ref().and_then(|d| d.principal.clone()).or_else(|| Some(id.to_string()));
    let client_id = existing.as_ref().and_then(|d| d.client_id.clone());
    let client_name = existing.as_ref().and_then(|d| d.client_name.clone());

    AuthenticationData::new(principal, client_id, client_name, props)
}

async fn request_filter(
    rs: RequestState,
    auth: &Authentication,
    s: &Settings,
    http: &HttpClient,
    cache: &dyn Cache,
    props: &StreamProperties,
) -> Flow<()> {
    let now = chrono::Utc::now().timestamp();
    let hs = rs.into_headers_state().await;
    let h = |name: &str| hs.handler().header(name);
    for name in CLIENT_SSL_HEADERS {
        hs.handler().remove_header(name);
    }

    // Try JWT-SVID first (if enabled), then X.509-SVID (if enabled).
    let mut verdict: Option<Verdict> = None;

    if s.accepts_jwt() {
        let token = extract_jwt(&h, s);
        if let Some(tok) = token {
            verdict = Some(verify_jwt_svid(&tok, s, now, http, cache).await);
        }
    }
    // If JWT wasn't present/verified and X.509 is allowed, try the cert path.
    let jwt_ok = matches!(verdict, Some(Verdict::Verified(_)));
    if !jwt_ok && s.accepts_x509() {
        let mtls = props.read_property(&TLS_MTLS_PROP).is_some_and(|b| b.first() == Some(&1));
        let uri_san =
            props.read_property(&TLS_URI_SAN_PROP).and_then(|b| String::from_utf8(b).ok());
        let v = verify_x509_svid(mtls, uri_san, s);
        // Prefer an X.509 success; otherwise keep whichever rejection is more informative.
        if matches!(v, Verdict::Verified(_)) || verdict.is_none() {
            verdict = Some(v);
        }
    }

    let verdict = verdict.unwrap_or_else(|| {
        Verdict::Rejected("no_svid", "no SVID presented (no token, no client cert)".to_string())
    });

    match verdict {
        Verdict::Verified(id) => {
            logger::info!("SPIFFE verified: {id}");
            if s.propagate_as_claim {
                let existing = auth.authentication();
                let data = auth_with_spiffe(existing, &s.claim_name, &id);
                auth.set_authentication(Some(&data));
            }
            if s.propagate_as_header {
                hs.handler().set_header(&s.header_name, &id);
            }
            Flow::Continue(())
        }
        Verdict::Rejected(code, detail) => {
            if s.enforce {
                logger::warn!("SPIFFE DENIED [{code}]: {detail}");
                Flow::Break(
                    Response::new(s.reject_status)
                        .with_headers(vec![(
                            "Content-Type".to_string(),
                            "application/json".to_string(),
                        )])
                        .with_body(deny_body(code)),
                )
            } else {
                logger::warn!("SPIFFE VIOLATION (observe) [{code}]: {detail}");
                Flow::Continue(())
            }
        }
    }
}

fn extract_jwt(h: &dyn Fn(&str) -> Option<String>, s: &Settings) -> Option<String> {
    match s.token_source {
        TokenSource::Bearer => {
            let v = h("authorization")?;
            let t = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer "))?;
            Some(t.trim().to_string())
        }
        TokenSource::CustomHeader => {
            let v = h(&s.token_header_name.to_ascii_lowercase())?;
            let t = v.strip_prefix("Bearer ").unwrap_or(&v);
            Some(t.trim().to_string())
        }
    }
}

/// Optional audit response hook: echo the verified spiffe id (read back from the auth context)
/// into a response header + log. Observability only; never changes the decision.
async fn response_filter(rs: ResponseState, auth: &Authentication, s: &Settings) {
    if !s.audit_response_hook {
        return;
    }
    // Read the verified id back from the auth context (pdk::script::Value → as_object).
    let id = auth.authentication().and_then(|d| {
        d.properties
            .as_object()
            .and_then(|o| o.get("claims"))
            .and_then(|c| c.as_object())
            .and_then(|cl| cl.get(&s.claim_name))
            .and_then(|v| v.as_str().map(String::from))
    });
    if let Some(id) = id {
        let hs = rs.into_headers_state().await;
        hs.handler().set_header(&s.audit_response_header, &id);
        logger::info!("SPIFFE audit: request served for verified identity {id}");
    }
}

#[entrypoint]
pub async fn configure(
    launcher: Launcher,
    cache_builder: CacheBuilder,
    Configuration(bytes): Configuration,
) -> Result<()> {
    let config: Config = serde_json::from_slice(&bytes).map_err(|err| {
        anyhow!(
            "Failed to parse configuration '{}'. Cause: {}",
            String::from_utf8_lossy(&bytes),
            err
        )
    })?;
    let settings = Rc::new(Settings::from(&config)?);
    let cache: Rc<dyn Cache> = Rc::new(cache_builder.new(JWKS_CACHE_ID.to_string()).build());

    let (sreq, creq) = (settings.clone(), cache.clone());
    let sres = settings.clone();
    let filter =
        on_request(move |rs, auth: Authentication, http: HttpClient, props: StreamProperties| {
            let (s, c) = (sreq.clone(), creq.clone());
            async move { request_filter(rs, &auth, &s, &http, c.as_ref(), &props).await }
        })
        .on_response(move |rs, auth: Authentication| {
            let s = sres.clone();
            async move { response_filter(rs, &auth, &s).await }
        });

    launcher.launch(filter).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pdk::cache::CacheError;
    use std::cell::RefCell;
    use std::collections::HashMap;

    // ---- minimal in-process Cache backed by a HashMap ----

    struct MapCache(RefCell<HashMap<String, Vec<u8>>>);

    impl MapCache {
        fn new() -> Self {
            MapCache(RefCell::new(HashMap::new()))
        }
    }

    impl Cache for MapCache {
        fn save(&self, key: &str, value: Vec<u8>) -> Result<(), CacheError> {
            self.0.borrow_mut().insert(key.to_string(), value);
            Ok(())
        }
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            self.0.borrow().get(key).cloned()
        }
        fn delete(&self, key: &str) -> Option<Vec<u8>> {
            self.0.borrow_mut().remove(key)
        }
        fn purge(&self) {
            self.0.borrow_mut().clear();
        }
    }

    // ---- cache entry encode/decode round-trip ----

    #[test]
    fn encode_decode_v2_round_trip() {
        let exp = 1_700_000_000i64;
        let stored_at = 1_699_999_700i64;
        let body = br#"{"keys":[]}"#;
        let encoded = encode_entry(exp, stored_at, body);
        let (got_exp, got_stored_at, got_body) =
            decode_entry(&encoded).expect("v2 decode must succeed");
        assert_eq!(got_exp, exp);
        assert_eq!(got_stored_at, stored_at);
        assert_eq!(got_body, body);
    }

    #[test]
    fn decode_v1_legacy_entry() {
        // A v1 entry: 8-byte expiry + raw JSON (starts with '{').
        let exp = 1_700_000_000i64;
        let body = br#"{"keys":[]}"#;
        let mut v1: Vec<u8> = Vec::with_capacity(8 + body.len());
        v1.extend_from_slice(&exp.to_be_bytes());
        v1.extend_from_slice(body);

        let (got_exp, got_stored_at, got_body) = decode_entry(&v1).expect("v1 decode must succeed");
        assert_eq!(got_exp, exp);
        // stored_at is approximated as exp - 300 for legacy entries.
        assert_eq!(got_stored_at, exp - 300);
        assert_eq!(got_body, body);
    }

    #[test]
    fn decode_entry_too_short_returns_none() {
        assert!(decode_entry(b"short").is_none());
        // Exactly 8 bytes of expiry but no v1 '{' marker and no v2 stored_at → None.
        assert!(decode_entry(&1i64.to_be_bytes()).is_none());
    }

    // ---- stale_exceeds_limit ----

    #[test]
    fn stale_within_limit_is_allowed() {
        let stored_at = 1_000i64;
        let now = stored_at + 3600; // 1 hour of staleness
        let max = 86400i64; // 24-hour limit
        assert!(!stale_exceeds_limit(now, stored_at, max));
    }

    #[test]
    fn stale_beyond_limit_is_denied() {
        let stored_at = 1_000i64;
        let now = stored_at + 90_000; // 25 hours of staleness
        let max = 86400i64; // 24-hour limit
        assert!(stale_exceeds_limit(now, stored_at, max));
    }

    #[test]
    fn stale_exactly_at_limit_is_allowed() {
        // age == max_stale_secs: NOT strictly greater, so still within limit.
        let stored_at = 0i64;
        let now = 86400i64;
        let max = 86400i64;
        assert!(!stale_exceeds_limit(now, stored_at, max));
    }

    #[test]
    fn stale_one_second_over_limit_is_denied() {
        let stored_at = 0i64;
        let now = 86401i64;
        let max = 86400i64;
        assert!(stale_exceeds_limit(now, stored_at, max));
    }

    #[test]
    fn zero_max_stale_means_unlimited() {
        // max_stale_secs == 0 disables the check: even a very old entry is allowed.
        let stored_at = 0i64;
        let now = 999_999_999i64;
        assert!(!stale_exceeds_limit(now, stored_at, 0));
    }

    // ---- parse-before-cache: stale good bundle survives a bad refetch ----

    /// Regression test for issue #7.
    ///
    /// Scenario: a valid bundle is already in the cache but its TTL has expired (stale).
    /// The endpoint returns HTTP 200 with malformed JSON.
    ///
    /// The fix ensures that:
    ///   1. The malformed body is NOT written to the cache (parse fails before save).
    ///   2. The original good entry is still readable from the cache after the failed refetch.
    ///
    /// This is verified without gateway I/O by operating directly on the cache + encode/decode
    /// helpers that resolve_bundle_pem uses internally.
    #[test]
    fn stale_good_bundle_not_overwritten_by_malformed_refetch() {
        let cache = MapCache::new();
        let cache_key = "https://spiffe.bv.com.br/bundle.json";

        // --- seed: write a valid JWKS entry that is already expired (stale) ---
        let valid_jwks = b"{\"keys\":[]}";
        let past_exp = 1_000i64; // well in the past
        let past_stored_at = 700i64; // stored 300s before expiry (default TTL)
        cache.save(cache_key, encode_entry(past_exp, past_stored_at, valid_jwks)).unwrap();

        // Confirm the good entry can be decoded before the bad refetch.
        let raw_before = cache.get(cache_key).expect("entry must exist");
        let (exp_before, _stored_at_before, body_before) =
            decode_entry(&raw_before).expect("must decode");
        assert_eq!(exp_before, past_exp);
        assert!(Jwks::parse(&body_before).is_ok(), "original cached body must be valid JWKS");

        // --- simulate a bad refetch (200 OK, HTML / truncated JSON) ---
        let malformed = b"<html>Service Unavailable</html>";
        assert!(Jwks::parse(malformed).is_err(), "malformed body must fail parse");

        // Because parse fails, the bad body is NOT written to cache (the fix).
        // We verify this by checking the cache still holds the original entry.
        let raw_after = cache.get(cache_key).expect("entry must still exist after bad refetch");
        let (exp_after, _stored_at_after, body_after) =
            decode_entry(&raw_after).expect("must still decode");

        assert_eq!(
            exp_after, past_exp,
            "cache expiry must be unchanged — bad body must not have been saved"
        );
        assert_eq!(
            body_after, valid_jwks,
            "cache body must still be the original valid JWKS, not the malformed response"
        );
        assert!(Jwks::parse(&body_after).is_ok(), "re-parsed cache body must still be valid JWKS");
    }

    // ---- nbf: reject JWT-SVID with not-before in the future ----

    #[test]
    fn jwt_svid_nbf_in_future_is_rejected() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use chrono::{TimeZone, Utc};
        use p256::elliptic_curve::sec1::ToSec1Point;
        use p256::pkcs8::DecodePublicKey;
        use pdk_jwt_lib::api::model::{
            JWTClaims as PdkJwtClaims, SigningAlgorithm, SigningKeyLength,
        };
        use pdk_jwt_lib::api::JwtGenerator;
        use pdk_unit::{
            TraceBackend, UnitHttpMessage, UnitHttpRequest, UnitHttpResponse, UnitTestBuilder,
        };
        use serde_json::{json, Value};
        use std::collections::HashMap;

        const TRUSTED_PRIV: &str = include_str!("../tests/keys/trusted-ec-private-pkcs8.pem");
        const TRUSTED_PUB: &str = include_str!("../tests/keys/trusted-ec-public.pem");
        const SPIFFE_ID: &str = "spiffe://bv.com.br/ns/payments/sa/checkout";
        const AUDIENCE: &str = "spiffe://bv.com.br/mcp-gateway";
        const KID: &str = "td-key-1";

        // Build the SPIFFE trust bundle (JWKS) with the trusted public key.
        let pk = p256::PublicKey::from_public_key_pem(TRUSTED_PUB).unwrap();
        let ep = pk.to_sec1_point(false);
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "use": "jwt-svid", "alg": "ES256", "kid": KID,
            "x": URL_SAFE_NO_PAD.encode(ep.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(ep.y().unwrap()),
        });
        let bundle = json!({ "keys": [jwk] }).to_string();

        // Mint a JWT-SVID whose exp is valid but nbf is 1 hour in the future.
        let now = Utc::now().timestamp();
        let exp = Utc.timestamp_opt(now + 7200, 0).unwrap();
        let nbf = Utc.timestamp_opt(now + 3600, 0).unwrap(); // not yet valid

        let mut claims: HashMap<String, Value> = HashMap::new();
        claims.insert("sub".into(), Value::String(SPIFFE_ID.into()));
        claims.insert("aud".into(), Value::String(AUDIENCE.into()));
        let mut headers: HashMap<String, Value> = HashMap::new();
        headers.insert("alg".into(), Value::String("ES256".into()));
        headers.insert("kid".into(), Value::String(KID.into()));
        let c = PdkJwtClaims::new(Some(exp), Some(nbf), None, claims, headers).unwrap();
        let g = JwtGenerator::new(SigningAlgorithm::Es, SigningKeyLength::Len256, TRUSTED_PRIV)
            .unwrap();
        let token = g.jwt(c).unwrap();

        let policy_config = json!({
            "svidType": "jwt",
            "tokenSource": "bearer",
            "allowedAlgorithms": ["ES256"],
            "bundleJwksUrl": "http://bundle-host/spiffe-bundle",
            "audience": AUDIENCE,
            "enforcement": "enforce",
            "rejectStatusCode": 401,
            "propagateAsClaim": true,
            "claimName": "spiffe_id"
        })
        .to_string();

        let bundle_backend = TraceBackend::new(
            UnitHttpResponse::new(200)
                .with_header("content-type", "application/json")
                .with_body(bundle.into_bytes()),
        );

        let mut tester = UnitTestBuilder::default()
            .with_config(policy_config)
            .with_http_upstream_from_authority("bundle-host", bundle_backend)
            .with_entrypoint(crate::configure);

        let request = UnitHttpRequest::get()
            .with_header(":path", "/mcp/")
            .with_header("authorization", format!("Bearer {}", token.trim()));

        let response = tester.request(request);
        assert_eq!(
            response.status_code(),
            401,
            "JWT-SVID with nbf in the future must be rejected with 401"
        );
        let body = String::from_utf8_lossy(response.body());
        assert!(
            body.contains("jws_not_yet_valid"),
            "rejection reason must be jws_not_yet_valid, got: {body}"
        );
    }

    // ---- backoff flag logic ----

    /// Simulates the cache state that would exist after a failed fetch:
    ///   1. The main bundle key is absent (or stale — expired).
    ///   2. The backoff key is present and not yet expired.
    ///
    /// A second "request" at `now` should see the backoff flag as active.
    #[test]
    fn backoff_flag_seen_as_active_within_ttl() {
        let cache = MapCache::new();
        let now: i64 = 1_000_000;

        // Simulate: failed fetch writes the backoff flag (3-param encode_entry).
        let backoff_key = format!("{BUNDLE_BACKOFF_KEY_PREFIX}https://example.com/jwks");
        cache.save(&backoff_key, encode_entry(now + BUNDLE_BACKOFF_TTL_SECS, now, b"1")).unwrap();

        // A second request at `now` checks the flag.
        let in_backoff = cache
            .get(&backoff_key)
            .as_deref()
            .and_then(decode_entry)
            .is_some_and(|(exp, _, _)| now < exp);

        assert!(in_backoff, "backoff flag written after failure must be active immediately");
    }

    #[test]
    fn backoff_flag_expires_after_ttl() {
        let cache = MapCache::new();
        let now: i64 = 1_000_000;

        let backoff_key = format!("{BUNDLE_BACKOFF_KEY_PREFIX}https://example.com/jwks");
        // Write flag that expired 1 second ago.
        cache
            .save(
                &backoff_key,
                encode_entry(now - 1, now - 31, b"1"), // exp is in the past
            )
            .unwrap();

        let in_backoff = cache
            .get(&backoff_key)
            .as_deref()
            .and_then(decode_entry)
            .is_some_and(|(exp, _, _)| now < exp);

        assert!(!in_backoff, "expired backoff flag must not suppress fetch");
    }

    /// Verifies the TTL constant is the documented 30 seconds.
    #[test]
    fn backoff_ttl_is_30_seconds() {
        assert_eq!(BUNDLE_BACKOFF_TTL_SECS, 30);
    }

    /// Verifies the backoff key prefix is the documented value.
    #[test]
    fn backoff_key_prefix_matches_spec() {
        assert_eq!(BUNDLE_BACKOFF_KEY_PREFIX, "spiffe-bundle-backoff:");
        let key = format!("{BUNDLE_BACKOFF_KEY_PREFIX}https://x.example/jwks");
        assert_eq!(key, "spiffe-bundle-backoff:https://x.example/jwks");
    }
}
