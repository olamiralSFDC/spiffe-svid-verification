// X.509-SVID path — pdk-unit tests (in-process, no network).
//
// The identity comes from the gateway's TLS SESSION, not from request headers: Envoy exposes
// `connection.mtls` (a validated client certificate was presented) and
// `connection.uri_san_peer_certificate` (the cert's URI SAN = the spiffe:// id) to the policy.
// pdk-unit lets us set those host properties directly, so the decision logic is covered here; the
// real TLS handshake (valid SVID, forged headers, no client cert) is covered by tests/x509_mtls.rs
// against a real Flex in Docker.
//
// Run with: cargo test --test x509_svid

use pdk_unit::{UnitHttpRequest, UnitHttpResponse, UnitTestBuilder};

const SPIFFE_ID: &str = "spiffe://bv.com.br/ns/payments/sa/checkout";
const ALLOWED: u32 = 200;
const DENIED: u32 = 401;

/// Base X.509 config (svidType=x509, enforce).
fn cfg_x509() -> serde_json::Value {
    serde_json::json!({
        "svidType": "x509",
        "enforcement": "enforce",
        "rejectStatusCode": 401,
        "propagateAsClaim": true,
        "claimName": "spiffe_id"
    })
}

/// TLS-session view of the connection as the gateway would expose it.
struct Session<'a> {
    mtls: bool,
    uri_san: Option<&'a str>,
}

const NO_TLS: Session = Session { mtls: false, uri_san: None };

/// Run one request through the policy with the given TLS session and request headers. The status
/// is the verification signal (200 verified / 401 denied).
fn run(config: serde_json::Value, session: Session, headers: &[(&str, &str)]) -> UnitHttpResponse {
    let mut test = UnitTestBuilder::default()
        .with_config(config.to_string())
        .with_http_upstream_from_authority("backend", |_req: UnitHttpRequest| {
            UnitHttpResponse::new(ALLOWED)
        })
        .with_entrypoint(spiffe_svid_verification::configure);
    let mut req = UnitHttpRequest::custom("POST")
        .with_path("/mcp/")
        .with_header("content-type", "application/json");
    if session.mtls {
        req = req.with_property(vec!["connection", "mtls"], vec![1u8]);
    }
    if let Some(id) = session.uri_san {
        req = req.with_property(vec!["connection", "uri_san_peer_certificate"], id);
    }
    for (k, v) in headers {
        req = req.with_header(*k, *v);
    }
    test.request(req)
}

fn mtls(id: &str) -> Session<'_> {
    Session { mtls: true, uri_san: Some(id) }
}

#[test]
fn valid_svid_allows() {
    let resp = run(cfg_x509(), mtls(SPIFFE_ID), &[]);
    assert_eq!(resp.status_code(), ALLOWED, "mTLS session with a spiffe:// URI SAN should pass");
}

#[test]
fn no_client_cert_is_rejected() {
    let resp = run(cfg_x509(), NO_TLS, &[]);
    assert_eq!(resp.status_code(), DENIED, "no client certificate on the connection -> deny");
}

#[test]
fn forged_ssl_headers_without_client_cert_are_rejected() {
    // The pre-v1.0.2 header-trust path: a caller with NO client certificate asserts
    // verify=SUCCESS and supplies somebody else's cert. Headers must carry no weight at all.
    let resp = run(
        cfg_x509(),
        NO_TLS,
        &[("x-ssl-client-verify", "SUCCESS"), ("x-ssl-client-cert", "-----BEGIN CERTIFICATE-----")],
    );
    assert_eq!(resp.status_code(), DENIED, "forged x-ssl-* headers must not authenticate");
}

#[test]
fn forged_ssl_headers_do_not_override_session_identity() {
    // Trust-domain allowlist excludes the real identity; forged headers claiming success can't help.
    let mut c = cfg_x509();
    c["trustDomainAllowlist"] = serde_json::json!(["other.example"]);
    let resp = run(c, mtls(SPIFFE_ID), &[("x-ssl-client-verify", "SUCCESS")]);
    assert_eq!(resp.status_code(), DENIED, "session identity decides, headers are ignored");
}

#[test]
fn mtls_without_uri_san_is_rejected() {
    let resp = run(cfg_x509(), Session { mtls: true, uri_san: None }, &[]);
    assert_eq!(resp.status_code(), DENIED, "cert without a URI SAN has no SPIFFE ID -> deny");
}

#[test]
fn uri_san_without_mtls_flag_is_rejected() {
    let resp = run(cfg_x509(), Session { mtls: false, uri_san: Some(SPIFFE_ID) }, &[]);
    assert_eq!(resp.status_code(), DENIED, "mtls flag must be set -> deny");
}

#[test]
fn non_spiffe_uri_is_rejected() {
    let resp = run(cfg_x509(), mtls("https://bv.com.br/x"), &[]);
    assert_eq!(resp.status_code(), DENIED, "a non-spiffe:// URI SAN is not a SPIFFE ID -> deny");
}

#[test]
fn malformed_spiffe_id_is_rejected() {
    let resp = run(cfg_x509(), mtls("spiffe://bv.com.br"), &[]);
    assert_eq!(resp.status_code(), DENIED, "spiffe id with no path -> deny");
}

#[test]
fn trust_domain_allowlist_allows_listed() {
    let mut c = cfg_x509();
    c["trustDomainAllowlist"] = serde_json::json!(["bv.com.br"]);
    let resp = run(c, mtls(SPIFFE_ID), &[]);
    assert_eq!(resp.status_code(), ALLOWED, "trust domain in allowlist -> allow");
}

#[test]
fn trust_domain_allowlist_denies_unlisted() {
    let mut c = cfg_x509();
    c["trustDomainAllowlist"] = serde_json::json!(["other.example"]);
    let resp = run(c, mtls(SPIFFE_ID), &[]);
    assert_eq!(resp.status_code(), DENIED, "trust domain not in allowlist -> deny");
}

#[test]
fn observe_mode_allows_despite_invalid() {
    let mut c = cfg_x509();
    c["enforcement"] = serde_json::json!("observe");
    let resp = run(c, NO_TLS, &[]);
    assert_eq!(resp.status_code(), ALLOWED, "observe mode passes through");
}

#[test]
fn header_propagation_when_enabled() {
    let mut c = cfg_x509();
    c["propagateAsClaim"] = serde_json::json!(false);
    c["propagateAsHeader"] = serde_json::json!(true);
    c["headerName"] = serde_json::json!("x-spiffe-id");
    let resp = run(c, mtls(SPIFFE_ID), &[]);
    assert_eq!(resp.status_code(), ALLOWED);
    // The injected header reaching the upstream is asserted on the wire by tests/x509_mtls.rs.
}

// --- rejectStatusCode range tests (issue #11) ---

#[test]
fn reject_status_code_out_of_range_clamps_to_401() {
    let mut c = cfg_x509();
    c["rejectStatusCode"] = serde_json::json!(200);
    let resp = run(c, NO_TLS, &[]);
    assert_eq!(resp.status_code(), 401, "out-of-range rejectStatusCode must clamp to 401");
}

#[test]
fn reject_status_code_in_range_is_used() {
    let mut c = cfg_x509();
    c["rejectStatusCode"] = serde_json::json!(403);
    let resp = run(c, NO_TLS, &[]);
    assert_eq!(resp.status_code(), 403, "in-range rejectStatusCode must be used as-is");
}
