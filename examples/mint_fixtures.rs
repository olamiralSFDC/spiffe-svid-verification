// Mints JWT-SVID + SPIFFE-bundle (JWKS) fixtures for the integration tests, signed with / derived
// from the throwaway test keys. Run: cargo run --example mint_fixtures  (native target)
//
// A JWT-SVID is a JWS with: sub = spiffe://<trust-domain>/<path>, mandatory aud + exp, signed by
// the trust-domain's key. The SPIFFE bundle is a JWKS whose signing keys carry use = "jwt-svid".

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{TimeZone, Utc};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::DecodePublicKey;
use pdk_jwt_lib::api::model::{JWTClaims, SigningAlgorithm, SigningKeyLength};
use pdk_jwt_lib::api::JwtGenerator;
use serde_json::{json, Value};
use std::collections::HashMap;

/// Mint a JWT-SVID: sub (spiffe id) + aud + exp, signed under `kid`.
fn mint_svid(priv_pem: &str, spiffe_id: &str, aud: &str, kid: &str, exp_offset: i64) -> String {
    let mut claims: HashMap<String, Value> = HashMap::new();
    claims.insert("sub".into(), Value::String(spiffe_id.into()));
    claims.insert("aud".into(), Value::String(aud.into()));
    let mut headers: HashMap<String, Value> = HashMap::new();
    headers.insert("alg".into(), Value::String("ES256".into()));
    headers.insert("kid".into(), Value::String(kid.into()));
    let exp = Utc.timestamp_opt(Utc::now().timestamp() + exp_offset, 0).unwrap();
    let c = JWTClaims::new(Some(exp), None, None, claims, headers).unwrap();
    let g = JwtGenerator::new(SigningAlgorithm::Es, SigningKeyLength::Len256, priv_pem).unwrap();
    g.jwt(c).unwrap()
}

/// A JWT-SVID signed WITHOUT exp (invalid per spec) — to prove the policy rejects it.
fn mint_svid_no_exp(priv_pem: &str, spiffe_id: &str, aud: &str, kid: &str) -> String {
    let mut claims: HashMap<String, Value> = HashMap::new();
    claims.insert("sub".into(), Value::String(spiffe_id.into()));
    claims.insert("aud".into(), Value::String(aud.into()));
    let mut headers: HashMap<String, Value> = HashMap::new();
    headers.insert("alg".into(), Value::String("ES256".into()));
    headers.insert("kid".into(), Value::String(kid.into()));
    let c = JWTClaims::new(None, None, None, claims, headers).unwrap();
    let g = JwtGenerator::new(SigningAlgorithm::Es, SigningKeyLength::Len256, priv_pem).unwrap();
    g.jwt(c).unwrap()
}

/// Build an EC P-256 JWK from a public PEM, under the given kid + `use`.
fn ec_jwk(pub_pem: &str, kid: &str, use_: &str) -> Value {
    let pk = p256::PublicKey::from_public_key_pem(pub_pem).unwrap();
    let ep = pk.to_sec1_point(false);
    json!({
        "kty": "EC",
        "crv": "P-256",
        "use": use_,
        "alg": "ES256",
        "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(ep.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(ep.y().unwrap()),
    })
}

fn main() {
    let trusted = include_str!("../tests/keys/trusted-ec-private-pkcs8.pem");
    let trusted_pub = include_str!("../tests/keys/trusted-ec-public.pem");
    let untrusted = include_str!("../tests/keys/untrusted-ec-private-pkcs8.pem");
    let untrusted_pub = include_str!("../tests/keys/untrusted-ec-public.pem");
    std::fs::create_dir_all("tests/fixtures").unwrap();

    const TEN_YEARS: i64 = 315_360_000;
    const SPIFFE_ID: &str = "spiffe://bv.com.br/ns/payments/sa/checkout";
    const AUD: &str = "spiffe://bv.com.br/mcp-gateway";

    // --- JWT-SVID fixtures ---
    // valid: correct spiffe id, aud, exp, trusted key, kid td-key-1
    std::fs::write(
        "tests/fixtures/svid-valid.jwt",
        mint_svid(trusted, SPIFFE_ID, AUD, "td-key-1", TEN_YEARS),
    )
    .unwrap();
    // untrusted: signed by a DIFFERENT key but claims the same kid -> signature must fail
    std::fs::write(
        "tests/fixtures/svid-untrusted.jwt",
        mint_svid(untrusted, SPIFFE_ID, AUD, "td-key-1", TEN_YEARS),
    )
    .unwrap();
    // rotated: valid, trusted, minted under td-key-2 (bundle rotation)
    std::fs::write(
        "tests/fixtures/svid-rotated.jwt",
        mint_svid(trusted, SPIFFE_ID, AUD, "td-key-2", TEN_YEARS),
    )
    .unwrap();
    // expired: exp in the past -> reject
    std::fs::write(
        "tests/fixtures/svid-expired.jwt",
        mint_svid(trusted, SPIFFE_ID, AUD, "td-key-1", -3600),
    )
    .unwrap();
    // wrong audience -> reject
    std::fs::write(
        "tests/fixtures/svid-wrong-aud.jwt",
        mint_svid(trusted, SPIFFE_ID, "spiffe://bv.com.br/other", "td-key-1", TEN_YEARS),
    )
    .unwrap();
    // no exp (invalid per spec) -> reject
    std::fs::write(
        "tests/fixtures/svid-no-exp.jwt",
        mint_svid_no_exp(trusted, SPIFFE_ID, AUD, "td-key-1"),
    )
    .unwrap();
    // non-spiffe subject -> reject
    std::fs::write(
        "tests/fixtures/svid-non-spiffe-sub.jwt",
        mint_svid(trusted, "https://bv.com.br/x", AUD, "td-key-1", TEN_YEARS),
    )
    .unwrap();

    // --- SPIFFE bundle (JWKS) fixtures: signing keys carry use = "jwt-svid" ---
    let bundle = json!({ "keys": [ ec_jwk(trusted_pub, "td-key-1", "jwt-svid") ] });
    std::fs::write("tests/fixtures/bundle.json", serde_json::to_vec_pretty(&bundle).unwrap())
        .unwrap();

    // rotated bundle: trusted key now under td-key-2
    let bundle_rotated = json!({ "keys": [ ec_jwk(trusted_pub, "td-key-2", "jwt-svid") ] });
    std::fs::write(
        "tests/fixtures/bundle-rotated.json",
        serde_json::to_vec_pretty(&bundle_rotated).unwrap(),
    )
    .unwrap();

    // untrusted bundle: a DIFFERENT key under the expected kid -> signature fails
    let bundle_untrusted = json!({ "keys": [ ec_jwk(untrusted_pub, "td-key-1", "jwt-svid") ] });
    std::fs::write(
        "tests/fixtures/bundle-untrusted.json",
        serde_json::to_vec_pretty(&bundle_untrusted).unwrap(),
    )
    .unwrap();

    // wrong-use bundle: the right key but use = "x509-svid" (not jwt-svid) -> must be ignored -> fail
    let bundle_wrong_use = json!({ "keys": [ ec_jwk(trusted_pub, "td-key-1", "x509-svid") ] });
    std::fs::write(
        "tests/fixtures/bundle-wrong-use.json",
        serde_json::to_vec_pretty(&bundle_wrong_use).unwrap(),
    )
    .unwrap();

    println!("JWT-SVID + bundle fixtures written to tests/fixtures/");
}
