// JWT-SVID path — integration tests inside a real local Flex gateway (Docker).
//
// The policy fetches the SPIFFE trust bundle (a JWKS) over HTTP, selects the signing key by kid
// (filtered to use="jwt-svid"), converts JWK->PEM, verifies the JWS, enforces mandatory aud+exp,
// and requires a valid spiffe:// subject. A single HttpMock backend plays BOTH roles: it serves
// the bundle (the policy's outbound call) AND the upstream MCP response (reached only once the
// SVID verifies). The policy's bundleJwksUrl therefore points at the same `backend` host that is
// the API upstream — guaranteeing the outbound cluster is routable by Flex.
//
// Cases:
//   valid              — SVID verifies against the bundle                            -> 202
//   untrusted          — bundle serves a DIFFERENT key under the kid (sig fails)     -> 401
//   rotated            — SVID under td-key-2; bundle publishes td-key-2              -> 202
//   expired            — exp in the past                                             -> 401
//   wrong_aud          — aud != configured audience                                  -> 401
//   non_spiffe_sub     — sub is https:// not spiffe://                               -> 401
//   wrong_use          — bundle key has use=x509-svid (not jwt-svid) -> ignored      -> 401
//   no_token           — no Authorization header                                     -> 401
//
// Requires Docker. Run with: make test
// Fixtures minted by `cargo run --example mint_fixtures`.

mod common;

use httpmock::MockServer;
use pdk_test::port::Port;
use pdk_test::services::flex::{ApiConfig, Flex, FlexConfig, PolicyConfig};
use pdk_test::services::httpmock::{HttpMock, HttpMockConfig};
use pdk_test::{pdk_test, TestComposite};

use common::*;

const FLEX_PORT: Port = 8082;
const BUNDLE_PATH: &str = "/spiffe-bundle";
const AUDIENCE: &str = "spiffe://bv.com.br/mcp-gateway";

const SVID_VALID: &str = include_str!("fixtures/svid-valid.jwt");
const SVID_ROTATED: &str = include_str!("fixtures/svid-rotated.jwt");
const SVID_EXPIRED: &str = include_str!("fixtures/svid-expired.jwt");
const SVID_WRONG_AUD: &str = include_str!("fixtures/svid-wrong-aud.jwt");
const SVID_NON_SPIFFE_SUB: &str = include_str!("fixtures/svid-non-spiffe-sub.jwt");

const BUNDLE: &str = include_str!("fixtures/bundle.json");
const BUNDLE_ROTATED: &str = include_str!("fixtures/bundle-rotated.json");
const BUNDLE_UNTRUSTED: &str = include_str!("fixtures/bundle-untrusted.json");
const BUNDLE_WRONG_USE: &str = include_str!("fixtures/bundle-wrong-use.json");

fn policy_config() -> PolicyConfig {
    PolicyConfig::builder()
        .name(POLICY_NAME)
        .configuration(serde_json::json!({
            "svidType": "jwt",
            "tokenSource": "bearer",
            "allowedAlgorithms": ["ES256"],
            "bundleJwksUrl": format!("http://backend{BUNDLE_PATH}"),
            "audience": AUDIENCE,
            "enforcement": "enforce",
            "rejectStatusCode": 401,
            "propagateAsClaim": true,
            "claimName": "spiffe_id"
        }))
        .build()
}

/// Flex + a single mock backend serving the bundle at BUNDLE_PATH (with `bundle_body`) and the
/// upstream MCP response at /mcp.
async fn harness(bundle_body: &'static str) -> anyhow::Result<(TestComposite, String)> {
    let backend_config = HttpMockConfig::builder()
        .port(80)
        .version("latest")
        .hostname("backend")
        .build();

    let api_config = ApiConfig::builder()
        .name("mcpApiSvid")
        .upstream(&backend_config)
        .path("/mcp/")
        .port(FLEX_PORT)
        .policies([policy_config()])
        .build();

    let flex_config = FlexConfig::builder()
        .version("1.13.0")
        .hostname("local-flex")
        .with_api(api_config)
        .config_mounts([(POLICY_DIR, "policy"), (COMMON_CONFIG_DIR, "common")])
        .build();

    let composite = TestComposite::builder()
        .with_service(flex_config)
        .with_service(backend_config)
        .build()
        .await?;

    let flex: Flex = composite.service()?;
    let flex_url = flex.external_url(FLEX_PORT).unwrap();

    let backend: HttpMock = composite.service()?;
    let mock = MockServer::connect_async(backend.socket()).await;
    mock.mock_async(|when, then| {
        when.path(BUNDLE_PATH);
        then.status(200)
            .header("content-type", "application/json")
            .body(bundle_body);
    })
    .await;
    mock.mock_async(|when, then| {
        when.path_contains("/mcp");
        then.status(202).body("upstream-ok");
    })
    .await;

    Ok((composite, flex_url))
}

async fn call_with_svid(url: &str, svid: &str) -> anyhow::Result<u16> {
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{url}/mcp/"))
        .header("Authorization", format!("Bearer {}", svid.trim()))
        .send()
        .await?;
    Ok(resp.status().as_u16())
}

async fn call_no_svid(url: &str) -> anyhow::Result<u16> {
    let client = reqwest::Client::new();
    let resp = client.get(format!("{url}/mcp/")).send().await?;
    Ok(resp.status().as_u16())
}

#[pdk_test]
async fn jwt_svid_valid_passes() -> anyhow::Result<()> {
    let (_c, url) = harness(BUNDLE).await?;
    assert_eq!(call_with_svid(&url, SVID_VALID).await?, 202, "valid JWT-SVID -> upstream");
    Ok(())
}

#[pdk_test]
async fn jwt_svid_untrusted_key_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness(BUNDLE_UNTRUSTED).await?;
    assert_eq!(call_with_svid(&url, SVID_VALID).await?, 401, "bundle has wrong key -> deny");
    Ok(())
}

#[pdk_test]
async fn jwt_svid_rotated_kid_passes() -> anyhow::Result<()> {
    let (_c, url) = harness(BUNDLE_ROTATED).await?;
    assert_eq!(call_with_svid(&url, SVID_ROTATED).await?, 202, "rotated kid resolves -> upstream");
    Ok(())
}

#[pdk_test]
async fn jwt_svid_expired_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness(BUNDLE).await?;
    assert_eq!(call_with_svid(&url, SVID_EXPIRED).await?, 401, "expired -> deny");
    Ok(())
}

#[pdk_test]
async fn jwt_svid_wrong_audience_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness(BUNDLE).await?;
    assert_eq!(call_with_svid(&url, SVID_WRONG_AUD).await?, 401, "wrong aud -> deny");
    Ok(())
}

#[pdk_test]
async fn jwt_svid_non_spiffe_subject_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness(BUNDLE).await?;
    assert_eq!(
        call_with_svid(&url, SVID_NON_SPIFFE_SUB).await?,
        401,
        "non-spiffe sub -> deny"
    );
    Ok(())
}

#[pdk_test]
async fn jwt_svid_wrong_use_key_rejected() -> anyhow::Result<()> {
    // bundle key is use=x509-svid, not jwt-svid -> must be ignored -> no key -> deny.
    let (_c, url) = harness(BUNDLE_WRONG_USE).await?;
    assert_eq!(call_with_svid(&url, SVID_VALID).await?, 401, "wrong-use key ignored -> deny");
    Ok(())
}

#[pdk_test]
async fn no_svid_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness(BUNDLE).await?;
    assert_eq!(call_no_svid(&url).await?, 401, "no SVID -> deny");
    Ok(())
}
