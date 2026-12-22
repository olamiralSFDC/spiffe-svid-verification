// JWT-SVID path — integration tests inside a real local Flex gateway (Docker).
//
// ONE Flex container serves four API listeners (one per trust bundle variant) so the whole suite
// runs in a single test: nothing runs in parallel, and the test waits until the gateway answers
// before it asserts anything. A cold emulated-amd64 Flex container used to be started 8x in
// parallel, which made individual tests fail with "connection closed" (resource starvation).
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
// Only connection-level errors (listener not up yet) are retried — an HTTP status never is.
//
// Requires Docker. Run with: make test
// Fixtures minted by `cargo run --example mint_fixtures`.

mod common;

use std::time::{Duration, Instant};

use httpmock::MockServer;
use pdk_test::port::Port;
use pdk_test::services::flex::{ApiConfig, Flex, FlexConfig, PolicyConfig};
use pdk_test::services::httpmock::{HttpMock, HttpMockConfig};
use pdk_test::{pdk_test, TestComposite};

use common::*;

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

/// One API listener per trust-bundle variant: (name, port, bundle path, bundle body).
struct Variant {
    name: &'static str,
    port: Port,
    bundle_path: &'static str,
    bundle: &'static str,
}

const GOOD: Variant =
    Variant { name: "svid-good", port: 8082, bundle_path: "/bundle-good", bundle: BUNDLE };
const UNTRUSTED: Variant = Variant {
    name: "svid-untrusted",
    port: 8083,
    bundle_path: "/bundle-untrusted",
    bundle: BUNDLE_UNTRUSTED,
};
const ROTATED: Variant = Variant {
    name: "svid-rotated",
    port: 8084,
    bundle_path: "/bundle-rotated",
    bundle: BUNDLE_ROTATED,
};
const WRONG_USE: Variant = Variant {
    name: "svid-wrong-use",
    port: 8085,
    bundle_path: "/bundle-wrong-use",
    bundle: BUNDLE_WRONG_USE,
};
const VARIANTS: [&Variant; 4] = [&GOOD, &UNTRUSTED, &ROTATED, &WRONG_USE];

fn policy_config(v: &Variant) -> PolicyConfig {
    PolicyConfig::builder()
        .name(POLICY_NAME)
        .configuration(serde_json::json!({
            "svidType": "jwt",
            "tokenSource": "bearer",
            "allowedAlgorithms": ["ES256"],
            "bundleJwksUrl": format!("http://backend{}", v.bundle_path),
            "audience": AUDIENCE,
            "enforcement": "enforce",
            "rejectStatusCode": 401,
            "propagateAsClaim": true,
            "claimName": "spiffe_id"
        }))
        .build()
}

fn is_connection_error(e: &reqwest::Error) -> bool {
    e.is_connect()
        || e.is_timeout()
        || e.is_request()
        || e.to_string().contains("connection closed")
}

/// One GET; retries ONLY connection-level errors (never an HTTP status), up to `attempts`.
async fn get(url: &str, svid: Option<&str>) -> anyhow::Result<u16> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?;
    let mut last = None;
    for attempt in 1..=6u64 {
        let mut req = client.get(format!("{url}/mcp/"));
        if let Some(t) = svid {
            req = req.header("Authorization", format!("Bearer {}", t.trim()));
        }
        match req.send().await {
            Ok(resp) => return Ok(resp.status().as_u16()),
            Err(e) if is_connection_error(&e) => {
                last = Some(e);
                tokio::time::sleep(Duration::from_secs(attempt)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(anyhow::anyhow!("no connection to {url}: {:?}", last))
}

/// Readiness: the listener must answer an HTTP request (any status) — the Flex "config loaded"
/// log line alone does not mean the port is accepting connections.
async fn wait_ready(url: &str) -> anyhow::Result<()> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build()?;
    let deadline = Instant::now() + Duration::from_secs(240);
    while Instant::now() < deadline {
        if client.get(format!("{url}/mcp/")).send().await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(anyhow::anyhow!("listener {url} never became ready"))
}

#[pdk_test]
async fn jwt_svid_suite() -> anyhow::Result<()> {
    let backend_config =
        HttpMockConfig::builder().port(80).version("latest").hostname("backend").build();

    let mut flex_builder = FlexConfig::builder()
        .version("1.13.0")
        .hostname("local-flex")
        .config_mounts([(POLICY_DIR, "policy"), (COMMON_CONFIG_DIR, "common")]);
    for v in VARIANTS {
        let api = ApiConfig::builder()
            .name(v.name)
            .upstream(&backend_config)
            .path("/mcp/")
            .port(v.port)
            .policies([policy_config(v)])
            .build();
        flex_builder = flex_builder.with_api(api);
    }
    let composite = TestComposite::builder()
        .with_service(flex_builder.build())
        .with_service(backend_config)
        .build()
        .await?;

    let flex: Flex = composite.service()?;
    let backend: HttpMock = composite.service()?;
    let mock = MockServer::connect_async(backend.socket()).await;
    for v in VARIANTS {
        mock.mock_async(|when, then| {
            when.path(v.bundle_path);
            then.status(200).header("content-type", "application/json").body(v.bundle);
        })
        .await;
    }
    mock.mock_async(|when, then| {
        when.path_contains("/mcp");
        then.status(202).body("upstream-ok");
    })
    .await;

    let url = |v: &Variant| flex.external_url(v.port).expect("flex url");
    for v in VARIANTS {
        wait_ready(&url(v)).await?;
    }

    // (case, got, want) — every case runs, all failures are reported together.
    let cases: Vec<(&str, u16, u16)> = vec![
        ("valid JWT-SVID -> upstream", get(&url(&GOOD), Some(SVID_VALID)).await?, 202),
        (
            "bundle serves a different key under the kid -> deny",
            get(&url(&UNTRUSTED), Some(SVID_VALID)).await?,
            401,
        ),
        (
            "rotated kid resolves from the bundle -> upstream",
            get(&url(&ROTATED), Some(SVID_ROTATED)).await?,
            202,
        ),
        ("expired -> deny", get(&url(&GOOD), Some(SVID_EXPIRED)).await?, 401),
        ("wrong audience -> deny", get(&url(&GOOD), Some(SVID_WRONG_AUD)).await?, 401),
        ("non-spiffe subject -> deny", get(&url(&GOOD), Some(SVID_NON_SPIFFE_SUB)).await?, 401),
        (
            "bundle key is use=x509-svid, ignored -> deny",
            get(&url(&WRONG_USE), Some(SVID_VALID)).await?,
            401,
        ),
        ("no SVID -> deny", get(&url(&GOOD), None).await?, 401),
    ];
    for (name, got, want) in &cases {
        println!("jwt_svid case: {name} -> {got} (want {want})");
    }
    let failures: Vec<String> = cases
        .iter()
        .filter(|(_, got, want)| got != want)
        .map(|(name, got, want)| format!("  {name}: got {got}, want {want}"))
        .collect();
    assert!(failures.is_empty(), "JWT-SVID cases failed:\n{}", failures.join("\n"));
    Ok(())
}
