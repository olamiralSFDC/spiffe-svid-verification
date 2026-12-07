use serde::Deserialize;
#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(alias = "allowedAlgorithms")]
    pub allowed_algorithms: Option<Vec<String>>,
    #[serde(alias = "audience")]
    pub audience: Option<String>,
    #[serde(alias = "auditResponseHeader")]
    pub audit_response_header: Option<String>,
    #[serde(alias = "auditResponseHook")]
    pub audit_response_hook: Option<bool>,
    #[serde(
        alias = "bundleJwksUrl",
        default,
        deserialize_with = "pdk::serde::deserialize_service_opt"
    )]
    pub bundle_jwks_url: Option<pdk::hl::Service>,
    #[serde(alias = "claimName")]
    pub claim_name: Option<String>,
    #[serde(alias = "enforcement")]
    pub enforcement: Option<String>,
    #[serde(alias = "headerName")]
    pub header_name: Option<String>,
    #[serde(alias = "jwksCacheTtlSeconds")]
    pub jwks_cache_ttl_seconds: Option<i64>,
    #[serde(alias = "jwksServeStaleOnError")]
    pub jwks_serve_stale_on_error: Option<bool>,
    #[serde(alias = "bundleMaxStaleSecs")]
    pub bundle_max_stale_secs: Option<i64>,
    #[serde(alias = "propagateAsClaim")]
    pub propagate_as_claim: Option<bool>,
    #[serde(alias = "propagateAsHeader")]
    pub propagate_as_header: Option<bool>,
    #[serde(alias = "rejectStatusCode")]
    pub reject_status_code: Option<i64>,
    #[serde(alias = "svidType")]
    pub svid_type: Option<String>,
    #[serde(alias = "tokenHeaderName")]
    pub token_header_name: Option<String>,
    #[serde(alias = "tokenSource")]
    pub token_source: Option<String>,
    #[serde(alias = "trustDomainAllowlist")]
    pub trust_domain_allowlist: Option<Vec<String>>,
}
#[pdk::hl::entrypoint_flex]
fn init(abi: &dyn pdk::flex_abi::api::FlexAbi) -> Result<(), anyhow::Error> {
    let config: Config = serde_json::from_slice(abi.get_configuration()).map_err(|err| {
        anyhow::anyhow!(
            "Failed to parse configuration '{}'. Cause: {}",
            String::from_utf8_lossy(abi.get_configuration()),
            err
        )
    })?;
    if let Some(service) = config.bundle_jwks_url {
        abi.service_create(service)?;
    }
    abi.setup()?;
    Ok(())
}
