// SPIFFE ID helpers (shape validation + trust-domain extraction).
//
// SPIFFE ID format (spiffe://<trust-domain>/<path>):
//   * scheme MUST be "spiffe"
//   * trust domain = the authority (host); non-empty; lowercase; no userinfo/port
//   * path MUST be present and non-root (a leaf SVID has a non-empty path component)

/// Validate the shape of a SPIFFE ID. Keep it strict but spec-aligned.
pub fn valid_spiffe_id(id: &str) -> bool {
    let rest = match id.strip_prefix("spiffe://") {
        Some(r) => r,
        None => return false,
    };
    // Split authority (trust domain) from path.
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => return false, // no path component at all → not a leaf SVID
    };
    if authority.is_empty() {
        return false;
    }
    // No userinfo / no explicit port in a trust domain.
    if authority.contains('@') || authority.contains(':') {
        return false;
    }
    // Trust domain must be all-lowercase (SPIFFE spec §2).
    if authority != authority.to_lowercase() {
        return false;
    }
    // Path must be non-root (at least one non-empty segment).
    if path.is_empty() || path.split('/').all(|seg| seg.is_empty()) {
        return false;
    }
    // No empty path segments (would arise from double slashes like /a//b).
    if path.split('/').any(|s| s.is_empty()) {
        return false;
    }
    // No dot or dot-dot segments (directory traversal, not allowed in SVID paths).
    if path.split('/').any(|s| s == "." || s == "..") {
        return false;
    }
    true
}

/// Return the trust domain (authority) of a SPIFFE ID, if parseable.
pub fn spiffe_trust_domain(id: &str) -> Option<String> {
    let rest = id.strip_prefix("spiffe://")?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() {
        None
    } else {
        Some(authority.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_ids() {
        assert!(valid_spiffe_id("spiffe://bv.com.br/ns/payments/sa/checkout"));
        assert!(valid_spiffe_id("spiffe://partner.com/agent/fraud-ai"));
    }

    #[test]
    fn invalid_ids() {
        assert!(!valid_spiffe_id("https://bv.com.br/x")); // wrong scheme
        assert!(!valid_spiffe_id("spiffe://bv.com.br")); // no path (root)
        assert!(!valid_spiffe_id("spiffe://bv.com.br/")); // empty path
        assert!(!valid_spiffe_id("spiffe://user@bv.com.br/x")); // userinfo
        assert!(!valid_spiffe_id("spiffe://bv.com.br:8443/x")); // port
        assert!(!valid_spiffe_id("")); // empty
    }

    #[test]
    fn reject_uppercase_trust_domain() {
        // Trust domain must be all-lowercase per SPIFFE spec §2.
        assert!(!valid_spiffe_id("spiffe://Example.org/a"));
        assert!(!valid_spiffe_id("spiffe://BV.COM.BR/ns/payments"));
    }

    #[test]
    fn reject_empty_path_segment() {
        // Double slash produces an empty segment — not a valid SVID path.
        assert!(!valid_spiffe_id("spiffe://td/a//b"));
        assert!(!valid_spiffe_id("spiffe://td//leading"));
    }

    #[test]
    fn reject_dot_dot_segment() {
        // .. traversal is forbidden in SVID paths.
        assert!(!valid_spiffe_id("spiffe://td/.."));
        assert!(!valid_spiffe_id("spiffe://td/ns/../svc"));
    }

    #[test]
    fn reject_single_dot_segment() {
        // . is forbidden in SVID paths.
        assert!(!valid_spiffe_id("spiffe://td/./a"));
        assert!(!valid_spiffe_id("spiffe://td/ns/./svc"));
    }

    #[test]
    fn valid_fully_qualified_id() {
        // Sanity-check: a well-formed ID with subdomain trust domain passes.
        assert!(valid_spiffe_id("spiffe://td.example.com/ns/svc"));
    }

    #[test]
    fn trust_domain() {
        assert_eq!(
            spiffe_trust_domain("spiffe://bv.com.br/ns/payments"),
            Some("bv.com.br".to_string())
        );
    }
}
