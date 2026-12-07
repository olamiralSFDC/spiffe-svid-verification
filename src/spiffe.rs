// SPIFFE ID helpers + X.509-SVID SAN extraction.
//
// SPIFFE ID format (spiffe://<trust-domain>/<path>):
//   * scheme MUST be "spiffe"
//   * trust domain = the authority (host); non-empty; lowercase; no userinfo/port
//   * path MUST be present and non-root (a leaf SVID has a non-empty path component)
// X.509-SVID: the SPIFFE ID is the SINGLE URI SAN in the leaf certificate. Exactly one URI SAN is
// required; 0 or >1 URI SANs → reject.

use x509_parser::prelude::*;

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

/// Parse an X.509 certificate (PEM or base64 DER as forwarded by the gateway) and extract the
/// single URI SAN = the SPIFFE ID. Enforces the SPIFFE rule: exactly one URI SAN.
pub fn spiffe_id_from_cert(cert: &str) -> std::result::Result<String, (&'static str, String)> {
    let der = decode_cert_to_der(cert).map_err(|e| ("cert_parse_failed", e))?;
    let (_, parsed) =
        X509Certificate::from_der(&der).map_err(|e| ("cert_parse_failed", format!("{e:?}")))?;

    // Collect URI SANs.
    let mut uris: Vec<String> = Vec::new();
    for ext in parsed.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::URI(u) = name {
                    uris.push(u.to_string());
                }
            }
        }
    }
    match uris.len() {
        0 => Err((
            "no_uri_san",
            "certificate has no URI SAN (no SPIFFE ID)".to_string(),
        )),
        1 => Ok(uris.remove(0)),
        n => Err((
            "multiple_uri_sans",
            format!("certificate has {n} URI SANs; SPIFFE requires exactly one"),
        )),
    }
}

/// Percent-decode a string (any `%XX` escape). Flex/Envoy SSL-forwarding percent-encodes the whole
/// forwarded PEM, so the base64 body's `/ + =` arrive as `%2F %2B %3D` — a partial unescape of only
/// whitespace escapes would corrupt the base64. Decode every valid `%XX`; leave anything else as-is.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Accept the forwarded cert as PEM, URL-encoded PEM, or raw base64 DER. Return DER bytes.
fn decode_cert_to_der(cert: &str) -> std::result::Result<Vec<u8>, String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    // Gateways percent-encode the forwarded PEM; fully undo it, then normalise tabs to newlines.
    let decoded = percent_decode(cert).replace('\t', "\n");
    let s = decoded.trim();
    if s.contains("BEGIN CERTIFICATE") {
        // PEM → strip header/footer, base64-decode the body.
        let b64: String = s
            .lines()
            .filter(|l| !l.contains("BEGIN CERTIFICATE") && !l.contains("END CERTIFICATE"))
            .collect::<Vec<_>>()
            .join("");
        let b64 = b64.replace(char::is_whitespace, "");
        STANDARD
            .decode(b64)
            .map_err(|e| format!("PEM base64 decode failed: {e}"))
    } else {
        // Assume raw base64 DER.
        let b64 = s.replace(char::is_whitespace, "");
        STANDARD
            .decode(b64)
            .map_err(|e| format!("DER base64 decode failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_ids() {
        assert!(valid_spiffe_id(
            "spiffe://bv.com.br/ns/payments/sa/checkout"
        ));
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

    const SVID_PEM: &str = include_str!("../tests/fixtures/svid-spiffe.pem");
    const EXPECTED_ID: &str = "spiffe://bv.com.br/ns/payments/sa/checkout";

    /// Minimal percent-encoder (mirrors what Flex/Envoy SSL-forwarding does to the PEM).
    fn percent_encode(s: &str) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            // Encode everything that isn't an unreserved URL char — in particular the
            // base64 body's `/ + =` and all newlines/spaces.
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        out
    }

    #[test]
    fn cert_parse_raw_pem() {
        assert_eq!(spiffe_id_from_cert(SVID_PEM).unwrap(), EXPECTED_ID);
    }

    #[test]
    fn cert_parse_percent_encoded_pem() {
        // Flex forwards the PEM percent-encoded; the base64 body's `/ + =` become `%2F %2B %3D`.
        // A partial unescape would corrupt the base64 — this is the live-found regression.
        let encoded = percent_encode(SVID_PEM);
        assert!(encoded.contains("%2F") || encoded.contains("%2B") || encoded.contains('%'));
        assert_eq!(spiffe_id_from_cert(&encoded).unwrap(), EXPECTED_ID);
    }
}
