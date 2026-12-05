#!/usr/bin/env bash
# Generate the X.509-SVID certificate fixtures for the x509_svid tests.
#
# WHY: the X.509-SVID path extracts the SPIFFE ID from a cert's URI SAN. The tests need certs with
# specific SAN shapes (one spiffe:// URI, none, two, a non-spiffe URI). These are self-signed with a
# THROWAWAY key (tests/fixtures/svid-key.pem) that is deliberately NOT shipped — the cert files are
# public (certs carry only public keys), the signing key is disposable and gitignored.
#
# Usage: ./gen-x509-fixtures.sh   (run once after unpacking, before `cargo test --test x509_svid`)
set -euo pipefail
cd "$(dirname "$0")"
FIX=tests/fixtures
mkdir -p "$FIX"
KEY="$FIX/svid-key.pem"

# One throwaway EC P-256 key signs all fixture certs (certs expose only the public half).
openssl ecparam -name prime256v1 -genkey -noout -out "$KEY" 2>/dev/null

# Make a self-signed cert with a given CN and subjectAltName.
#   $1 = output basename   $2 = CN   $3 = SAN spec (openssl -addext value)
mkcert() {
  openssl req -new -x509 -key "$KEY" -days 3650 \
    -subj "/CN=$2" -addext "subjectAltName=$3" \
    -out "$FIX/$1.pem" 2>/dev/null
  echo "  generated $FIX/$1.pem  (SAN: $3)"
}

# valid X.509-SVID: exactly one spiffe:// URI SAN
mkcert svid-spiffe        checkout "URI:spiffe://bv.com.br/ns/payments/sa/checkout"
# no URI SAN at all (only DNS) -> no SPIFFE ID
mkcert svid-no-uri-san    nospiffe "DNS:example.com"
# two URI SANs -> invalid per SPIFFE (must be exactly one)
mkcert svid-two-uri-san   twosan   "URI:spiffe://bv.com.br/a,URI:spiffe://bv.com.br/b"
# one URI SAN but not spiffe:// -> not a SPIFFE ID
mkcert svid-non-spiffe-uri httpuri "URI:https://bv.com.br/x"

echo "Done. X.509-SVID cert fixtures written to $FIX/ (signed by throwaway $KEY, not shipped)."
