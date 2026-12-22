#!/usr/bin/env bash
# Generate the throwaway PKI for the real-mTLS Docker test (tests/x509_mtls.rs).
#
# Output (tests/mtls/, gitignored, never shipped):
#   ca.pem / ca.key              trust anchor the gateway's `tls` policy trusts (trustedCA)
#   server.pem / server.key      gateway listener cert (SAN localhost, 127.0.0.1)
#   svid.pem / svid.key          valid X.509-SVID  (URI SAN spiffe://bv.com.br/ns/payments/sa/checkout)
#   no-uri-san.pem / .key        CA-signed client cert with only a DNS SAN (no SPIFFE ID)
#   non-spiffe.pem / .key        CA-signed client cert with an https:// URI SAN (not a SPIFFE ID)
#   rogue-svid.pem / .key        well-formed SVID signed by a DIFFERENT CA (untrusted)
set -euo pipefail
cd "$(dirname "$0")"
OUT=tests/mtls
rm -rf "$OUT" && mkdir -p "$OUT"

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

mkca() { # $1 = basename, $2 = CN
  key "$OUT/$1.key"
  openssl req -new -x509 -key "$OUT/$1.key" -days 2 -subj "/CN=$2" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$OUT/$1.pem" 2>/dev/null
}

mkleaf() { # $1 = basename, $2 = CN, $3 = SAN, $4 = EKU, $5 = signing CA basename
  key "$OUT/$1.key"
  openssl req -new -key "$OUT/$1.key" -subj "/CN=$2" -out "$OUT/$1.csr" 2>/dev/null
  printf "subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n" "$3" "$4" > "$OUT/$1.ext"
  openssl x509 -req -in "$OUT/$1.csr" -CA "$OUT/$5.pem" -CAkey "$OUT/$5.key" -CAcreateserial \
    -days 2 -extfile "$OUT/$1.ext" -out "$OUT/$1.pem" 2>/dev/null
  rm -f "$OUT/$1.csr" "$OUT/$1.ext"
}

mkca ca "Test SPIFFE CA"
mkca rogue-ca "Rogue CA"
mkleaf server     localhost  "DNS:localhost,IP:127.0.0.1"                              serverAuth ca
mkleaf svid       checkout   "URI:spiffe://bv.com.br/ns/payments/sa/checkout"          clientAuth ca
mkleaf no-uri-san nospiffe   "DNS:workload.bv.com.br"                                  clientAuth ca
mkleaf non-spiffe httpuri    "URI:https://bv.com.br/x"                                 clientAuth ca
mkleaf rogue-svid rogue      "URI:spiffe://bv.com.br/ns/payments/sa/checkout"          clientAuth rogue-ca
rm -f "$OUT"/*.srl "$OUT/rogue-ca.key"
echo "Done. Throwaway mTLS PKI written to $OUT/ (gitignored)."
