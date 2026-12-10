#!/usr/bin/env bash
set -euo pipefail

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

javac -cp "$TRUSTSPAN_BC_CLASSPATH" -d "$work" java/Peer.java java/PaymentPolicy.java java/PaymentSigner.java java/Pkcs11PaymentSigner.java
peer=(java -cp "$work:$TRUSTSPAN_BC_CLASSPATH" Peer)
openssl req -x509 -newkey ML-DSA-65 -noenc -days 1 -subj /CN=PKCS11-contract-issuer \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
  -keyout "$work/issuer-key.pem" -out "$work/issuer.pem"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' > "$work/leaf.cnf"

make_leaf() {
  local name="$1" serial="$2"
  openssl req -new -newkey ML-DSA-65 -noenc -subj /CN=LAB-BANK-A \
    -keyout "$work/$name-key.pem" -out "$work/$name.csr"
  openssl x509 -req -in "$work/$name.csr" -CA "$work/issuer.pem" -CAkey "$work/issuer-key.pem" \
    -days 1 -set_serial "$serial" -extfile "$work/leaf.cnf" -out "$work/$name.pem"
}

make_leaf signer 1
make_leaf wrong 2
install -m 700 test/pkcs11-double.mjs "$work/pkcs11-tool"
touch "$work/module"

export TRUSTSPAN_PKCS11_TOOL="$work/pkcs11-tool"
export TRUSTSPAN_PKCS11_MODULE="$work/module"
export TRUSTSPAN_PKCS11_TOKEN=test-token
export TRUSTSPAN_PKCS11_KEY_ID=01
export TRUSTSPAN_PKCS11_PIN=synthetic-test-pin
export TRUSTSPAN_TEST_TOKEN_KEY="$work/signer-key.pem"

"${peer[@]}" sign-pkcs11 fixtures/payment.xml "$work/signer.pem" "$work/payment.der"
"${peer[@]}" verify fixtures/payment.xml "$work/payment.der" "$work/signer.pem" "$work/issuer.pem"
openssl cms -verify -binary -inform DER -in "$work/payment.der" -content fixtures/payment.xml \
  -CAfile "$work/issuer.pem" -no-CApath -no-CAstore -purpose any -out /dev/null

if "${peer[@]}" sign-pkcs11 fixtures/payment.xml "$work/wrong.pem" "$work/wrong.der" 2>"$work/wrong.log"; then
  echo 'PKCS #11 signing unexpectedly accepted a mismatched key' >&2
  exit 1
fi
grep -Fq 'Token signature does not match the selected certificate' "$work/wrong.log"
test ! -e "$work/wrong.der"
echo 'PKCS #11 command contract, CMS interoperability, and certificate mismatch checks passed'

if [[ -n "${TRUSTSPAN_PKCS11_FIXTURE_EVIDENCE:-}" ]]; then
  cp fixtures/payment.xml "$work/payment.xml"
  revision="${GITHUB_SHA:-}"
  if [[ -z "$revision" ]]; then
    if [[ -f SOURCE_COMMIT ]]; then revision="$(cat SOURCE_COMMIT)"; else revision="$(git rev-parse HEAD)"; fi
  fi
  node src/pkcs11-fixture-evidence.mjs capture "$work" "$revision" "$TRUSTSPAN_PKCS11_FIXTURE_EVIDENCE"
fi
