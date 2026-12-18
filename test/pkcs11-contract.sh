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

revision="${GITHUB_SHA:-}"
if [[ -z "$revision" ]]; then
  if [[ -f SOURCE_COMMIT ]]; then revision="$(cat SOURCE_COMMIT)"; else revision="$(git rev-parse HEAD)"; fi
fi
export TRUSTSPAN_PKCS11_TOKEN_SERIAL=TEST01
export TRUSTSPAN_PKCS11_JAVA_CLASSPATH="$work:$TRUSTSPAN_BC_CLASSPATH"
qualification=(node src/interop-pkcs11-qualification.mjs)
certificates=("$work/issuer.pem" "$work/signer.pem" "$work/wrong.pem")
openssl genpkey -algorithm ED25519 -out "$work/operator-private.pem"
openssl pkey -in "$work/operator-private.pem" -pubout -out "$work/operator-public.pem"
"${qualification[@]}" prepare fixture "$revision" "${certificates[@]}" > "$work/enrollment.json"
"${qualification[@]}" capture "$work/enrollment.json" "${certificates[@]}" "$work/operator-private.pem" "$work/qualification.json"
"${qualification[@]}" verify "$work/qualification.json" "$work/enrollment.json" "$work/operator-public.pem" "$revision"

if TRUSTSPAN_TEST_TOKEN_EXTRACTABLE=1 "${qualification[@]}" capture "$work/enrollment.json" "${certificates[@]}" \
    "$work/operator-private.pem" "$work/extractable.json" 2>"$work/extractable.log"; then
  echo 'Qualification unexpectedly accepted an extractable key' >&2
  exit 1
fi
grep -Fq 'never-extractable signing key' "$work/extractable.log"
test ! -e "$work/extractable.json"
"${qualification[@]}" prepare owned-staging "$revision" "${certificates[@]}" > "$work/hardware.json"
if "${qualification[@]}" capture "$work/hardware.json" "${certificates[@]}" \
    "$work/operator-private.pem" "$work/software-as-hardware.json" 2>"$work/hardware.log"; then
  echo 'Qualification unexpectedly accepted software-only signing as hardware' >&2
  exit 1
fi
grep -Fq 'did not report hardware ML-DSA signing' "$work/hardware.log"
test ! -e "$work/software-as-hardware.json"
"${qualification[@]}" prepare fixture "$revision" "${certificates[@]}" > "$work/fresh-enrollment.json"
for enrollment in hardware fresh-enrollment; do
  if "${qualification[@]}" verify "$work/qualification.json" "$work/$enrollment.json" "$work/operator-public.pem" \
      "$revision" 2>"$work/substitution.log"; then
    echo 'Qualification unexpectedly accepted a different enrollment' >&2
    exit 1
  fi
  grep -Fq 'differs from the independent enrollment' "$work/substitution.log"
done
export TRUSTSPAN_PKCS11_TOKEN_SERIAL=OTHER01
"${qualification[@]}" prepare fixture "$revision" "${certificates[@]}" > "$work/other-token.json"
if "${qualification[@]}" capture "$work/other-token.json" "${certificates[@]}" \
    "$work/operator-private.pem" "$work/wrong-token.json" 2>"$work/wrong-token.log"; then
  echo 'Qualification unexpectedly accepted a different token serial' >&2
  exit 1
fi
grep -Fq 'does not match the enrolled serial' "$work/wrong-token.log"
test ! -e "$work/wrong-token.json"
if grep -Fq "$TRUSTSPAN_PKCS11_PIN" "$work/qualification.json" "$work/"*.log; then
  echo 'PKCS #11 qualification emitted the token PIN' >&2
  exit 1
fi

if [[ -n "${TRUSTSPAN_PKCS11_FIXTURE_EVIDENCE:-}" ]]; then
  cp fixtures/payment.xml "$work/payment.xml"
  node src/pkcs11-fixture-evidence.mjs capture "$work" "$revision" "$TRUSTSPAN_PKCS11_FIXTURE_EVIDENCE"
  cp "$work/qualification.json" "$TRUSTSPAN_PKCS11_FIXTURE_EVIDENCE/qualification.json"
  cp "$work/enrollment.json" "$TRUSTSPAN_PKCS11_FIXTURE_EVIDENCE/qualification-enrollment.json"
  cp "$work/operator-public.pem" "$TRUSTSPAN_PKCS11_FIXTURE_EVIDENCE/qualification-operator.pem"
fi
