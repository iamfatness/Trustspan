# PKCS #11 pilot signer

Trustspan’s payment signer interface exposes a certificate and a CMS content signer. The software implementation uses a lab key. The PKCS #11 implementation sends the CMS signed attributes to a token using pure ML-DSA and verifies the returned ML-DSA-65 signature against the configured certificate before writing detached CMS.

## Setup

Provision a non-exportable ML-DSA-65 signing key in the token, record its hex `CKA_ID`, and obtain the corresponding signing certificate from the pilot CA. Keep the key in the token. Use a PKCS #11 module exposing `CKM_ML_DSA` and OpenSC `pkcs11-tool` 0.27.1 or a compatible build.

| Setting | Meaning |
|---|---|
| `TRUSTSPAN_PKCS11_MODULE` | Path to the vendor module |
| `TRUSTSPAN_PKCS11_TOKEN` | Exact token label |
| `TRUSTSPAN_PKCS11_KEY_ID` | Hex object ID for the ML-DSA-65 private key |
| `TRUSTSPAN_PKCS11_PIN` | Test token PIN supplied by the pilot's secret injection method |
| `TRUSTSPAN_PKCS11_TOOL` | Optional executable path. The default is `pkcs11-tool`. |

Supply the PIN in the process environment. The adapter passes the name of that variable to OpenSC and suppresses provider output. Signer failures stop publication of a new CMS signature. Use separate output paths per payment.

After resolving the pinned Java dependencies:

```sh
mkdir -p artifacts/classes
javac -cp "$TRUSTSPAN_BC_CLASSPATH" -d artifacts/classes \
  java/Peer.java java/PaymentPolicy.java java/PaymentSigner.java java/Pkcs11PaymentSigner.java
java -cp "artifacts/classes:$TRUSTSPAN_BC_CLASSPATH" Peer sign-pkcs11 \
  fixtures/payment.xml signing-certificate.pem artifacts/hsm-signature.der
java -cp "artifacts/classes:$TRUSTSPAN_BC_CLASSPATH" Peer verify \
  fixtures/payment.xml artifacts/hsm-signature.der signing-certificate.pem issuer.pem
```

## Replay the software fixture

The Interop Lab workflow uses a software command double to check the OpenSC argument contract. OpenSSL and Bouncy Castle verify the emitted CMS. The contract test also checks that the adapter rejects a token-command signature whose key differs from the selected certificate.

Download the `interop-evidence` artifact from a successful Interop Lab run and check out the source commit recorded for that run. Use OpenSSL 3.5 or later to replay the detached signature offline. Pass the checked-out revision independently of the artifact.

```sh
node src/pkcs11-fixture-evidence.mjs verify /path/to/interop-evidence/pkcs11-fixture "$(git rev-parse HEAD)"
```

The verifier checks the recorded file digests and verifies the signed ISO 20022 payment at the recorded fixture time against the included lab certificate chain. It repeats verification with a changed amount and with the other certificate, and requires both to fail. The artifact contains synthetic payment bytes, public certificates, and the detached signature. The CI run supplies the provenance for the fixture time, software command contract, and source revision.

## Qualify a selected module and replay the signed result

Use the compiled classes from setup and the pilot CA that directly issued both the selected signer certificate and a test certificate for a different key. For qualification, set `TRUSTSPAN_PKCS11_TOOL` to the absolute OpenSC executable path, set `TRUSTSPAN_PKCS11_TOKEN_SERIAL` to the selected token's serial, and set `TRUSTSPAN_PKCS11_JAVA_CLASSPATH` to the compiled classes and pinned Bouncy Castle dependencies. Supply the test PIN through the existing environment variable for capture.

Prepare a fresh enrollment with the reviewed source commit. The enrollment records a random synthetic payment challenge, the module and tool digests, digests of the token label, serial and key ID, and the three certificate fingerprints. Use `fixture`, `owned-staging`, or `live-customer` to identify the actual environment. The reviewer retains the expected enrollment and the operator's Ed25519 public key independently of the evidence export.

```sh
export TRUSTSPAN_PKCS11_JAVA_CLASSPATH="artifacts/classes:$TRUSTSPAN_BC_CLASSPATH"
revision="$(git rev-parse HEAD)"
node src/interop-pkcs11-qualification.mjs prepare owned-staging "$revision" \
  issuer.pem signing-certificate.pem other-certificate.pem > enrollment.json
node src/interop-pkcs11-qualification.mjs capture enrollment.json \
  issuer.pem signing-certificate.pem other-certificate.pem operator-private.pem qualification.json
node src/interop-pkcs11-qualification.mjs verify \
  qualification.json enrollment.json operator-public.pem "$revision"
```

For a packaged CLI, set `revision` from its verified `SOURCE_COMMIT`. Capture checks the selected token serial and exact private key ID before and after signing. It records the hardware and firmware versions and requires the selected key to report signing, local generation, sensitivity, and non-extractability. Staging and customer captures also require the module to advertise hardware support for `CKM_ML_DSA` signing. The exported packet includes the operator signature, public certificates, a detached CMS signature, and normalized module observations. It omits the PIN, private keys, raw provider output, and token identifiers in plaintext.

Offline verification checks the expected enrollment, operator signature, fresh synthetic payment, and CA-pinned ML-DSA-65 CMS. It requires rejection of a changed amount and of the same CMS with a different enrolled certificate. It also reports the elapsed signing command time, including JVM startup. Module capability and firmware fields are operator-signed reports of what the provider returned. Physical custody, production PIN handling, and sustained throughput require separate verification on the selected hardware. [Interop Lab profiles](profiles.md) · [Trust Observability priorities](must-have-features.md) · [OASIS PKCS #11 v3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html) · [OpenSC release](https://github.com/OpenSC/OpenSC/releases/tag/0.27.1)
