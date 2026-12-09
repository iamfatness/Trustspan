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

Vendor firmware, PIN handling, key attributes, throughput, and hardware custody need validation on the selected pilot module. [Interop Lab profiles](profiles.md) · [Trust Observability priorities](must-have-features.md) · [OASIS PKCS #11 v3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html) · [OpenSC release](https://github.com/OpenSC/OpenSC/releases/tag/0.27.1)
