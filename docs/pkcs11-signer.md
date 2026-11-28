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

CI uses a software command double to check the OpenSC argument contract. The emitted CMS is verified by both OpenSSL and Bouncy Castle. The negative case rejects a valid signature from a token command whose key differs from the certificate. Vendor firmware, PIN handling, key attributes, throughput, and hardware custody need validation on the selected pilot module. [OASIS PKCS #11 v3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html) · [OpenSC release](https://github.com/OpenSC/OpenSC/releases/tag/0.27.1)
