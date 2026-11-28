import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.concurrent.TimeUnit;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.RuntimeOperatorException;

final class Pkcs11PaymentSigner implements PaymentSigner {
    private static final String PIN = "TRUSTSPAN_PKCS11_PIN";
    private static final int SIGNATURE_BYTES = 3309;
    private static final AlgorithmIdentifier ALGORITHM = new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_65);

    private final X509Certificate certificate;
    private final String tool;
    private final String module;
    private final String token;
    private final String keyId;

    Pkcs11PaymentSigner(X509Certificate certificate) throws Exception {
        this.certificate = certificate;
        if (!"ML-DSA-65".equalsIgnoreCase(certificate.getPublicKey().getAlgorithm())) {
            throw new IOException("Token signer requires an ML-DSA-65 certificate");
        }
        tool = System.getenv().getOrDefault("TRUSTSPAN_PKCS11_TOOL", "pkcs11-tool");
        module = Path.of(required("TRUSTSPAN_PKCS11_MODULE")).toRealPath().toString();
        token = required("TRUSTSPAN_PKCS11_TOKEN");
        keyId = required("TRUSTSPAN_PKCS11_KEY_ID");
        if (!keyId.matches("(?i)(?:[0-9a-f]{2}){1,64}")) throw new IOException("Invalid PKCS #11 key ID");
        required(PIN);
    }

    private static String required(String variable) throws IOException {
        String value = System.getenv(variable);
        if (value == null || value.isBlank()) throw new IOException("Missing " + variable);
        return value;
    }

    @Override
    public X509Certificate certificate() {
        return certificate;
    }

    @Override
    public ContentSigner contentSigner() {
        return new ContentSigner() {
            private final ByteArrayOutputStream signedBytes = new ByteArrayOutputStream();

            @Override
            public AlgorithmIdentifier getAlgorithmIdentifier() {
                return ALGORITHM;
            }

            @Override
            public OutputStream getOutputStream() {
                return signedBytes;
            }

            @Override
            public byte[] getSignature() {
                try {
                    return sign(signedBytes.toByteArray());
                } catch (InterruptedException error) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeOperatorException("PKCS #11 signing was interrupted", error);
                } catch (Exception error) {
                    throw new RuntimeOperatorException("PKCS #11 signing failed", error);
                }
            }
        };
    }

    private byte[] sign(byte[] message) throws Exception {
        Path temporary = Files.createTempDirectory("trustspan-pkcs11-");
        Path input = temporary.resolve("signed-attributes.der");
        Path output = temporary.resolve("signature.bin");
        Process adapter = null;
        try {
            Files.write(input, message);
            adapter = new ProcessBuilder(tool, "--module", module, "--token-label", token,
                "--id", keyId, "--login", "--pin", "env:" + PIN,
                "--sign", "--mechanism", "ML-DSA", "--input-file", input.toString(), "--output-file", output.toString())
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start();
            if (!adapter.waitFor(30, TimeUnit.SECONDS)) throw new IOException("PKCS #11 signing timed out");
            if (adapter.exitValue() != 0) throw new IOException("PKCS #11 tool returned exit code " + adapter.exitValue());
            if (Files.size(output) != SIGNATURE_BYTES) throw new IOException("Token returned an invalid ML-DSA-65 signature length");
            byte[] signature = Files.readAllBytes(output);
            var verifier = Signature.getInstance("ML-DSA-65", "BC");
            verifier.initVerify(certificate);
            verifier.update(message);
            if (!verifier.verify(signature)) throw new IOException("Token signature does not match the selected certificate");
            return signature;
        } finally {
            if (adapter != null && adapter.isAlive()) adapter.destroyForcibly();
            Files.deleteIfExists(output);
            Files.deleteIfExists(input);
            Files.deleteIfExists(temporary);
        }
    }
}
