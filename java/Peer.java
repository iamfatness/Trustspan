import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.security.cert.X509CRL;
import java.util.Date;
import java.security.spec.PKCS8EncodedKeySpec;
import javax.net.ssl.*;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.*;

public final class Peer {
    private static final String GROUP = "X25519MLKEM768";
    private static final char[] STORE_PASSWORD = "trustspan-fixture".toCharArray();
    private static final int MAX_FIELD_BYTES = 65_536;

    private static X509Certificate certificate(String path) throws Exception {
        try (InputStream stream = Files.newInputStream(Path.of(path))) {
            return (X509Certificate) CertificateFactory.getInstance("X.509", "BC").generateCertificate(stream);
        }
    }

    private static byte[] bytes(String path) throws IOException {
        return Files.readAllBytes(Path.of(path));
    }

    private record SoftwarePaymentSigner(X509Certificate certificate, PrivateKey privateKey) implements PaymentSigner {
        @Override
        public ContentSigner contentSigner() throws Exception {
            return new JcaContentSignerBuilder("ML-DSA-65").setProvider("BC").build(privateKey);
        }
    }

    private static void sign(String[] args) throws Exception {
        PrivateKey privateKey = KeyFactory.getInstance("ML-DSA-65", "BC")
            .generatePrivate(new PKCS8EncodedKeySpec(bytes(args[3])));
        signPayment(args[1], args[4], new SoftwarePaymentSigner(certificate(args[2]), privateKey));
    }

    private static void signPayment(String payload, String output, PaymentSigner signer) throws Exception {
        var generator = new CMSSignedDataGenerator();
        var digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        generator.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(digests).build(signer.contentSigner(), signer.certificate()));
        generator.addCertificate(new org.bouncycastle.cert.jcajce.JcaX509CertificateHolder(signer.certificate()));
        Files.write(Path.of(output), generator.generate(new CMSProcessableByteArray(bytes(payload)), false).getEncoded("DER"));
    }

    private static boolean verify(byte[] payload, byte[] signature,
                                  X509Certificate signer, X509Certificate root) throws Exception {
        boolean[] usage = signer.getKeyUsage();
        if (usage == null || !usage[0] || root.getBasicConstraints() < 0
            || !signer.getIssuerX500Principal().equals(root.getSubjectX500Principal())) return false;
        try {
            signer.checkValidity();
            root.checkValidity();
            signer.verify(root.getPublicKey(), "BC");
        } catch (CertificateExpiredException | CertificateNotYetValidException | SignatureException exception) {
            return false;
        }

        var encoded = new CMSSignedData(signature);
        if (!encoded.isDetachedSignature()) return false;
        var detached = new CMSSignedData(new CMSProcessableByteArray(payload), signature);
        var signers = detached.getSignerInfos().getSigners();
        if (signers.size() != 1) return false;
        var identity = signers.iterator().next();
        var holder = new org.bouncycastle.cert.jcajce.JcaX509CertificateHolder(signer);
        if (!identity.getSID().match(holder)
            || !identity.getEncryptionAlgOID().equals(NISTObjectIdentifiers.id_ml_dsa_65.getId())) return false;
        try {
            return identity.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(signer));
        } catch (CMSSignerDigestMismatchException exception) {
            return false;
        }
    }

    private static SSLContext tlsContext(String transportFile, boolean server) throws Exception {
        var context = SSLContext.getInstance("TLSv1.3", "BCJSSE");
        var store = KeyStore.getInstance(server ? "PKCS12" : "JKS");
        if (server) {
            try (var input = Files.newInputStream(Path.of(transportFile))) {
                store.load(input, STORE_PASSWORD);
            }
            var keys = KeyManagerFactory.getInstance("X.509", "BCJSSE");
            keys.init(store, STORE_PASSWORD);
            context.init(keys.getKeyManagers(), null, null);
        } else {
            store.load(null, null);
            store.setCertificateEntry("localhost", certificate(transportFile));
            var trust = TrustManagerFactory.getInstance("PKIX", "BCJSSE");
            trust.init(store);
            context.init(null, trust.getTrustManagers(), null);
        }
        return context;
    }

    private static X509CRL revocationList(String file, X509Certificate root) throws Exception {
        if (file.isEmpty()) return null;
        try (var input = Files.newInputStream(Path.of(file))) {
            var crl = (X509CRL) CertificateFactory.getInstance("X.509", "BC").generateCRL(input);
            var now = new Date();
            if (!crl.getIssuerX500Principal().equals(root.getSubjectX500Principal())
                || crl.getThisUpdate().after(now) || crl.getNextUpdate() == null || !crl.getNextUpdate().after(now)
                || !root.getKeyUsage()[6]) {
                throw new IOException("CRL is outside the configured issuer or time policy");
            }
            crl.verify(root.getPublicKey(), "BC");
            return crl;
        }
    }

    private static void server(String credentialFile, String rootFile, String ledger, String crlFile,
                               String[] allowedSignerFiles, Path policyFile, int requestCount, boolean traffic) throws Exception {
        var freshness = PaymentPolicy.Freshness.load();
        var factory = tlsContext(credentialFile, true).getServerSocketFactory();
        try (var listener = (SSLServerSocket) factory.createServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))) {
            listener.setEnabledProtocols(new String[]{"TLSv1.3"});
            listener.setSoTimeout(10_000);
            System.out.println("READY " + listener.getLocalPort() + (traffic ? " " + ProcessHandle.current().pid() : ""));
            var root = certificate(rootFile);
            var crl = revocationList(crlFile, root);
            for (int i = 0; i < requestCount; i++) {
                try (var socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(10_000);
                    socket.startHandshake();
                    var allowed = policyFile == null ? java.util.Arrays.asList(allowedSignerFiles) : Files.readAllLines(policyFile);
                    var activeCrl = crl;
                    if (traffic) {
                        if (allowed.size() < 2) throw new IOException("Traffic policy is missing its signer set");
                        activeCrl = revocationList(allowed.get(0), root);
                        allowed = allowed.subList(1, allowed.size());
                    }
                    verifyPayment(socket, root, ledger, allowed, activeCrl, freshness);
                }
            }
        }
    }

    private static void verifyPayment(SSLSocket socket, X509Certificate root, String ledger,
                                      Iterable<String> allowedSignerFiles, X509CRL crl, PaymentPolicy.Freshness freshness) throws Exception {
        var stream = new DataInputStream(socket.getInputStream());
        int payloadLength = stream.readInt();
        int signatureLength = stream.readInt();
        if (payloadLength < 1 || payloadLength > MAX_FIELD_BYTES
            || signatureLength < 1 || signatureLength > MAX_FIELD_BYTES) {
            throw new IOException("Invalid payment frame lengths");
        }
        byte[] payload = new byte[payloadLength];
        byte[] signature = new byte[signatureLength];
        stream.readFully(payload);
        stream.readFully(signature);
        var receivedAt = freshness.receivedAt();
        boolean accepted = false;
        for (String signerFile : allowedSignerFiles) {
            var signer = certificate(signerFile);
            if (verify(payload, signature, signer, root) && (crl == null || !crl.isRevoked(signer))) {
                accepted = true;
                break;
            }
        }
        socket.getOutputStream().write(accepted ? PaymentPolicy.decide(payload, ledger, freshness, receivedAt) : 1);
        socket.getOutputStream().flush();
    }

    private static void client(String certificateFile, int port, String frameFile) throws Exception {
        var factory = tlsContext(certificateFile, false).getSocketFactory();
        try (var underlying = new Socket("127.0.0.1", port);
             var socket = (SSLSocket) factory.createSocket(underlying, "localhost", port, true)) {
            socket.setSoTimeout(10_000);
            socket.setEnabledProtocols(new String[]{"TLSv1.3"});
            var parameters = socket.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(parameters);
            socket.startHandshake();
            socket.getOutputStream().write(bytes(frameFile));
            socket.getOutputStream().flush();
            int response = socket.getInputStream().read();
            if (response < 0) throw new EOFException("Server closed before sending a payment verdict");
            System.out.println("VERDICT " + response);
        }
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("jdk.tls.namedGroups", GROUP);
        Security.addProvider(new BouncyCastleProvider());
        Security.addProvider(new BouncyCastleJsseProvider("BC"));
        switch (args[0]) {
            case "version" -> System.out.println(Security.getProvider("BC").getInfo());
            case "sign" -> sign(args);
            case "sign-pkcs11" -> signPayment(args[1], args[3], new Pkcs11PaymentSigner(certificate(args[2])));
            case "verify" -> {
                if (!verify(bytes(args[1]), bytes(args[2]), certificate(args[3]), certificate(args[4]))) System.exit(4);
            }
            case "server" -> server(args[1], args[2], args[3], args[4],
                java.util.Arrays.copyOfRange(args, 5, args.length), null, 1, false);
            case "cutover" -> server(args[1], args[2], "", "", new String[0], Path.of(args[3]), Integer.parseInt(args[4]), false);
            case "traffic" -> server(args[1], args[2], args[3], "", new String[0], Path.of(args[4]), Integer.parseInt(args[5]), true);
            case "client" -> client(args[1], Integer.parseInt(args[2]), args[3]);
            default -> throw new IllegalArgumentException("Unknown lab operation: " + args[0]);
        }
    }
}
