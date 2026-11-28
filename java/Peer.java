import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import javax.net.ssl.*;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.bouncycastle.operator.jcajce.*;

public final class Peer {
    private static final String GROUP = "X25519MLKEM768";
    private static final char[] STORE_PASSWORD = "trustspan-fixture".toCharArray();
    private static final byte[] REQUEST = "trustspan-lab\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final byte[] RESPONSE = "trustspan-ack\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

    private static X509Certificate certificate(String path) throws Exception {
        try (InputStream stream = Files.newInputStream(Path.of(path))) {
            return (X509Certificate) CertificateFactory.getInstance("X.509", "BC").generateCertificate(stream);
        }
    }

    private static byte[] bytes(String path) throws IOException {
        return Files.readAllBytes(Path.of(path));
    }

    private static void sign(String[] args) throws Exception {
        X509Certificate signer = certificate(args[2]);
        PrivateKey privateKey = KeyFactory.getInstance("ML-DSA-65", "BC")
            .generatePrivate(new PKCS8EncodedKeySpec(bytes(args[3])));
        var generator = new CMSSignedDataGenerator();
        var digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        var signature = new JcaContentSignerBuilder("ML-DSA-65").setProvider("BC").build(privateKey);
        generator.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(digests).build(signature, signer));
        generator.addCertificate(new org.bouncycastle.cert.jcajce.JcaX509CertificateHolder(signer));
        Files.write(Path.of(args[4]), generator.generate(new CMSProcessableByteArray(bytes(args[1])), false)
            .getEncoded("DER"));
    }

    private static boolean verify(String[] args) throws Exception {
        var signer = certificate(args[3]);
        var root = certificate(args[4]);
        signer.checkValidity();
        root.checkValidity();
        signer.verify(root.getPublicKey(), "BC");
        if (!signer.getKeyUsage()[0] || root.getBasicConstraints() < 0) return false;

        var encoded = new CMSSignedData(bytes(args[2]));
        if (!encoded.isDetachedSignature()) return false;
        var detached = new CMSSignedData(new CMSProcessableByteArray(bytes(args[1])), bytes(args[2]));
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

    private static void requireMessage(SSLSocket socket, byte[] message) throws IOException {
        if (!Arrays.equals(socket.getInputStream().readNBytes(message.length), message)) {
            throw new IOException("Unexpected TLS application data");
        }
    }

    private static void server(String credentialFile) throws Exception {
        var factory = tlsContext(credentialFile, true).getServerSocketFactory();
        try (var listener = (SSLServerSocket) factory.createServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            listener.setEnabledProtocols(new String[]{"TLSv1.3"});
            listener.setSoTimeout(10_000);
            System.out.println("READY " + listener.getLocalPort());
            try (var socket = (SSLSocket) listener.accept()) {
                socket.setSoTimeout(10_000);
                socket.startHandshake();
                requireMessage(socket, REQUEST);
                socket.getOutputStream().write(RESPONSE);
                socket.getOutputStream().flush();
            }
        }
    }

    private static void client(String certificateFile, int port) throws Exception {
        var factory = tlsContext(certificateFile, false).getSocketFactory();
        try (var underlying = new Socket("127.0.0.1", port);
             var socket = (SSLSocket) factory.createSocket(underlying, "localhost", port, true)) {
            socket.setSoTimeout(10_000);
            socket.setEnabledProtocols(new String[]{"TLSv1.3"});
            var parameters = socket.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(parameters);
            socket.startHandshake();
            socket.getOutputStream().write(REQUEST);
            socket.getOutputStream().flush();
            requireMessage(socket, RESPONSE);
        }
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("jdk.tls.namedGroups", GROUP);
        Security.addProvider(new BouncyCastleProvider());
        Security.addProvider(new BouncyCastleJsseProvider("BC"));
        switch (args[0]) {
            case "version" -> System.out.println(Security.getProvider("BC").getInfo());
            case "sign" -> sign(args);
            case "verify" -> { if (!verify(args)) System.exit(4); }
            case "server" -> server(args[1]);
            case "client" -> client(args[1], Integer.parseInt(args[2]));
            default -> throw new IllegalArgumentException("Unknown lab operation: " + args[0]);
        }
    }
}
