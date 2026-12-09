import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.SchemaFactory;
import org.w3c.dom.Element;

final class SchemaCheck {
    private static final String LAB = "urn:trustspan:lab:payment:0";
    private static final String HEADER = "urn:iso:std:iso:20022:tech:xsd:head.001.001.02";
    private static final String PAYMENT = "urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08";
    private static final String FIXTURE_SHA256 = "8d7e98d432e1ac5a4d97be99cf72dbce5e7b947f603d6161c0821f4456e904bb";
    private static final String HEADER_SHA256 = "730d4f342859b57be250b4215973adc36c7e60b0c48f171e1b4b5584dc355247";
    private static final String PAYMENT_SHA256 = "cf048155f70cacd03f1f1dfadf66cba8752be93c249c267351782fd6adb023f7";

    private static Element section(Element envelope, String namespace, String name) {
        Element result = null;
        for (var node = envelope.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element child && namespace.equals(child.getNamespaceURI())
                && name.equals(child.getLocalName())) {
                if (result != null) throw new IllegalArgumentException("Multiple " + name + " sections");
                result = child;
            }
        }
        if (result == null) throw new IllegalArgumentException("Missing " + name);
        return result;
    }

    private static String digest(byte[] bytes, String expected, String input) throws Exception {
        var sha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        if (expected != null && !expected.equals(sha256)) {
            throw new IllegalArgumentException(input + " SHA-256 differs from the pinned fixture evidence");
        }
        return sha256;
    }

    private static void validate(byte[] schema, Element section) throws Exception {
        var factory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        factory.newSchema(new StreamSource(new ByteArrayInputStream(schema))).newValidator().validate(new DOMSource(section));
    }

    public static void main(String[] args) throws Exception {
        var pinned = args.length == 4 && "--pinned".equals(args[0]);
        if (args.length != 3 && !pinned) {
            throw new IllegalArgumentException("Expected [--pinned] fixture, header schema and payment schema");
        }
        var offset = pinned ? 1 : 0;
        var fixture = Files.readAllBytes(Path.of(args[offset]));
        var headerSchema = Files.readAllBytes(Path.of(args[offset + 1]));
        var paymentSchema = Files.readAllBytes(Path.of(args[offset + 2]));
        var fixtureDigest = digest(fixture, pinned ? FIXTURE_SHA256 : null, "Payment fixture");
        var header = digest(headerSchema, pinned ? HEADER_SHA256 : null, "head.001.001.02");
        var payment = digest(paymentSchema, pinned ? PAYMENT_SHA256 : null, "pacs.008.001.08");
        var factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        var root = factory.newDocumentBuilder().parse(new ByteArrayInputStream(fixture)).getDocumentElement();
        if (!LAB.equals(root.getNamespaceURI()) || !"Payment".equals(root.getLocalName())) {
            throw new IllegalArgumentException("Expected Trustspan lab envelope");
        }
        validate(headerSchema, section(root, HEADER, "AppHdr"));
        validate(paymentSchema, section(root, PAYMENT, "Document"));
        var pinnedEvidence = pinned ? "\n  \"evidenceClass\": \"fixture\",\n  \"fixtureSha256\": \"" + fixtureDigest + "\"," : "";
        System.out.printf("""
            {
              "verdict": "passed",%s
              "head.001.001.02": "%s",
              "pacs.008.001.08": "%s"
            }
            """, pinnedEvidence, header, payment);
    }
}
