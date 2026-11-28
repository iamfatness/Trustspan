import java.nio.file.*;
import java.security.MessageDigest;
import java.util.HexFormat;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.validation.SchemaFactory;
import org.w3c.dom.Element;

final class SchemaCheck {
    private static final String LAB = "urn:trustspan:lab:payment:0";
    private static final String HEADER = "urn:iso:std:iso:20022:tech:xsd:head.001.001.02";
    private static final String PAYMENT = "urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08";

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

    private static String validate(Path schema, Element section) throws Exception {
        var factory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        factory.newSchema(schema.toFile()).newValidator().validate(new DOMSource(section));
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(schema)));
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 3) throw new IllegalArgumentException("Expected fixture, header schema and payment schema");
        var factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        var root = factory.newDocumentBuilder().parse(Path.of(args[0]).toFile()).getDocumentElement();
        if (!LAB.equals(root.getNamespaceURI()) || !"Payment".equals(root.getLocalName())) {
            throw new IllegalArgumentException("Expected Trustspan lab envelope");
        }
        var header = validate(Path.of(args[1]), section(root, HEADER, "AppHdr"));
        var payment = validate(Path.of(args[2]), section(root, PAYMENT, "Document"));
        System.out.printf("""
            {
              "verdict": "passed",
              "head.001.001.02": "%s",
              "pacs.008.001.08": "%s"
            }
            """, header, payment);
    }
}
