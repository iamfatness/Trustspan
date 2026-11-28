import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.HexFormat;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.*;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

final class PaymentPolicy {
    private static final String LAB = "urn:trustspan:lab:payment:0";
    private static final String HEADER = "urn:iso:std:iso:20022:tech:xsd:head.001.001.02";
    private static final String BODY = "urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08";

    static int decide(byte[] payload, String ledger) throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        String sender;
        String recipient;
        String flow;
        String id;
        try {
            var xml = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(payload)).toString();
            var root = factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml))).getDocumentElement();
            if (!LAB.equals(root.getNamespaceURI()) || !"Payment".equals(root.getLocalName())) return 2;
            var header = child(root, HEADER, "AppHdr");
            var body = child(root, BODY, "Document");
            sender = text(child(header, HEADER, "Fr", "FIId", "FinInstnId", "Othr", "Id"));
            recipient = text(child(header, HEADER, "To", "FIId", "FinInstnId", "Othr", "Id"));
            flow = text(child(header, HEADER, "MsgDefIdr"));
            id = text(child(header, HEADER, "BizMsgIdr"));
            String bodyId = text(child(body, BODY, "FIToFICstmrCdtTrf", "GrpHdr", "MsgId"));
            if (!"LAB-BANK-A".equals(sender) || !"LAB-BANK-B".equals(recipient)
                || !"pacs.008.001.08".equals(flow) || !id.matches("[A-Z0-9-]{1,35}") || !id.equals(bodyId)) {
                return 2;
            }
        } catch (IOException | SAXException | IllegalArgumentException exception) {
            return 2;
        }
        if (ledger.isEmpty()) return 0;
        var businessKey = String.join("\n", sender, recipient, flow, id);
        var hash = MessageDigest.getInstance("SHA-256").digest(businessKey.getBytes(StandardCharsets.UTF_8));
        var marker = Path.of(ledger, HexFormat.of().formatHex(hash));
        try (var file = FileChannel.open(marker, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            file.force(true);
        } catch (FileAlreadyExistsException duplicate) {
            return 3;
        }
        return 0;
    }

    private static Element child(Element root, String namespace, String... names) {
        for (String name : names) {
            Element match = null;
            for (var node = root.getFirstChild(); node != null; node = node.getNextSibling()) {
                if (node instanceof Element element && namespace.equals(element.getNamespaceURI())
                    && name.equals(element.getLocalName())) {
                    if (match != null) throw new IllegalArgumentException("Ambiguous field");
                    match = element;
                }
            }
            if (match == null) throw new IllegalArgumentException("Missing field");
            root = match;
        }
        return root;
    }

    private static String text(Element element) {
        var value = new StringBuilder();
        for (Node child = element.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child instanceof Element) throw new IllegalArgumentException("Nested identity value");
            if (child instanceof Text text) value.append(text.getData());
        }
        return value.toString();
    }
}
