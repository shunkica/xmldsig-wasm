import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.crypto.AlgorithmMethod;
import javax.xml.crypto.Data;
import javax.xml.crypto.KeySelector;
import javax.xml.crypto.KeySelectorResult;
import javax.xml.crypto.NodeSetData;
import javax.xml.crypto.URIDereferencer;
import javax.xml.crypto.URIReference;
import javax.xml.crypto.URIReferenceException;
import javax.xml.crypto.XMLCryptoContext;
import javax.xml.crypto.XMLStructure;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignedInfo;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.keyinfo.KeyValue;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.ExcC14NParameterSpec;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Attr;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * The part of java.test.ts that runs in Java: verifies and makes signatures with the XML signature code of the JDK.
 *
 * Reads a job from each line of the standard input, and writes a line with the result of each. The fields of both are separated by tabs. Those of
 * a job are "verify" and the document in base64, "sign", the document, and the arguments of sign() below, or "sign message" and the document. The
 * results are what the JDK says with and without its secure validation, or "signed" and the document. If a job fails, the result is the error.
 *
 * In "verify message" and "sign message", the document is one of ISO 20022, in which an empty URI is the AppHdr, and none the Document.
 */
public class Interop {
    private static final XMLSignatureFactory FACTORY = XMLSignatureFactory.getInstance("DOM");
    private static final byte[] SECRET = "a secret for the tests".getBytes(StandardCharsets.UTF_8);

    public static void main(String[] args) throws Exception {
        // some versions have it off
        Security.setProperty("jdk.xml.dsig.hereFunctionSupported", "true");
        KeyPair rsa = generate("RSA", null), ec = generate("EC", "secp256r1");
        BufferedReader input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String line; (line = input.readLine()) != null;) {
            String[] job = line.split("\t", -1);
            byte[] xml = Base64.getDecoder().decode(job[1]);
            String result;
            try {
                boolean isMessage = job[0].endsWith(" message");
                if (job[0].startsWith("verify")) {
                    result = verify(parse(xml), true, isMessage) + "\t" + verify(parse(xml), false, isMessage);
                } else if (isMessage) {
                    result = "signed\t" + signMessage(parse(xml), rsa);
                } else {
                    result = "signed\t" + sign(parse(xml), job[2], job[3], job[4], job[5].split(" "), job[4].contains("ecdsa") ? ec : rsa);
                }
            } catch (Exception error) {
                result = message(error);
            }
            System.out.println(result);
        }
    }

    private static KeyPair generate(String algorithm, String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
        if (curve == null) {
            generator.initialize(2048);
        } else {
            generator.initialize(new ECGenParameterSpec(curve));
        }
        return generator.generateKeyPair();
    }

    private static Document parse(byte[] xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.setErrorHandler(null);
        Document document = builder.parse(new ByteArrayInputStream(xml));
        NodeList elements = document.getElementsByTagName("*");
        for (int i = 0; i < elements.getLength(); i++) {
            NamedNodeMap attributes = elements.item(i).getAttributes();
            for (int j = 0; j < attributes.getLength(); j++) {
                if (attributes.item(j).getLocalName().equalsIgnoreCase("id")) {
                    ((Element) elements.item(i)).setIdAttributeNode((Attr) attributes.item(j), true);
                }
            }
        }
        return document;
    }

    /** @param isSecure whether with the secure validation, which is the default since Java 17 */
    private static String verify(Document document, boolean isSecure, boolean isMessage) {
        try {
            Node element = document.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature").item(0);
            DOMValidateContext context = new DOMValidateContext(new KeyValueSelector(), element);
            context.setProperty("org.jcp.xml.dsig.secureValidation", isSecure);
            if (isMessage) {
                context.setURIDereferencer(new PartsOfMessage(document));
            }
            XMLSignature signature = FACTORY.unmarshalXMLSignature(context);
            if (signature.validate(context)) {
                return "valid";
            }
            return signature.getSignatureValue().validate(context) ? "wrong digest" : "wrong signature value";
        } catch (Exception error) {
            return message(error);
        }
    }

    private static String message(Throwable error) {
        while (error.getCause() != null) {
            error = error.getCause();
        }
        return (error.getClass().getSimpleName() + ": " + error.getMessage()).replace('\n', ' ');
    }

    private static class KeyValueSelector extends KeySelector {
        @Override
        public KeySelectorResult select(KeyInfo keyInfo, Purpose purpose, AlgorithmMethod method, XMLCryptoContext context) {
            if (method.getAlgorithm().contains("hmac")) {
                return () -> new SecretKeySpec(SECRET, "HMAC");
            }
            for (Object content : keyInfo.getContent()) {
                if (content instanceof KeyValue) {
                    return () -> {
                        try {
                            return ((KeyValue) content).getPublicKey();
                        } catch (KeyException error) {
                            throw new IllegalStateException(error);
                        }
                    };
                }
            }
            throw new IllegalStateException("no KeyValue");
        }
    }

    /** Finds what the references of an ISO 20022 message are to. */
    private static class PartsOfMessage implements URIDereferencer {
        private final Document document;

        PartsOfMessage(Document document) {
            this.document = document;
        }

        @Override
        public Data dereference(URIReference reference, XMLCryptoContext context) throws URIReferenceException {
            String uri = reference.getURI();
            if (uri != null && !uri.isEmpty()) {
                return FACTORY.getURIDereferencer().dereference(reference, context);
            }
            List<Node> nodes = new ArrayList<>();
            addNodes(document.getElementsByTagNameNS("*", uri == null ? "Document" : "AppHdr").item(0), nodes);
            // without <Node>, because it has no type parameter in Java 8
            return new NodeSetData() {
                @Override
                public Iterator<Node> iterator() {
                    return nodes.iterator();
                }
            };
        }

        private static void addNodes(Node node, List<Node> nodes) {
            nodes.add(node);
            NamedNodeMap attributes = node.getAttributes();
            for (int i = 0; attributes != null && i < attributes.getLength(); i++) {
                nodes.add(attributes.item(i));
            }
            for (Node child = node.getFirstChild(); child != null; child = child.getNextSibling()) {
                addNodes(child, nodes);
            }
        }
    }

    private static Reference newReference(String uri, String... transforms) throws Exception {
        List<Transform> list = new ArrayList<>();
        for (String transform : transforms) {
            list.add(FACTORY.newTransform(transform, (C14NMethodParameterSpec) null));
        }
        return FACTORY.newReference(uri, FACTORY.newDigestMethod(DigestMethod.SHA256, null), list, null, null);
    }

    /** Signs the KeyInfo, the AppHdr and the Document, and puts the signature into the Sgntr. @returns the document in base64 */
    private static String signMessage(Document document, KeyPair keys) throws Exception {
        String exclusive = CanonicalizationMethod.EXCLUSIVE;
        SignedInfo signedInfo = FACTORY.newSignedInfo(
            FACTORY.newCanonicalizationMethod(exclusive, (C14NMethodParameterSpec) null),
            FACTORY.newSignatureMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", null),
            Arrays.asList(newReference("#key", exclusive), newReference("", Transform.ENVELOPED, exclusive), newReference(null, exclusive))
        );
        KeyInfoFactory keyInfos = FACTORY.getKeyInfoFactory();
        KeyInfo keyInfo = keyInfos.newKeyInfo(Collections.singletonList(keyInfos.newKeyValue(keys.getPublic())), "key");
        DOMSignContext context = new DOMSignContext(keys.getPrivate(), document.getElementsByTagNameNS("*", "Sgntr").item(0));
        context.setURIDereferencer(new PartsOfMessage(document));
        FACTORY.newXMLSignature(signedInfo, keyInfo).sign(context);
        return serialize(document);
    }

    /**
     * Signs an element with all of its content, and puts the signature at the end of `parentId`.
     *
     * @param parentId ID of an element, or empty for the document element
     * @param transforms of the reference: URIs, for exclusive canonicalization each with "," before every prefix of its PrefixList
     * @returns the document in base64
     */
    private static String sign(Document document, String uri, String parentId, String method, String[] transforms, KeyPair keys)
        throws Exception {
        Element parent = parentId.isEmpty() ? document.getDocumentElement() : document.getElementById(parentId);
        List<Transform> list = new ArrayList<>();
        for (String transform : transforms) {
            String[] parts = transform.split(",");
            C14NMethodParameterSpec prefixes = parts.length == 1 ? null : new ExcC14NParameterSpec(Arrays.asList(parts).subList(1, parts.length));
            list.add(FACTORY.newTransform(parts[0], prefixes));
        }
        // the last transform is also what SignedInfo is canonicalized with
        String canonicalization = transforms[transforms.length - 1].split(",")[0];
        SignedInfo signedInfo = FACTORY.newSignedInfo(
            FACTORY.newCanonicalizationMethod(canonicalization, (C14NMethodParameterSpec) null),
            FACTORY.newSignatureMethod(method, null),
            Collections.singletonList(FACTORY.newReference(uri, FACTORY.newDigestMethod(DigestMethod.SHA256, null), list, null, null))
        );
        KeyInfoFactory keyInfos = FACTORY.getKeyInfoFactory();
        List<XMLStructure> keyValue = Collections.singletonList(keyInfos.newKeyValue(keys.getPublic()));
        DOMSignContext context = new DOMSignContext(method.contains("hmac") ? new SecretKeySpec(SECRET, "HMAC") : keys.getPrivate(), parent);
        FACTORY.newXMLSignature(signedInfo, keyInfos.newKeyInfo(keyValue)).sign(context);
        return serialize(document);
    }

    /** @returns the document in base64 */
    private static String serialize(Document document) throws Exception {
        Transformer serializer = TransformerFactory.newInstance().newTransformer();
        serializer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        serializer.transform(new DOMSource(document), new StreamResult(output));
        return Base64.getEncoder().encodeToString(output.toByteArray());
    }
}
