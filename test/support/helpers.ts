import assert from "node:assert/strict";
import { createHash, createPrivateKey, X509Certificate } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { buffer } from "node:stream/consumers";
import { canonicalizeXml, DIGEST, NAMESPACES, signXmlStream, TRANSFORM, verifyXml } from "../../src/index.ts";
import type {
    CANONICALIZATION,
    CanonicalizationUri,
    CanonicalizeOptions,
    IdAttribute,
    ReferenceOptions,
    SignOptions,
    VerifiedReference,
    VerifyOptions,
    VerifyResult,
    XmlStream
} from "../../src/index.ts";

export const fixture = (name: string): string => readFileSync(new URL(`../fixtures/${name}`, import.meta.url), "utf8");

// throwaway keys, made for these tests; "signer" and "other" are issued by "ca"
export const caCertificate = new X509Certificate(fixture("ca.crt.pem"));
export const signerCertificate = new X509Certificate(fixture("signer.crt.pem"));
export const signerKey = fixture("signer.key.pem");
export const privateKey = createPrivateKey(signerKey);
export const signerPem = signerCertificate.toString();
export const pemOf = (key: KeyObject): string => key.export({ format: "pem", type: "spki" }) as string;
export const publicPem = pemOf(signerCertificate.publicKey);
export const certificateOf = (name: string): X509Certificate => new X509Certificate(fixture(`${name}.crt.pem`));
export const secret = Buffer.from("a secret for the tests");

export const sha256 = (data: string | Uint8Array) => createHash("sha256").update(data).digest("base64");

export const { ENVELOPED_SIGNATURE, EXCLUSIVE_C14N } = TRANSFORM;

export const wsuId = { localName: "Id", namespaceUri: NAMESPACES.wsu, prefix: "wsu" };
/** What holds the IDs in most documents of the tests. Signing adds the first one. */
export const idAttributes: readonly IdAttribute[] = ["Id", wsuId, { localName: "id", namespaceUri: NAMESPACES.xml }];

export const trusted = { key: { trustedCertificates: [caCertificate] }, idAttributes };

/** The document element, with the signature in it. */
export const rootReferences: ReferenceOptions[] = [{ target: "root", transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N] }];
export const enveloped = {
    privateKey: signerKey,
    references: rootReferences,
    keyInfo: { certificates: [signerCertificate] },
    idAttributes
} satisfies SignOptions;

export const withoutKeyInfo: SignOptions = { privateKey, references: rootReferences, idAttributes };

export const namesOf = (path: { localName: string }[]): string => path.map(({ localName }) => localName).join("/");

/** How the tests see a result: the paths of what is signed, or the error. */
export function outcome(result: VerifyResult<unknown>): string[] | string {
    return result.valid ? result.references.map(({ uri, path }) => (uri === "" ? "(document)" : namesOf(path))) : result.error.message;
}

export function referencesOf<Content>(result: VerifyResult<Content>): VerifiedReference<Content>[] {
    if (!result.valid) {
        throw result.error;
    }
    return result.references;
}

export const verify = (xml: string, key: VerifyOptions["key"], options: Partial<VerifyOptions> = {}) =>
    outcome(verifyXml(xml, { idAttributes, ...options, key }));

/** Gives the bytes of a document in chunks of the given size. */
export const streamOf = (xml: string | Uint8Array, size = 64 * 1024): XmlStream =>
    function* () {
        const bytes = Buffer.from(xml as string);
        for (let i = 0; i < bytes.length; i += size) {
            yield bytes.subarray(i, i + size);
        }
    };

/** Unlike text() of node:stream/consumers, this keeps a byte order mark. */
export const readAll = async (chunks: AsyncIterable<Uint8Array>): Promise<string> => (await buffer(chunks)).toString("utf8");

export const UBL = `<?xml version="1.0" encoding="UTF-8"?>
<!-- račun -->
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2" xmlns:cbc="urn:cbc" xmlns:sac="urn:sac" xmlns:ext="urn:ext">
  <ext:UBLExtensions><sac:SignatureInformation/></ext:UBLExtensions>
  <cbc:ID schemeID="a &amp; b">1-1-1</cbc:ID>
  <cbc:Note><![CDATA[<b> & žćčđš]]></cbc:Note>
</Invoice>`;

/** A XAdES signature of `UBL`. */
export const xadesOptions: SignOptions = {
    privateKey: signerKey,
    prefix: "ds",
    id: "SIG_1",
    idAttributes: [{ localName: "id", namespaceUri: NAMESPACES.xml }, "Id"],
    references: [
        { target: "root", id: "REF_1", transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N] },
        { target: { id: "SP_1" }, type: "http://uri.etsi.org/01903#SignedProperties", transforms: [EXCLUSIVE_C14N] }
    ],
    keyInfo: { certificates: [signerCertificate] },
    objects: [
        `<xades:QualifyingProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#" Target="#SIG_1"><xades:SignedProperties Id="SP_1"><xades:SignedSignatureProperties><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm="${DIGEST.SHA256}"/><ds:DigestValue>${sha256(signerCertificate.raw)}</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties></xades:SignedProperties></xades:QualifyingProperties>`
    ],
    location: { element: { localName: "SignatureInformation", namespaceUri: "urn:sac" }, position: "append" }
};

export const SOAP_ENVELOPE = "http://schemas.xmlsoap.org/soap/envelope/";

/** A message for WS-Security. */
export const SOAP = `<?xml version="1.0" encoding="utf-8"?><soapenv:Envelope xmlns:soapenc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Header><wsse:Security xmlns:wsse="${NAMESPACES.wsse}" xmlns:wsu="${NAMESPACES.wsu}" soapenv:mustUnderstand="1"><wsse:BinarySecurityToken wsu:Id="X509-1">${signerCertificate.raw.toString("base64")}</wsse:BinarySecurityToken><wsu:Timestamp wsu:Id="TS-1"><wsu:Created>2026-01-01T00:00:00.000Z</wsu:Created></wsu:Timestamp></wsse:Security></soapenv:Header><soapenv:Body xmlns:wsu="${NAMESPACES.wsu}" wsu:Id="id-1"><m:Ack xmlns:m="urn:m">Pošiljka zaprimljena</m:Ack></soapenv:Body></soapenv:Envelope>`;

export const soapOptions: SignOptions = {
    privateKey: signerKey,
    prefix: "ds",
    id: "SIG-1",
    idAttributes: [wsuId],
    signedInfo: { inclusiveNamespaces: ["soapenc", "soapenv", "xsd", "xsi"] },
    references: [
        { target: { localName: "Body", namespaceUri: SOAP_ENVELOPE }, transforms: [EXCLUSIVE_C14N], inclusiveNamespaces: ["soapenc", "xsd", "xsi"] },
        {
            target: { localName: "Timestamp", namespaceUri: NAMESPACES.wsu },
            transforms: [EXCLUSIVE_C14N],
            inclusiveNamespaces: ["wsse", "soapenc", "soapenv", "xsd", "xsi"]
        }
    ],
    keyInfo: {
        id: "KI-1",
        xml: `<wsse:SecurityTokenReference xmlns:wsse="${NAMESPACES.wsse}"><wsse:Reference URI="#X509-1" ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3"/></wsse:SecurityTokenReference>`
    },
    location: { element: { localName: "Timestamp", namespaceUri: NAMESPACES.wsu }, position: "after" }
};

export const signStream = (xml: XmlStream, options: SignOptions): Promise<string> => readAll(signXmlStream(xml, options));

export const withoutSignature = (xml: string): string => xml.replace(/<(ds:)?Signature .*<\/(ds:)?Signature>/s, "");

/** Replace something that has to be there. */
export function replace(xml: string, search: string | RegExp, replacement: string): string {
    const replaced = xml.replace(search, () => replacement);
    assert.notEqual(replaced, xml, String(search));
    return replaced;
}

export const MB = 1024 * 1024;

/** The local names of all elements, for an `EventFilter`. */
export const elementNames = (xml: string): string[] => [...new Set([...xml.matchAll(/<(?:[^\s<>/?!:]+:)?([^\s<>/?!:]+)/g)].map(match => match[1]))];

export const canonicalize = (
    xml: string | Uint8Array,
    algorithm: string,
    inclusiveNamespaces: string[] = [],
    options: Partial<CanonicalizeOptions> = {}
): string => canonicalizeXml(xml, { ...options, algorithm: algorithm as CanonicalizationUri, inclusiveNamespaces }).toString();

/** The options for only the element whose attribute `n` is this. */
export const numbered = (n: string) => ({ element: { id: n }, idAttributes: ["n"] });

type Algorithm = keyof typeof CANONICALIZATION;

/**
 * Canonical forms that this library didn't make: of the document, of the element whose attribute `n` is `element`, and of the
 * document element without the one whose `n` is `skipped`.
 */
export const canonicalForms = JSON.parse(fixture("canonical-forms.json")) as {
    xml: string;
    allowDtd?: boolean;
    prefixes?: string[];
    element?: string;
    skipped?: string;
    forms: Record<Algorithm, { document: string; element?: string; without?: string }>;
}[];
