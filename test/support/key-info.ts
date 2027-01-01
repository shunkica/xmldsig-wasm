// What a KeyInfo can say.
import type { X509Certificate } from "node:crypto";
import { NAMESPACES, signXml } from "../../src/index.ts";
import type { KeyInfoDetails, SigningKey, SignOptions } from "../../src/index.ts";
import { certificateOf, idAttributes, rootReferences, signerKey } from "./helpers.ts";

export const otherCertificate = certificateOf("other");

export const signWithKeyInfo = (key: SigningKey, keyInfo: SignOptions["keyInfo"]) =>
    signXml("<r/>", { ...key, keyInfo, references: rootReferences, idAttributes });

/** Signed with the key of `signerCertificate`, whatever KeyInfo says, and however much. */
export const signedWithKeyInfo = (xml: string) =>
    signXml("<r/>", { privateKey: signerKey, keyInfo: { xml }, references: rootReferences, idAttributes, limits: { maxCertificates: Infinity } });

/** What `findKey` gets if KeyInfo says nothing. */
export const noDetails: KeyInfoDetails = {
    certificates: [],
    keyNames: [],
    issuerSerials: [],
    subjectNames: [],
    subjectKeyIds: [],
    thumbprints: [],
    digests: [],
    keyValue: undefined
};

/** A certificate, or the text to write instead of one. */
type Content = X509Certificate | string;

const textOf = (content: Content) => (typeof content === "string" ? content : content.raw.toString("base64"));

export const x509Data = (...contents: Content[]) =>
    `<X509Data>${contents.map(content => `<X509Certificate>${textOf(content)}</X509Certificate>`).join("")}</X509Data>`;

/** For what identifies a certificate. */
export const inX509Data = (...contents: string[]) => `<X509Data>${contents.join("")}</X509Data>`;

export const issuerSerial = (serialNumber: string, issuerName = "CN=Test CA") =>
    inX509Data(
        `<X509IssuerSerial><X509IssuerName>${issuerName}</X509IssuerName><X509SerialNumber>${serialNumber}</X509SerialNumber></X509IssuerSerial>`
    );

export const ski = (value: Uint8Array) => inX509Data(`<X509SKI>${Buffer.from(value).toString("base64")}</X509SKI>`);

export const digest = (algorithm: string, value: string, namespace: string = NAMESPACES.dsig11) =>
    inX509Data(`<d:X509Digest xmlns:d="${namespace}" Algorithm="${algorithm}">${value}</d:X509Digest>`);

export function rsaKeyValue({ publicKey }: X509Certificate): string {
    const { n, e } = publicKey.export({ format: "jwk" });
    const [modulus, exponent] = [n!, e!].map(number => Buffer.from(number, "base64url").toString("base64"));
    return `<KeyValue><RSAKeyValue><Modulus>${modulus}</Modulus><Exponent>${exponent}</Exponent></RSAKeyValue></KeyValue>`;
}

export const WSS = `xmlns:wsse="${NAMESPACES.wsse}" xmlns:wsu="${NAMESPACES.wsu}"`;

/** @param contents can use the prefixes `wsse` and `wsu` */
export const tokenReference = (...contents: string[]) => `<wsse:SecurityTokenReference ${WSS}>${contents.join("")}</wsse:SecurityTokenReference>`;

export const referenceToToken = (id: string) => tokenReference(`<wsse:Reference URI="#${id}"/>`);

export const securityToken = (content: Content, id = "t") =>
    `<wsse:BinarySecurityToken ${WSS} wsu:Id="${id}">${textOf(content)}</wsse:BinarySecurityToken>`;

/** Of the X.509 Certificate Token Profile. */
export const X509_PROFILE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#";

const IDENTIFIERS = {
    X509v3: `${X509_PROFILE}X509v3`,
    X509SubjectKeyIdentifier: `${X509_PROFILE}X509SubjectKeyIdentifier`,
    ThumbprintSHA1: "http://docs.oasis-open.org/wss/oasis-wss-soap-message-security-1.1#ThumbprintSHA1"
};

/** For a `tokenReference`. */
export const keyIdentifier = (type: keyof typeof IDENTIFIERS, content: Content) =>
    `<wsse:KeyIdentifier ValueType="${IDENTIFIERS[type]}">${textOf(content)}</wsse:KeyIdentifier>`;
