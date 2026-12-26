// What a KeyInfo can say.
import type { X509Certificate } from "node:crypto";
import { NAMESPACES, signXml } from "../../src/index.ts";
import type { KeyInfoDetails, SigningKey, SignOptions } from "../../src/index.ts";
import { certificateOf, rootReferences, signerKey } from "./helpers.ts";

export const otherCertificate = certificateOf("other");

export const signWithKeyInfo = (key: SigningKey, keyInfo: SignOptions["keyInfo"]) => signXml("<r/>", { ...key, keyInfo, references: rootReferences });

/** Signed with the key of `signerCertificate`, whatever KeyInfo says. */
export const signedWithKeyInfo = (xml: string) => signWithKeyInfo({ privateKey: signerKey }, { xml });

/** What `findKey` gets if KeyInfo says nothing. */
export const noDetails: KeyInfoDetails = {
    certificates: [],
    keyNames: [],
    issuerSerials: [],
    subjectNames: [],
    subjectKeyIds: [],
    thumbprints: [],
    keyValue: undefined
};

/** A certificate, or the text to write instead of one. */
type Content = X509Certificate | string;

const textOf = (content: Content) => (typeof content === "string" ? content : content.raw.toString("base64"));

export const x509Data = (...contents: Content[]) =>
    `<X509Data>${contents.map(content => `<X509Certificate>${textOf(content)}</X509Certificate>`).join("")}</X509Data>`;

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
