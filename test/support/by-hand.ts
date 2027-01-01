// Signatures that signXml() doesn't make, with a value that is right for their SignedInfo, whatever that is.
import { createHmac } from "node:crypto";
import { canonicalizeXml, DIGEST, NAMESPACES, SIGNATURE, TRANSFORM } from "../../src/index.ts";
import type { VerifyOptions } from "../../src/index.ts";
import { EXCLUSIVE_C14N, replace, secret, sha256, verify } from "./helpers.ts";

const { XPATH, XPATH_FILTER } = TRANSFORM;

const DS = NAMESPACES.ds;

const hmac = (data: Uint8Array) => createHmac("sha256", secret).update(data).digest();

export const hmacKey = { secret };

export const verifyHmac = (xml: string, options: Partial<VerifyOptions> = {}) => verify(xml, hmacKey, options);

export const SIGNED = `<a Id="a"></a>`;

/** The content of the SignedInfo of a valid signature of `SIGNED`, as it is in canonical form. @param parameters of the algorithm */
const signedInfoWith = (algorithm: string, parameters = "") =>
    `<CanonicalizationMethod Algorithm="${EXCLUSIVE_C14N}"></CanonicalizationMethod>` +
    `<SignatureMethod Algorithm="${algorithm}">${parameters}</SignatureMethod>` +
    `<Reference URI="#a"><Transforms><Transform Algorithm="${EXCLUSIVE_C14N}"></Transform></Transforms>` +
    `<DigestMethod Algorithm="${DIGEST.SHA256}"></DigestMethod><DigestValue>${sha256(SIGNED)}</DigestValue></Reference>`;

export const SIGNED_INFO = signedInfoWith(SIGNATURE.HMAC_SHA256);

interface SignatureDetails {
    /** Puts the parts of the Signature together. */
    content?: (signedInfo: string, value: string) => string;
    /** Default: with `hmacKey`. */
    makeValue?: (signedInfo: Buffer) => Buffer;
}

/** A Signature with this SignedInfo, which has to be in canonical form. */
export function signatureOf(
    signedInfo: string,
    { content = (signedInfo, value) => signedInfo + value, makeValue = hmac }: SignatureDetails = {}
): string {
    const value = makeValue(Buffer.from(`<SignedInfo xmlns="${DS}">${signedInfo}</SignedInfo>`)).toString("base64");
    return `<Signature xmlns="${DS}">${content(`<SignedInfo>${signedInfo}</SignedInfo>`, `<SignatureValue>${value}</SignatureValue>`)}</Signature>`;
}

/** Changes `SIGNED_INFO` before it is signed, and verifies that. */
export const resigned = (search: string | RegExp, replacement: string) =>
    verifyHmac(`<r>${SIGNED}${signatureOf(replace(SIGNED_INFO, search, replacement))}</r>`);

/** A document with a signature of `SIGNED` by any algorithm. */
export const handMade = ({
    algorithm,
    parameters,
    makeValue
}: {
    algorithm: string;
    parameters?: string;
    makeValue: NonNullable<SignatureDetails["makeValue"]>;
}): string => `<r>${SIGNED}${signatureOf(signedInfoWith(algorithm, parameters), { makeValue })}</r>`;

/** Gives the only Signature in this the value that is right for its SignedInfo. */
export function resign(xml: string, inclusiveNamespaces: string[] = []): string {
    const octets = canonicalizeXml(xml, {
        algorithm: EXCLUSIVE_C14N,
        element: { localName: "SignedInfo", namespaceUri: NAMESPACES.ds },
        inclusiveNamespaces
    });
    return xml.replace(/(<(?:ds:)?SignatureValue>)[^<]*/, (_, tag: string) => tag + hmac(octets).toString("base64"));
}

/** `transforms` are algorithms, or whole elements, and `signed` is what is digested. Without a `uri`, it has none. */
export type Reference = { uri: string | undefined; transforms?: string[]; signed: string | Uint8Array };

/** A Signature with these references. */
export function signatureWith(...references: Reference[]): string {
    const content = references.map(({ uri, transforms = [], signed }) => {
        const chain = transforms
            .map(transform => (transform.startsWith("<") ? transform : `<Transform Algorithm="${transform}"></Transform>`))
            .join("");
        return (
            `<Reference${uri === undefined ? "" : ` URI="${uri}"`}>${chain && `<Transforms>${chain}</Transforms>`}<DigestMethod Algorithm="${DIGEST.SHA256}"></DigestMethod>` +
            `<DigestValue>${sha256(signed)}</DigestValue></Reference>`
        );
    });
    const signedInfo =
        `<SignedInfo><CanonicalizationMethod Algorithm="${EXCLUSIVE_C14N}"/><SignatureMethod Algorithm="${SIGNATURE.HMAC_SHA256}"/>` +
        `${content.join("")}</SignedInfo>`;
    return resign(`<Signature xmlns="${DS}">${signedInfo}<SignatureValue></SignatureValue></Signature>`);
}

export const xpathElement = (expression: string) => `<Transform Algorithm="${XPATH}"><XPath xmlns:ds="${DS}">${expression}</XPath></Transform>`;

/** An XPath Filter 2.0 that subtracts what the expressions select. */
export const filterElement = (...expressions: string[]) => {
    const all = expressions.map(expression => `<f:XPath xmlns:f="${XPATH_FILTER}" xmlns:ds="${DS}" Filter="subtract">${expression}</f:XPath>`);
    return `<Transform Algorithm="${XPATH_FILTER}">${all.join("")}</Transform>`;
};
