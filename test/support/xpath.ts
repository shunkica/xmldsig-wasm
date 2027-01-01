// Signatures with XPath.
import { TRANSFORM, verifyXml } from "../../src/index.ts";
import type { ReferenceOptions, SignOptions, VerifyOptions, XPathTransform } from "../../src/index.ts";
import { fixture, idAttributes, namesOf, referencesOf, signerCertificate, signerKey } from "./helpers.ts";

const { XPATH, XPATH_FILTER } = TRANSFORM;

/** Signatures that this library didn't make, with what was digested for them. */
export const vectors = JSON.parse(fixture("xpath.json")) as {
    publicKey: string;
    xml: string;
    namespaces: Record<string, string>;
    signatures: { algorithm: typeof XPATH | typeof XPATH_FILTER; xpath: string[]; digested: string; signed: string }[];
};

/** The key of the signer. Results with the certificate can't be compared: it caches what was read of it. */
export const publicKeyOnly = { publicKey: signerCertificate.publicKey };

/** Accepts that something other than the signature is left out. */
export const permissive = { key: publicKeyOnly, allowXPath: true, idAttributes };

/** With the prefixes of the document in `vectors`, and `ds`. */
export const xpathTransform = (xpath: string, algorithm: XPathTransform["algorithm"] = XPATH): XPathTransform => ({
    algorithm,
    xpath,
    namespaces: vectors.namespaces
});

/** Signs the document with these transforms. */
export const optionsFor = (transforms: ReferenceOptions["transforms"], options: Partial<SignOptions> = {}): SignOptions => ({
    privateKey: signerKey,
    prefix: "ds",
    references: [{ target: "document", transforms }],
    idAttributes,
    ...options
});

/** What was left out, as paths of local names, and what was digested. */
export function details(xml: string, options: VerifyOptions) {
    const [reference] = referencesOf(verifyXml(xml, options));
    const omitted = reference.omitted.map(namesOf);
    return { omitted, content: reference.getSignedContent().toString() };
}
