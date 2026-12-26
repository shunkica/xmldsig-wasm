// Documents that are signed, and how to sign and read them.
import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import { signXml, verifyXml } from "../../src/index.ts";
import type { ReferenceOptions, SignatureOptions, SignerOptions, SignOptions, TransformUri, VerifyOptions } from "../../src/index.ts";
import {
    enveloped,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    fixture,
    referencesOf,
    replace,
    signerCertificate,
    signerKey,
    signStream,
    SOAP,
    soapOptions,
    streamOf,
    trusted,
    UBL,
    xadesOptions
} from "./helpers.ts";

/** The option to sign this, without the enveloped-signature transform. */
export const withReference = (target: ReferenceOptions["target"], ...prefixes: string[]): Partial<SignOptions> => ({
    references: [{ target, transforms: [EXCLUSIVE_C14N], inclusiveNamespaces: prefixes }]
});

export const signTarget = (xml: string, target: ReferenceOptions["target"], transforms: TransformUri[], options: { allowDtd?: boolean } = {}) =>
    signXml(xml, { ...enveloped, ...options, references: [{ target, transforms }] });

/** The same document signed in memory and as a stream, which only differ if an ID is added. @param chunkSize of the stream */
export const signBoth = async (xml: string, options: SignOptions, chunkSize?: number): Promise<string[]> => [
    signXml(xml, options),
    await signStream(streamOf(xml, chunkSize), options)
];

/** Neither signs this, in memory or as a stream. */
export async function refusesToSign(xml: string, options: SignOptions, error: RegExp | object, message = xml): Promise<void> {
    assert.throws(() => signXml(xml, options), error, message);
    await assert.rejects(signStream(streamOf(xml), options), error, message);
}

/** What was signed. */
export const signedContent = (xml: string, options: VerifyOptions = trusted): string =>
    referencesOf(verifyXml(xml, options))[0].getSignedContent().toString();

export const signatureIn = (xml: string): string => /<Signature .*<\/Signature>/s.exec(xml)![0];

/** The signature value doesn't match then. */
export const withOtherSignedInfo = (xml: string): string => replace(xml, "<DigestValue>", "<DigestValue> ");

export function assertInvalid(xml: string | Uint8Array, message: RegExp, options: VerifyOptions = trusted): void {
    const result = verifyXml(xml, options);
    assert.ok(!result.valid, `should be invalid: ${message}`);
    assert.match(result.error.message, message);
}

export const soap = signXml(SOAP, soapOptions);

export const xades = signXml(UBL, xadesOptions);

// SAML: the identity provider signs the assertion, the response, or both
export const SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
const RESPONSE = `<samlp:Response xmlns:samlp="${SAMLP}" xmlns:saml="${SAML}" ID="_response"><saml:Issuer>idp</saml:Issuer><samlp:Status/><saml:Assertion ID="_assertion"><saml:Issuer>idp</saml:Issuer><saml:Subject>user</saml:Subject></saml:Assertion></samlp:Response>`;

function signSaml(xml: string, id: string): string {
    return signXml(xml, {
        privateKey: signerKey,
        prefix: "ds",
        idAttributes: ["ID"],
        references: [{ target: { id }, transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N] }],
        keyInfo: { certificates: [signerCertificate] },
        location: { element: { localName: id === "_response" ? "Status" : "Subject" }, position: "before" }
    });
}

export const samlResponse = signSaml(signSaml(RESPONSE, "_assertion"), "_response");

// Less common forms of signatures: without a URI in the Reference, with an ECDSAKeyValue, or with parameters of RSA-PSS.
export const variants = Object.entries(JSON.parse(fixture("variants.json")) as Record<string, { publicKey: string; signed: string }>).map(
    ([name, { publicKey, signed }]) => ({
        name,
        signed,
        publicKey: createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" })
    })
);

export const variant = (name: string) => variants.find(signature => signature.name === name)!;

/** Of several sizes, for one Signer or Verifier. */
export const documents = Array.from({ length: 8 }, (_, i) => `<r Id="_${i}"><a>${String(i).repeat(10 ** (i % 6))}</a></r>`);

/** The options of signXml in two parts, neither of which has anything of the other. */
export function split({ references, location, id, keyInfo, objects, ...signer }: SignOptions): [SignerOptions, SignatureOptions] {
    const { certificates, keyValue, ...ofSignature } = keyInfo ?? {};
    return [
        { ...signer, ...(certificates || keyValue ? { keyInfo: { certificates, keyValue } } : {}) },
        { references, location, id, objects, ...(Object.keys(ofSignature).length > 0 ? { keyInfo: ofSignature } : {}) }
    ];
}
