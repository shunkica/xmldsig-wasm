// Certificates that a CA of the tests issues, and what is said about signatures with them.
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, sign, X509Certificate } from "node:crypto";
import type { KeyObject } from "node:crypto";
import * as web from "../../src/browser.ts";
import { SIGNATURE, signXml, verifyXml, verifyXmlAsync, XmlSignatureError } from "../../src/index.ts";
import type { KeySource, KnownKey, VerifyOptions } from "../../src/index.ts";
import { handMade } from "./by-hand.ts";
import { createCertificate } from "./certificate.ts";
import { resultsOf } from "./everywhere.ts";
import type { AnyResult } from "./everywhere.ts";
import { enveloped, fixture, idAttributes, signerCertificate } from "./helpers.ts";

const { publicKey } = signerCertificate;

export const signedWithCertificate = (certificate: X509Certificate) => signXml("<r/>", { ...enveloped, keyInfo: { certificates: [certificate] } });

const keyPair = (privateKey: KeyObject) => ({ privateKey, publicKey: createPublicKey(privateKey) });

export const rsa = keyPair(createPrivateKey(fixture("rogue.key.pem")));

export const ec = keyPair(createPrivateKey(fixture("ec.key.pem")));

export const CA = { subject: "CA", issuer: "CA", isCa: true };

export const issued = { publicKey, subject: "signer", issuer: "CA" };

/** With the serial number 5, whose length has a zero at the beginning. That isn't DER, and only OpenSSL reads it. */
export const lenient = createCertificate({ ...issued, changeFields: fields => fields.with(1, Buffer.of(0x02, 0x82, 0, 1, 5)) });

type Details = Partial<Parameters<typeof createCertificate>[0]>;

/** The certificate of a CA with this key. */
export const caOf = ({ publicKey }: { publicKey: KeyObject | Uint8Array }, details: Details = {}) =>
    createCertificate({ ...CA, publicKey, ...details });

/** A certificate for the key of the tests that the CA with this key has issued. */
export const issuedBy = ({ privateKey }: { privateKey: KeyObject }, signature: Details["signature"], details: Details = {}) =>
    createCertificate({ ...issued, issuerKey: privateKey, signature, ...details });

/** The message and code of an error, or "valid". */
export const problemOf = (xml: string, options: VerifyOptions) => problemIn(verifyXml(xml, options));

export function problemIn(result: { valid: true } | { valid: false; error: Error }): string {
    if (result.valid) {
        return "valid";
    }
    assert.ok(result.error instanceof XmlSignatureError);
    return `${result.error.code}: ${result.error.message}`;
}

export const toPem = (...certificates: X509Certificate[]) => certificates.map(certificate => certificate.toString());

/** In PEM, which browsers take too. */
export const trusts = (...certificates: X509Certificate[]) => ({ trustedCertificates: toPem(...certificates) });

/** What problemOf() says if nobody vouches for a certificate. */
export const UNTRUSTED = "UNTRUSTED_KEY: The signing certificate is not trusted";

/** Who signed what, with what options, and a problem or "valid", in browsers too unless there is one for them. */
export type Case = [
    name: string,
    xml: string,
    key: KeySource,
    expected: string | RegExp,
    options?: Partial<VerifyOptions>,
    inBrowsers?: string | RegExp
];

/** Both entries have to decide the same, unless a case says something else. The dates in their messages have different forms. */
export async function checkBoth(cases: Case[]): Promise<void> {
    for (const [name, xml, key, inNode, options, inBrowsers = inNode] of cases) {
        const problems = {
            "Node.js": problemOf(xml, { key, idAttributes, ...options }),
            "Node.js, asynchronously": problemIn(await verifyXmlAsync(xml, { key, idAttributes, ...options })),
            "browsers": problemIn(await web.verifyXml(xml, { key, idAttributes, ...options } as web.VerifyOptions))
        };
        for (const [where, problem] of Object.entries(problems)) {
            const expected = where === "browsers" ? inBrowsers : inNode;
            const message = `${name} in ${where}: ${problem}`;
            assert.ok(typeof expected === "string" ? problem === expected : expected.test(problem), message);
        }
    }
}

/** What `read` makes of the result of each way to verify, also if a function finds the key. All of them have to give the same. */
async function sameOf(xml: string, key: KnownKey, read: (result: AnyResult) => string | undefined): Promise<string | undefined> {
    const results = [...(await resultsOf(xml, { key, idAttributes })), ...(await resultsOf(xml, { key: { findKey: () => key }, idAttributes }))];
    const [first, ...others] = results.map(read);
    assert.deepEqual(others, Array(others.length).fill(first));
    return first;
}

/** The code of the error, or "valid". */
export const codeOf = (xml: string, key: KnownKey) => sameOf(xml, key, result => (result.valid ? "valid" : (result.error as XmlSignatureError).code));

/** Whom the result of a valid signature names, in DER as base64. */
export const signerOf = (xml: string, key: KnownKey) =>
    sameOf(xml, key, result => {
        assert.ok(result.valid);
        const { certificate } = result;
        return certificate && Buffer.from(certificate instanceof X509Certificate ? certificate.raw : certificate).toString("base64");
    });

export function signedWithSmallKey(privateKey: KeyObject, certificate: X509Certificate): string {
    return handMade({ algorithm: SIGNATURE.RSA_SHA256, makeValue: data => sign("sha256", data, privateKey) }).replace(
        "</SignatureValue>",
        `</SignatureValue><KeyInfo><X509Data><X509Certificate>${certificate.raw.toString("base64")}</X509Certificate></X509Data></KeyInfo>`
    );
}
