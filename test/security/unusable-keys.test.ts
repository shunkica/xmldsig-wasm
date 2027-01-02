// Certificates and keys that node:crypto or OpenSSL doesn't cope with, most of which nothing can be verified with.
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, sign, X509Certificate } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { SIGNATURE, Signer, signXml, Verifier, verifyXml, verifyXmlAsync } from "../../src/index.ts";
import type { KeySource } from "../../src/index.ts";
import { handMade } from "../support/by-hand.ts";
import { certificateBytes, INFINITE_KEY, keyWithOwnGenerator, rsaKey, withParameters } from "../support/certificate.ts";
import { resultsOf } from "../support/everywhere.ts";
import {
    caCertificate,
    certificateOf,
    enveloped,
    fixture,
    idAttributes,
    publicPem,
    replace,
    rootReferences,
    signerCertificate,
    signerKey
} from "../support/helpers.ts";
import { problemOf, toPem, UNTRUSTED } from "../support/issuing.ts";

const ecKey = fixture("ec.key.pem");

const signed = {
    rsa: signXml("<r/>", enveloped),
    ec: signXml("<r/>", { privateKey: ecKey, references: rootReferences, keyInfo: { certificates: [certificateOf("ec")] }, idAttributes })
};

const withCertificate = (xml: string, certificate: Uint8Array) =>
    replace(xml, /(?<=<X509Certificate>)[^<]*/, Buffer.from(certificate).toString("base64"));

/** Each way to accept a certificate from KeyInfo. */
const keys = [{ trustedCertificates: toPem(caCertificate) }, { trustedKeys: [publicPem] }, { acceptAnyCertificate: true }] as const;

const messagesOf = async (xml: string) => {
    const results = (await Promise.all(keys.map(key => resultsOf(xml, { key, idAttributes })))).flat();
    return results.map(result => (result.valid ? "valid" : result.error.message));
};

describe("a certificate in KeyInfo", () => {
    // verify() of node:crypto ends the process with a segmentation fault in Node.js 22
    test("can have the point at infinity as its key", async () => {
        const certificate = certificateBytes({ publicKey: INFINITE_KEY });
        const xml = withCertificate(signed.ec, certificate);
        for (const message of await messagesOf(xml)) {
            assert.match(message, /^X509Certificate has a key that isn't supported: /);
        }

        const unusable = /^key\.publicKey can't be used: /;
        for (const publicKey of [new X509Certificate(certificate), new X509Certificate(certificate).publicKey]) {
            for (const key of [{ publicKey }, { findKey: () => ({ publicKey }) }] satisfies KeySource[]) {
                assert.throws(() => verifyXml(xml, { key, idAttributes }), { name: "TypeError", message: unusable });
                await assert.rejects(async () => verifyXmlAsync(xml, { key, idAttributes }), { name: "TypeError", message: unusable });
            }
        }
        const findKey = () => ({ publicKey: toPem(new X509Certificate(certificate))[0] });
        await assert.rejects(web.verifyXml(xml, { key: { findKey }, idAttributes }), { name: "TypeError", message: unusable });
    });

    // Node.js 24 and 26.12 leave an error in OpenSSL when they read such a number, which the next createPrivateKey() throws
    test("can have an RSA key with a number that is too large, without an effect on the next key", async () => {
        for (const type of ["rsa", "rsa-pss"] as const) {
            for (const [exponentSize, modulusSize] of [
                [2049, 256],
                [3000, 256],
                [3, 2049],
                [3, 3000]
            ]) {
                const certificate = certificateBytes({ publicKey: rsaKey(type, exponentSize, modulusSize) });
                const description = `${type} with an exponent of ${exponentSize} bytes and a modulus of ${modulusSize}`;
                for (const [name, xml] of Object.entries(signed)) {
                    for (const message of await messagesOf(withCertificate(xml, certificate))) {
                        // Web Crypto never takes one for RSASSA-PSS
                        assert.match(message, /^X509Certificate has a key that isn't supported: (?:it is too large|Web Crypto can't import)/);
                        assert.doesNotThrow(() => createPrivateKey(signerKey), `${description}, ${name}`);
                    }
                }
                const findKey = () => ({ publicKey: new X509Certificate(certificate) });
                assert.throws(() => verifyXml(signed.rsa, { key: { findKey }, idAttributes }), {
                    name: "TypeError",
                    message: "key.publicKey can't be used: it is too large"
                });
                assert.doesNotThrow(() => createPrivateKey(signerKey), `${description}, from findKey`);
            }
        }
    });

    test("can have the largest RSA key that OpenSSL verifies with", async () => {
        for (const message of await messagesOf(withCertificate(signed.rsa, certificateBytes({ publicKey: rsaKey("rsa", 3, 2048) })))) {
            assert.match(message, /^The signature value doesn't match/);
        }
        assert.doesNotThrow(() => createPrivateKey(signerKey));
    });

    // Node.js up to 26.12 leaves an error in OpenSSL when it compares keys on two such curves
    test("can have a key on a curve of its own, without an effect on the next key", () => {
        const own = keyWithOwnGenerator();
        const trusted = certificateOf("ec").publicKey;
        const signedBy = (privateKey: KeyObject, publicKey: Uint8Array) => {
            const makeValue = (data: Buffer) => sign("sha256", data, { key: privateKey, dsaEncoding: "ieee-p1363" });
            const certificate = certificateBytes({ publicKey }).toString("base64");
            const keyInfo = `<KeyInfo><X509Data><X509Certificate>${certificate}</X509Certificate></X509Data></KeyInfo>`;
            return replace(handMade({ algorithm: SIGNATURE.ECDSA_SHA256, makeValue }), "</SignatureValue>", `</SignatureValue>${keyInfo}`);
        };
        const ownKey = createPublicKey({ key: own.publicKey, format: "der", type: "spki" });
        for (const [xml, trustedKey, expected] of [
            [signedBy(own.privateKey, own.publicKey), trusted, UNTRUSTED],
            [signedBy(own.privateKey, own.publicKey), ownKey, "valid"],
            [signedBy(createPrivateKey(ecKey), withParameters(trusted)), ownKey, UNTRUSTED],
            // the same curve, whether it has a name or not
            [signedBy(createPrivateKey(ecKey), withParameters(trusted)), trusted, "valid"]
        ] as const) {
            assert.equal(problemOf(xml, { key: { trustedKeys: [trustedKey] }, idAttributes }), expected);
            assert.doesNotThrow(() => createPrivateKey(signerKey));
        }
    });
});

describe("a key in the options", () => {
    test("has to be one that can be used, without an effect on the next key", async () => {
        const options = { sign: () => assert.fail("was called"), references: rootReferences, idAttributes };
        for (const key of [INFINITE_KEY, rsaKey("rsa", 3000), rsaKey("rsa", 3, 3000), rsaKey("rsa-pss", 3000)]) {
            const certificate = new X509Certificate(certificateBytes({ publicKey: key }));
            for (const publicKey of [certificate, certificate.publicKey]) {
                assert.throws(() => new Signer({ publicKey, sign: options.sign }), { name: "TypeError", message: /^publicKey can't be used: / });
                assert.doesNotThrow(() => createPrivateKey(signerKey));
                const message = /^key\.trustedKeys\[0\] can't be used: /;
                assert.throws(() => new Verifier({ key: { trustedKeys: [publicKey] } }), { name: "TypeError", message });
                assert.doesNotThrow(() => createPrivateKey(signerKey));
            }
            const inBrowsers = web.signXml("<r/>", { ...options, publicKey: toPem(certificate)[0] });
            await assert.rejects(inBrowsers, { name: "TypeError", message: /^publicKey can't be used: / });
            assert.doesNotThrow(() => createPrivateKey(signerKey));
        }
    });
});

describe("a certificate to sign with", () => {
    test("can have an RSA key with a number that is too large, without an effect on the next key", async () => {
        for (const type of ["rsa", "rsa-pss"] as const) {
            for (const [privateKey, own] of [
                [signerKey, signerCertificate],
                [ecKey, certificateOf("ec")]
            ] as const) {
                const large = certificateBytes({ publicKey: rsaKey(type, 3000) });
                // alone, because reading another certificate after it removes the error
                const alone = { privateKey, idAttributes, keyInfo: { certificates: [large] } };
                const notOne = { message: /^None of keyInfo\.certificates belongs to the key/ };
                assert.throws(() => new Signer(alone), notOne);
                assert.doesNotThrow(() => createPrivateKey(signerKey), `${type} alone`);
                await assert.rejects(web.signXml("<r/>", { ...alone, references: rootReferences }), notOne);
                assert.doesNotThrow(() => createPrivateKey(signerKey), `${type} alone in browsers`);

                const options = { privateKey, idAttributes, keyInfo: { certificates: [large, new Uint8Array(own.raw)] } };
                assert.doesNotThrow(() => new Signer(options));
                assert.doesNotThrow(() => createPrivateKey(signerKey), type);
                await web.signXml("<r/>", { ...options, references: rootReferences });
                assert.doesNotThrow(() => createPrivateKey(signerKey), `${type} in browsers`);
            }
        }
    });
});
