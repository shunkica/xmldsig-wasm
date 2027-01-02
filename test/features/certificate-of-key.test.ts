// keyInfo.certificates: one of them has to belong to the key that signs.
import assert from "node:assert/strict";
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import type { KeyObject, X509Certificate } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { SIGNATURE, Signer, signXml, signXmlAsync, verifyXml } from "../../src/index.ts";
import type { SignerOptions } from "../../src/index.ts";
import { rsaKeyIn } from "../../src/key-value.ts";
import { certificateWith, der, INFINITE_KEY, onlyForPss, pssKey, rsaKey, SM2_KEY, UNKNOWN_KEY } from "../support/certificate.ts";
import { device } from "../support/device.ts";
import { waysToSign } from "../support/everywhere.ts";
import {
    caCertificate,
    certificateOf,
    fixture,
    pemOf,
    rootReferences as references,
    secret,
    signerCertificate,
    signerKey,
    idAttributes
} from "../support/helpers.ts";

const wrongCertificate = {
    name: "XmlSignatureError",
    message: "None of keyInfo.certificates belongs to the key that signs. Include the certificate that was issued for it"
};

const ecKey = fixture("ec.key.pem");
const [ec, other] = [certificateOf("ec"), certificateOf("other")];

type Algorithm = web.SignOptions["signatureAlgorithm"];

/** What each way to sign gives, with the private key and with one that only a function can use. */
function signEverywhere(pem: string, certificates: X509Certificate[], signatureAlgorithm?: Algorithm): [string, () => Promise<unknown>][] {
    const options = { references, idAttributes, signatureAlgorithm, keyInfo: { certificates } };
    const key = device(pem);
    const forWeb = { ...key, publicKey: pemOf(key.publicKey), keyInfo: { certificates: certificates.map(({ raw }) => new Uint8Array(raw)) } };
    return [
        ...waysToSign("<r/>", { ...options, privateKey: pem }),
        ["signXmlAsync with a function", () => signXmlAsync("<r/>", { ...options, ...key })],
        ["in browsers with a function", () => web.signXml("<r/>", { ...options, ...forWeb })]
    ];
}

describe("the certificates in keyInfo", () => {
    test("can't all be for other keys", async () => {
        for (const [pem, certificates] of [
            [signerKey, [other]],
            [signerKey, [ec]],
            [signerKey, [caCertificate, other, ec]],
            [ecKey, [signerCertificate]],
            [ecKey, [certificateOf("rogue"), other]],
            [ecKey, [certificateWith(createPublicKey(fixture("ec-p384.key.pem")))]]
        ] as const) {
            for (const [name, run] of signEverywhere(pem, [...certificates])) {
                await assert.rejects(run, wrongCertificate, name);
            }
        }
    });

    test("can be a chain, in any order", async () => {
        for (const [pem, certificates] of [
            [signerKey, [signerCertificate]],
            [signerKey, [signerCertificate, caCertificate]],
            [signerKey, [caCertificate, ec, signerCertificate]],
            [ecKey, [other, ec]]
        ] as const) {
            for (const [name, run] of signEverywhere(pem, [...certificates])) {
                assert.match(String(await run()), /<X509Certificate>/, name);
            }
        }
        for (const [name, run] of signEverywhere(signerKey, [other, signerCertificate], SIGNATURE.RSA_PSS_SHA256)) {
            assert.match(String(await run()), /<X509Certificate>/, name);
        }
    });

    test("are checked when a Signer is created, and in browsers with each document until one is signed", async context => {
        const keyInfo = { certificates: [other] };
        for (const key of [{ privateKey: signerKey }, device(signerKey)]) {
            assert.throws(() => new Signer({ idAttributes, keyInfo, ...key } as SignerOptions), wrongCertificate);
        }

        const inBrowser = (certificate: X509Certificate) =>
            new web.Signer({ idAttributes, privateKey: signerKey, keyInfo: { certificates: [new Uint8Array(certificate.raw)] } });
        const wrong = inBrowser(other);
        for (let i = 0; i < 2; i++) {
            await assert.rejects(wrong.signXml("<r/>", { references }), wrongCertificate);
        }
        const verifySignature = context.mock.method(crypto.subtle, "verify");
        const signer = inBrowser(signerCertificate);
        await signer.signXml("<r/>", { references });
        await signer.signXml("<r/>", { references });
        assert.equal(verifySignature.mock.callCount(), 1);
    });

    test("don't matter for a secret, which no certificate is for", async () => {
        const options = { references, idAttributes, secret };
        assert.match(signXml("<r/>", { ...options, keyInfo: { certificates: [other] } }), /<X509Certificate>/);
        const certificates = [new Uint8Array(other.raw)];
        assert.match(await web.signXml("<r/>", { ...options, keyInfo: { certificates } }), /<X509Certificate>/);
    });

    test("can have keys that no signature can be made with, next to the one that signs", async () => {
        const ed25519 = generateKeyPairSync("ed25519").publicKey as KeyObject;
        for (const key of [UNKNOWN_KEY, SM2_KEY, ed25519, rsaKey("rsa", 1024), rsaKey("rsa", 5000), INFINITE_KEY]) {
            const certificate = certificateWith(key);
            for (const pem of [signerKey, ecKey]) {
                for (const certificates of [[certificate], [certificate, other], [other, certificate]]) {
                    for (const [name, run] of signEverywhere(pem, certificates)) {
                        await assert.rejects(run, wrongCertificate, name);
                    }
                }
            }
            for (const [name, run] of signEverywhere(signerKey, [certificate, signerCertificate])) {
                assert.match(String(await run()), /<X509Certificate>/, name);
            }
        }
    });

    test("can have the key with another restriction to RSASSA-PSS, if it can verify the signature", async () => {
        const { RSA_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA512 } = SIGNATURE;
        for (const [key, allowed, rejected] of [
            [onlyForPss, [RSA_PSS_SHA512], [RSA_PSS_SHA256, RSA_SHA512]],
            [(publicKey: KeyObject) => pssKey(publicKey), [RSA_PSS_SHA256, RSA_PSS_SHA512], [RSA_SHA512]],
            [(publicKey: KeyObject) => onlyForPss(publicKey, 65), [], [RSA_PSS_SHA512]],
            // SHA-1
            [(publicKey: KeyObject) => pssKey(publicKey, der(0x30)), [], [RSA_PSS_SHA256, RSA_PSS_SHA512]]
        ] as const) {
            const [own, unrelated] = [signerCertificate, other].map(({ publicKey }) => certificateWith(key(publicKey)));
            for (const algorithm of allowed) {
                for (const [name, run] of signEverywhere(signerKey, [own], algorithm)) {
                    const signed = String(await run());
                    assert.ok(verifyXml(signed, { key: { trustedCertificates: [own] }, idAttributes }).valid, name);
                }
            }
            for (const [certificate, algorithms] of [
                [own, rejected],
                [unrelated, [...allowed, ...rejected]]
            ] as const) {
                for (const algorithm of algorithms) {
                    for (const [name, run] of signEverywhere(signerKey, [certificate], algorithm)) {
                        await assert.rejects(run, wrongCertificate, `${algorithm} ${name}`);
                    }
                }
            }
        }
    });

    test("can have an ordinary key if the one that signs is restricted to RSASSA-PSS", () => {
        const { privateKey, publicKey } = generateKeyPairSync("rsa-pss", { modulusLength: 2048 }) as { privateKey: KeyObject; publicKey: KeyObject };
        const ordinary = createPublicKey({ key: rsaKeyIn(new Uint8Array(publicKey.export({ format: "der", type: "spki" }))), format: "jwk" });
        const sign = (certificate: X509Certificate) =>
            signXml("<r/>", { references, idAttributes, privateKey, keyInfo: { certificates: [certificate] } });
        for (const key of [publicKey, ordinary]) {
            const certificate = certificateWith(key);
            assert.ok(verifyXml(sign(certificate), { key: { trustedCertificates: [certificate] }, idAttributes }).valid);
        }
        const otherExponent = createPublicKey({ key: { ...ordinary.export({ format: "jwk" }), e: "Aw" }, format: "jwk" });
        for (const certificate of [other, ec, certificateWith(onlyForPss(other.publicKey)), certificateWith(otherExponent)]) {
            assert.throws(() => sign(certificate), wrongCertificate);
        }
        // browsers don't accept a number with zeros at the start
        for (const spki of [onlyForPss(other.publicKey), other.publicKey.export({ format: "der", type: "spki" })]) {
            assert.deepEqual(rsaKeyIn(new Uint8Array(spki)), other.publicKey.export({ format: "jwk" }));
        }
    });
});
