// What a key or a certificate can be given as.
import assert from "node:assert/strict";
import { createSecretKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { listSignatures, signXml } from "../../src/index.ts";
import {
    caCertificate,
    enveloped,
    fixture,
    privateKey,
    rootReferences as references,
    secret,
    signerCertificate,
    signerKey,
    signerPem,
    trusted,
    verify,
    idAttributes
} from "../support/helpers.ts";

describe("PEM and DER", () => {
    test("takes keys and certificates in DER", () => {
        const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
        // without an ID, signing adds a random one
        const sign = (key: KeyObject | string | Uint8Array) => signXml('<r Id="r"/>', { ...enveloped, privateKey: key });
        const signed = sign(privateKey);
        for (const key of [pkcs8, new Uint8Array(pkcs8), signerKey, Buffer.from(signerKey)]) {
            assert.equal(sign(key), signed);
        }
        const spki = signerCertificate.publicKey.export({ format: "der", type: "spki" });
        for (const publicKey of [spki, new Uint8Array(spki), signerCertificate.raw, signerPem, Buffer.from(signerPem)]) {
            assert.deepEqual(verify(signed, { publicKey }), ["r"]);
            assert.deepEqual(verify(signed, { trustedKeys: [publicKey] }), ["r"]);
        }
    });

    test("reads all certificates of a PEM bundle", async () => {
        const otherPem = fixture("other.crt.pem");
        const caPem = caCertificate.toString();
        const signed = signXml("<r/>", enveloped);
        for (const bundle of [`${otherPem}\n# the CA\n${caPem}`, `${otherPem}${caPem}`.replaceAll("\n", "\r\n")]) {
            assert.deepEqual(verify(signed, { trustedCertificates: [bundle] }), ["r"]);
            assert.deepEqual(verify(signed, { trustedCertificates: [Buffer.from(bundle)] }), ["r"]);
        }
        assert.equal(verify(signed, { trustedCertificates: [`${otherPem}${otherPem}`] }), "The signing certificate is not trusted");
        assert.throws(() => verify(signed, { trustedCertificates: [`${otherPem}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----`] }));
        assert.ok((await web.verifyXml(signed, { key: { trustedCertificates: [otherPem + signerPem] }, idAttributes })).valid);

        // trustedKeys takes the key of each of them
        for (const bundle of [otherPem + signerPem, `${signerPem}\n# another one\n${otherPem}`]) {
            assert.deepEqual(verify(signed, { trustedKeys: [bundle] }), ["r"]);
            assert.deepEqual(verify(signed, { trustedKeys: [Buffer.from(bundle)] }), ["r"]);
            assert.ok((await web.verifyXml(signed, { key: { trustedKeys: [bundle] }, idAttributes })).valid);
        }
        assert.equal(verify(signed, { trustedKeys: [otherPem + otherPem] }), "The signing certificate is not trusted");

        // one that is incomplete isn't left out either
        const incomplete = otherPem + caPem.replace(/-----END.*/s, "");
        assert.throws(() => verify(signed, { trustedCertificates: [incomplete] }), /^TypeError: key\.trustedCertificates\[0\] can't be used/);
        assert.throws(() => verify(signed, { trustedKeys: [incomplete] }), /^TypeError: key\.trustedKeys\[0\] can't be used/);
        await assert.rejects(
            web.verifyXml(signed, { key: { trustedCertificates: [incomplete] }, idAttributes }),
            /key\.trustedCertificates\[0\] can't be used/
        );
        await assert.rejects(web.verifyXml(signed, { key: { trustedKeys: [incomplete] } }), /key\.trustedKeys\[0\] can't be used/);

        const chain = signerPem + caPem;
        const expected = [signerCertificate, caCertificate].map(({ raw }) => new Uint8Array(raw));
        const inNode = signXml("<r/>", { ...enveloped, keyInfo: { certificates: [chain] } });
        const inBrowser = await web.signXml("<r/>", { privateKey: signerKey, references, keyInfo: { certificates: [chain] }, idAttributes });
        for (const xml of [inNode, inBrowser]) {
            assert.deepEqual(listSignatures(xml)[0].keyInfo.certificates, expected);
            assert.deepEqual(verify(xml, trusted.key), ["r"]);
        }
    });

    test("reads all certificates of a PEM bundle under the other names that OpenSSL has for them", async () => {
        const otherPem = fixture("other.crt.pem");
        const signed = signXml("<r/>", enveloped);
        for (const name of ["X509 CERTIFICATE", "TRUSTED CERTIFICATE"]) {
            const renamed = (pem: string) => pem.replaceAll(" CERTIFICATE-----", ` ${name}-----`);
            const caPem = renamed(caCertificate.toString());
            for (const bundle of [otherPem + caPem, renamed(otherPem) + caPem, otherPem + otherPem + caPem]) {
                assert.deepEqual(verify(signed, { trustedCertificates: [bundle] }), ["r"], name);
                // Web Crypto can't read them, which must not go unnoticed
                await assert.rejects(web.verifyXml(signed, { key: { trustedCertificates: [bundle] } }), /Expected PEM with BEGIN CERTIFICATE/);
            }
            const chain = signXml("<r/>", { ...enveloped, keyInfo: { certificates: [renamed(signerPem) + caPem] } });
            assert.equal(listSignatures(chain)[0].keyInfo.certificates.length, 2, name);
        }
    });
});

describe("kinds of keys", () => {
    test("only takes a private key as the privateKey", () => {
        for (const [privateKey, message] of [
            [createSecretKey(Buffer.from("a secret")), /secret key is not a private key; for HMAC, use the option secret/],
            [createSecretKey(Buffer.alloc(0)), /secret key is not a private key; for HMAC, use the option secret/],
            [signerCertificate.publicKey, /public key is not a private key$/]
        ] as const) {
            assert.throws(() => signXml("<r/>", { privateKey, references }), { name: "TypeError", message });
        }
    });

    test("only takes a secret as the secret, and no secret as the publicKey", () => {
        const signed = signXml("<r/>", { secret, references, idAttributes });
        for (const [key, message] of [
            [{ secret: signerCertificate.publicKey }, /^key\.secret can't be used: The secret must be /],
            [{ publicKey: createSecretKey(secret) }, /^key\.publicKey can't be used: A secret is not a public key$/]
        ] as [never, RegExp][]) {
            assert.throws(() => verify(signed, key), { name: "TypeError", message });
        }
    });

    test("only signs with one key", () => {
        assert.throws(() => signXml("<r/>", { privateKey, secret, references }), {
            name: "TypeError",
            message: /either a privateKey, a secret or a sign function/
        });
    });
});
