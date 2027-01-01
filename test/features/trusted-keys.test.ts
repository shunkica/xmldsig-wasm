// The option `key`: who may have signed, and whom the result names. What a CA has issued is in spec/certificates.test.ts, and what has expired
// in spec/validity-periods.test.ts.
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { signXml, Verifier, verifyXml, verifyXmlStream } from "../../src/index.ts";
import type { KnownKey, SignOptions, VerifyOptions } from "../../src/index.ts";
import { createCertificate, UNKNOWN_KEY } from "../support/certificate.ts";
import { nodeResultsOf, pool } from "../support/everywhere.ts";
import {
    certificateOf,
    enveloped,
    pemOf,
    publicPem,
    signerCertificate,
    signerPem,
    streamOf,
    trusted,
    verify,
    idAttributes
} from "../support/helpers.ts";
import { checkBoth, codeOf, ec, problemOf, rsa, signedWithCertificate, signerOf, trusts, UNTRUSTED } from "../support/issuing.ts";
import { signedWithKeyInfo, x509Data } from "../support/key-info.ts";

const { publicKey } = signerCertificate;

const signer = signerCertificate.raw.toString("base64");

const expired = certificateOf("expired");

/** With the key of `signerCertificate`, which is public: anyone can make this. */
const sameKey = createCertificate({ publicKey, subject: "Trusted Bank" });

// with keys of the same type as that of the signer
const others = createCertificate({ publicKey: rsa.publicKey, subject: "somebody else" });

const othersKey = pemOf(rsa.publicKey);

const UNTRUSTED_KEY_VALUE = "UNTRUSTED_KEY: The signing key is not trusted";

const signWith = (keyInfo: SignOptions["keyInfo"]) => signXml("<r/>", { ...enveloped, keyInfo });

const signed = signedWithCertificate(signerCertificate);

const withKeyValue = signWith({ keyValue: true });

describe("trustedCertificates", () => {
    test("accepts the trusted certificates, and no others", async () => {
        const withOthers = signWith({ certificates: [signerCertificate, others] });
        await checkBoth([
            ["the certificate", signed, trusts(signerCertificate), "valid"],
            ["the certificate next to others", withOthers, trusts(others, signerCertificate), "valid"],
            ["another certificate", signed, trusts(others), UNTRUSTED]
        ]);
    });

    test("doesn't trust a certificate because it has the key of a trusted one", async () => {
        for (const [certificate, trustedCertificate] of [
            [sameKey, signerCertificate],
            [sameKey, expired],
            [signerCertificate, expired]
        ]) {
            for (const checkValidity of [true, false]) {
                const key = { ...trusts(trustedCertificate), checkValidity };
                assert.equal(await codeOf(signedWithCertificate(certificate), key), "UNTRUSTED_KEY");
            }
        }
        // a KeyValue with the key doesn't count then
        const nextToKeyValue = signWith({ keyValue: true, certificates: [sameKey] });
        await checkBoth([["next to a KeyValue", nextToKeyValue, trusts(signerCertificate), UNTRUSTED]]);
    });

    test("accepts a KeyValue with the key of a trusted certificate", async () => {
        await checkBoth([
            ["the key", withKeyValue, trusts(others, signerCertificate), "valid"],
            ["the key of an expired certificate and of a renewed one", withKeyValue, trusts(expired, signerCertificate), "valid"],
            ["another key", withKeyValue, trusts(others), UNTRUSTED_KEY_VALUE]
        ]);
    });

    test("isn't affected by a trusted certificate whose key can't be read", async () => {
        const unreadable = createCertificate({ publicKey: UNKNOWN_KEY });
        assert.throws(() => unreadable.publicKey);
        await checkBoth([
            ["the certificate", signed, trusts(unreadable, signerCertificate), "valid"],
            ["a KeyValue", withKeyValue, trusts(unreadable, signerCertificate), "valid"],
            ["a KeyValue, and no other certificate", withKeyValue, trusts(unreadable), UNTRUSTED_KEY_VALUE]
        ]);
    });
});

describe("trustedKeys", () => {
    test("trusts a key in whatever certificate it is", async () => {
        const signedWithSameKey = signedWithCertificate(sameKey);
        const withEcKeyValue = signXml("<r/>", { ...enveloped, privateKey: ec.privateKey, keyInfo: { keyValue: true } });
        const anotherEcKey = pemOf(generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey);
        await checkBoth([
            ["the key", signedWithSameKey, { trustedKeys: [othersKey, publicPem] }, "valid"],
            ["the key next to trustedCertificates", signedWithSameKey, { trustedKeys: [publicPem], ...trusts(others) }, "valid"],
            ["another key", signedWithSameKey, { trustedKeys: [othersKey] }, UNTRUSTED],
            ["another key next to trustedCertificates", signedWithSameKey, { trustedKeys: [othersKey], ...trusts(others) }, UNTRUSTED],
            ["a KeyValue", withKeyValue, { trustedKeys: [othersKey, publicPem] }, "valid"],
            ["another KeyValue", withKeyValue, { trustedKeys: [othersKey] }, UNTRUSTED_KEY_VALUE],
            // compared by the numbers of the key, and not only by its type
            ["a KeyValue on a curve", withEcKeyValue, { trustedKeys: [anotherEcKey, pemOf(ec.publicKey)] }, "valid"],
            ["another KeyValue on the same curve", withEcKeyValue, { trustedKeys: [anotherEcKey] }, UNTRUSTED_KEY_VALUE]
        ]);
    });
});

describe("acceptAnyCertificate", () => {
    test("only checks that the document wasn't changed", async () => {
        const key = { acceptAnyCertificate: true } as const;
        await checkBoth([
            ["any certificate", signedWithCertificate(sameKey), key, "valid"],
            ["any certificate, changed", signed.replace(/<r (?=Id)/, '<r a="" '), key, /^DIGEST_MISMATCH: /],
            ["only a KeyValue", withKeyValue, key, "undefined: KeyInfo has no certificate"]
        ]);
    });
});

describe("publicKey", () => {
    test("only accepts this key, whatever KeyInfo says", async () => {
        await checkBoth([
            ["the key", signed, { publicKey: publicPem }, "valid"],
            ["the key in a certificate", signed, { publicKey: signerPem }, "valid"],
            ["the key, and another certificate in KeyInfo", signedWithKeyInfo(x509Data(others)), { publicKey: publicPem }, "valid"],
            ["another key", signed, { publicKey: othersKey }, /^SIGNATURE_MISMATCH: /]
        ]);
    });
});

describe("publicKey and trustedKeys as PEM", () => {
    test("takes the certificate if PEM has that and a public key, so that the result doesn't name somebody else", async () => {
        const somebodyElse = others.toString();
        for (const publicKey of [publicPem + somebodyElse, somebodyElse + publicPem]) {
            assert.equal(await codeOf(signed, { publicKey }), "SIGNATURE_MISMATCH");
            assert.match(problemOf(signed, { key: { publicKey: Buffer.from(publicKey) }, idAttributes }), /^SIGNATURE_MISMATCH/);
            assert.equal(await codeOf(withKeyValue, { trustedKeys: [publicKey] }), "UNTRUSTED_KEY");
        }
        for (const publicKey of [othersKey + signerPem, signerPem + othersKey]) {
            assert.equal(await signerOf(signed, { publicKey }), signer);
            assert.equal(await codeOf(withKeyValue, { trustedKeys: [publicKey] }), "valid");
        }
        // also if both have the same key
        assert.equal(await signerOf(signed, { publicKey: publicPem + signerPem }), signer);
        for (const publicKey of [publicPem + expired.toString(), expired.toString() + publicPem]) {
            assert.equal(await codeOf(signed, { publicKey }), "CERTIFICATE_PERIOD");
        }
        // the key doesn't count either if the certificate can't be read
        const unreadable = signerPem.replace(/(?<=-----BEGIN CERTIFICATE-----\n)[^-]*/, "AAAA\n");
        for (const input of [publicPem + unreadable, unreadable + publicPem, unreadable]) {
            for (const key of [{ publicKey: input }, { trustedKeys: [input] }]) {
                assert.throws(() => new Verifier({ key, idAttributes }));
                assert.throws(() => new web.Verifier({ key, idAttributes }));
                await assert.rejects(pool.verifyXml(signed, { key, idAttributes }));
            }
        }
    });
});

describe("whom the result names", () => {
    test("only calls a certificate the signer's if somebody vouches for it", async () => {
        const signedWithSameKey = signedWithCertificate(sameKey);
        const pem = sameKey.toString();
        for (const [key, name] of [
            [{ acceptAnyCertificate: true }, "unverifiedCertificate"],
            [{ trustedCertificates: [pem] }, "certificate"],
            [{ publicKey: pem }, "certificate"],
            [{ publicKey: publicPem }, undefined],
            [{ trustedKeys: [pem] }, undefined]
        ] as [KnownKey, string | undefined][]) {
            const findKey = () => key;
            for (const result of [
                ...(await nodeResultsOf(signedWithSameKey, { key, idAttributes })),
                ...(await nodeResultsOf(signedWithSameKey, { key: { findKey }, idAttributes }))
            ]) {
                assert.ok(result.valid);
                assert.deepEqual(Object.keys(result).toSorted(), [
                    "certificate",
                    "references",
                    "signatureAlgorithm",
                    "unverifiedCertificate",
                    "valid"
                ]);
                const { certificate, unverifiedCertificate } = result;
                const raw = Object.entries({ certificate, unverifiedCertificate }).flatMap(([name, value]) => (value ? [[name, value.raw]] : []));
                assert.deepEqual(raw, name ? [[name, sameKey.raw]] : []);
            }
            for (const source of [key, { findKey }]) {
                const result = await web.verifyXml(signedWithSameKey, { key: source as web.KeySource, idAttributes });
                assert.ok(result.valid);
                assert.deepEqual(result.certificate, name === "certificate" ? new Uint8Array(sameKey.raw) : undefined);
                assert.deepEqual(result.unverifiedCertificate, name === "unverifiedCertificate" ? new Uint8Array(sameKey.raw) : undefined);
                assert.ok("unverifiedCertificate" in result);
            }
        }
        for (const result of await nodeResultsOf(signedWithCertificate(expired), { key: { acceptAnyCertificate: true }, idAttributes })) {
            assert.deepEqual(Object.keys(result), ["valid", "error"]);
        }
    });

    test("names the trusted one of several certificates with the same key", () => {
        for (const certificates of [
            [sameKey, signerCertificate],
            [signerCertificate, sameKey],
            [sameKey, expired, signerCertificate, sameKey]
        ]) {
            for (const key of [
                trusted.key,
                { trustedCertificates: [signerCertificate] },
                { trustedCertificates: [signerCertificate], trustedKeys: [signerCertificate] }
            ]) {
                const result = verifyXml(signWith({ certificates }), { key, idAttributes });
                assert.ok(result.valid);
                assert.equal(result.certificate?.fingerprint256, signerCertificate.fingerprint256);
            }
        }
        for (const certificates of [
            [sameKey, expired],
            [expired, sameKey]
        ]) {
            assert.match(verify(signWith({ certificates }), { trustedCertificates: [expired] }) as string, /expired/);
        }
    });

    test("finds the trusted certificate of a KeyValue", () => {
        const result = verifyXml(withKeyValue, { key: { trustedCertificates: [others, expired, signerCertificate] }, idAttributes });
        assert.ok(result.valid);
        assert.equal(result.certificate, signerCertificate);
    });

    test("keeps the trusted certificates in browsers, whatever is done with those in the result", async () => {
        for (const key of [{ publicKey: signerPem }, { trustedCertificates: [signerPem] }]) {
            const verifier = new web.Verifier({ key, idAttributes });
            for (let document = 0; document < 2; document++) {
                const result = await verifier.verifyXml(withKeyValue);
                assert.ok(result.valid);
                assert.deepEqual(result.certificate, new Uint8Array(signerCertificate.raw));
                result.certificate!.fill(0);
            }
        }
    });
});

describe("options that go together", () => {
    test("rejects a key that says in several ways who may have signed", async () => {
        const [publicKey, trustedCertificates, secret] = [signerPem, [signerPem], Buffer.from("secret")];
        const findKey = () => ({ publicKey });
        const inNode = (key: VerifyOptions["key"], error: Error) => assert.throws(() => verifyXml(signed, { key }), error);
        const inBrowsers = async (key: web.VerifyOptions["key"], error: Error) => assert.rejects(web.verifyXml(signed, { key }), error);
        const both = (first: string, second: string) =>
            new TypeError(`key can't have both ${first} and ${second}: only trustedCertificates and trustedKeys can be combined`);

        // @ts-expect-error
        inNode({ publicKey, trustedCertificates }, both("publicKey", "trustedCertificates"));
        // @ts-expect-error
        inNode({ trustedKeys: [publicKey], publicKey }, both("publicKey", "trustedKeys"));
        // @ts-expect-error
        inNode({ publicKey, secret }, both("publicKey", "secret"));
        // @ts-expect-error
        inNode({ trustedCertificates, acceptAnyCertificate: true }, both("trustedCertificates", "acceptAnyCertificate"));
        // @ts-expect-error
        inNode({ publicKey, findKey }, both("findKey", "publicKey"));
        // @ts-expect-error
        inNode({ findKey: () => ({ publicKey, trustedCertificates }) }, both("publicKey", "trustedCertificates"));

        // the same check, but another type
        // @ts-expect-error
        await inBrowsers({ publicKey, trustedCertificates }, both("publicKey", "trustedCertificates"));
        // @ts-expect-error
        await inBrowsers({ publicKey, secret }, both("publicKey", "secret"));
        // @ts-expect-error
        await inBrowsers({ findKey, trustedCertificates }, both("findKey", "trustedCertificates"));
        // @ts-expect-error
        await inBrowsers({ findKey: () => ({ publicKey, trustedCertificates }) }, both("publicKey", "trustedCertificates"));
    });

    test("takes the others together, and what is undefined as missing", async () => {
        const [publicKey, trustedCertificates, trustedKeys] = [signerPem, [signerPem], [signerPem]];
        for (const [xml, key] of [
            [signed, { trustedCertificates, trustedKeys, checkValidity: false }],
            [signed, { acceptAnyCertificate: true, checkValidity: false }],
            [signed, { publicKey, checkValidity: true }],
            [
                signed,
                {
                    publicKey,
                    secret: undefined,
                    trustedCertificates: undefined,
                    acceptAnyCertificate: undefined,
                    findKey: undefined,
                    checkValidity: undefined
                }
            ],
            [signed, { trustedCertificates, trustedKeys: undefined }],
            [withKeyValue, { trustedCertificates: undefined, trustedKeys }],
            // the compiler rejects this
            [signed, { trustedCertificates, publicKey: undefined, acceptAnyCertificate: false } as never]
        ] as const) {
            assert.ok(verifyXml(xml, { key, idAttributes }).valid);
            assert.ok((await web.verifyXml(xml, { key, idAttributes })).valid);
        }
    });

    test("rejects a key that nobody could have", () => {
        const isMissing = /^TypeError: key needs one of /;
        const isEmpty = /^TypeError: trustedCertificates and trustedKeys are empty/;
        for (const [key, message] of [
            [{ acceptAnyCertificate: false }, isMissing],
            [{ trustedCertificates: undefined, trustedKeys: undefined }, isMissing],
            [{ trustedKeys: [] }, isEmpty],
            [{ trustedCertificates: [], trustedKeys: [] }, isEmpty],
            [{ trustedCertificates: [], trustedKeys: undefined }, isEmpty]
        ] as [never, RegExp][]) {
            assert.throws(() => new Verifier({ key }), message);
            assert.throws(() => new web.Verifier({ key }), message);
        }
    });

    test("rejects a certificate as the key itself, because its validity period would not be checked", async () => {
        const message = /^TypeError: key can't be a certificate; use \{ trustedCertificates: \[certificate\] \}/;
        for (const certificate of [expired, signerCertificate]) {
            const xml = signedWithCertificate(certificate);
            // @ts-expect-error
            const options: VerifyOptions = { key: certificate };
            assert.throws(() => verifyXml(xml, options), message);
            assert.throws(() => new Verifier(options), message);
            assert.throws(() => verifyXml(xml, { key: { findKey: () => certificate as never } }), message);
            await assert.rejects(verifyXmlStream(streamOf(xml), options), message);
            await assert.rejects(pool.verifyXml(xml, options), message);
            await assert.rejects(pool.verifyXmlStream(streamOf(xml), options), message);
            await assert.rejects(web.verifyXml(xml, options as never), message);
        }
        assert.throws(() => verifyXml(signed, { key: publicKey as never }), /key needs one of publicKey/);
        assert.throws(() => verifyXml(signed, { key: [signerCertificate] as never }), /key has to be an object with findKey, publicKey/);
    });
});
