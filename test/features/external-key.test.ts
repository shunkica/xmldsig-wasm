// Signing with a key that only a function can use, such as one on a smart card.
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { SIGNATURE, Signer, signXml, signXmlAsync, signXmlStream, verifyXml, XmlParseError, XmlSignatureError } from "../../src/index.ts";
import type { AsyncSignOptions, ExternalKey, SignatureRequest } from "../../src/index.ts";
import { der } from "../support/certificate.ts";
import { device, nodeName } from "../support/device.ts";
import { pool } from "../support/everywhere.ts";
import {
    fixture,
    pemOf,
    readAll,
    rootReferences as references,
    signerCertificate,
    signerKey,
    signerPem,
    streamOf,
    idAttributes
} from "../support/helpers.ts";

describe("signing", () => {
    test("signs with a key that only a function can use", async () => {
        for (const [name, signatureAlgorithm, hash] of [
            ["signer", undefined, "SHA-256"],
            ["signer", SIGNATURE.RSA_SHA384, "SHA-384"],
            ["signer", SIGNATURE.RSA_PSS_SHA512, "SHA-512"],
            ["ec", undefined, "SHA-256"],
            ["ec-p384", undefined, "SHA-384"],
            ["ec-p521", undefined, "SHA-512"]
        ] as [string, AsyncSignOptions["signatureAlgorithm"], string][]) {
            for (const dsaEncoding of ["ieee-p1363", "der"] as const) {
                const requests: SignatureRequest[] = [];
                const key = device(fixture(`${name}.key.pem`), dsaEncoding, requests);
                const { publicKey } = key;
                const options: AsyncSignOptions = { ...key, signatureAlgorithm, references, keyInfo: { keyValue: true }, idAttributes };
                const signed = await signXmlAsync("<r/>", options);
                assert.ok(verifyXml(signed, { key: { trustedKeys: [publicKey] }, idAttributes }).valid, name);
                const streamed = await readAll(signXmlStream(streamOf("<r/>"), options));
                assert.ok(verifyXml(streamed, { key: { publicKey }, idAttributes }).valid, name);
                const fromWeb = await web.signXml("<r/>", { ...options, publicKey: pemOf(publicKey) } as web.SignOptions);
                assert.ok(verifyXml(fromWeb, { key: { trustedKeys: [publicKey] }, idAttributes }).valid, name);
                assert.deepEqual(
                    requests.map(request => request.hash),
                    [hash, hash, hash]
                );
            }
        }
    });

    test("takes the public key in a certificate, and gives the same signature as with the private key", async () => {
        const { sign } = device(signerKey);
        const xml = '<r Id="a"/>';
        const options = { references, keyInfo: { certificates: [signerCertificate] }, idAttributes };
        const expected = signXml(xml, { ...options, privateKey: signerKey });
        assert.equal(await signXmlAsync(xml, { ...options, publicKey: signerCertificate, sign }), expected);
        assert.equal(await signXmlAsync(xml, { ...options, privateKey: signerKey }), expected);
        const spki = new Uint8Array(signerCertificate.publicKey.export({ format: "der", type: "spki" }));
        const publicKey = await crypto.subtle.importKey("spki", spki, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["verify"]);
        assert.equal(await web.signXml(xml, { references, publicKey, sign, keyInfo: { certificates: [signerPem] }, idAttributes }), expected);
    });

    test("calls the function as a method of the options", async () => {
        class Card {
            readonly #key = createPrivateKey(signerKey);
            readonly references = references;
            readonly idAttributes = idAttributes;
            get publicKey() {
                return signerPem;
            }
            sign(data: Uint8Array, { hash }: SignatureRequest) {
                return sign(nodeName(hash), data, this.#key);
            }
        }
        const xml = '<r Id="a"/>';
        const expected = signXml(xml, { privateKey: signerKey, references, idAttributes });
        const card = new Card();
        assert.equal(await signXmlAsync(xml, card), expected);
        assert.equal(await new Signer(card).signXmlAsync(xml, { references }), expected);
        assert.equal(await web.signXml(xml, card), expected);
        assert.equal(await new web.Signer(card).signXml(xml, { references }), expected);
        for (const stream of [signXmlStream(streamOf(xml), card), new Signer(card).signXmlStream(streamOf(xml), { references })]) {
            assert.equal(await readAll(stream), expected);
        }
    });

    test("isn't affected by changes to the document while it waits", async () => {
        const { publicKey, sign } = device(signerKey);
        const bytes = new TextEncoder().encode("<r>one</r>");
        const options = {
            publicKey,
            references,
            sign(data: Uint8Array, request: SignatureRequest) {
                bytes.fill(0x20);
                return sign(data, request);
            },
            idAttributes
        };
        const signed = await signXmlAsync(bytes, options);
        assert.match(signed, /^<r Id="[^"]+">one</);
        assert.ok(verifyXml(signed, { key: { publicKey }, idAttributes }).valid);
    });
});

describe("signature values", () => {
    test("converts r and s from DER whatever their length", async () => {
        for (const name of ["ec", "ec-p521", "ec-secp256k1"]) {
            const key = device(fixture(`${name}.key.pem`), "der");
            const lengths = new Set<number>();
            const signer = new Signer({
                publicKey: key.publicKey,
                dsaEncoding: "der",
                idAttributes,
                async sign(data, request) {
                    let value: Uint8Array;
                    do {
                        value = await key.sign(data, request);
                    } while (lengths.has(value.length));
                    lengths.add(value.length);
                    return value;
                }
            });
            // each of another length: with and without the zero that keeps a number positive, and for P-521 also with a shorter number
            for (let i = 0; i < 3; i++) {
                assert.ok(verifyXml(await signer.signXmlAsync("<r/>", { references }), { key: { publicKey: key.publicKey }, idAttributes }).valid);
            }
        }
    });

    test("reads r and s from DER that isn't strict", async () => {
        const { publicKey, sign } = device(fixture("ec.key.pem"));
        const zeros = new Uint8Array(3);
        /** Its length takes two bytes, although one is enough. */
        const long = (tag: number, ...content: Uint8Array[]) => Buffer.concat([Uint8Array.of(tag, 0x81, Buffer.concat(content).length), ...content]);
        for (const [what, encode] of [
            ["numbers that look negative", (r, s) => der(0x30, der(0x02, r), der(0x02, s))],
            ["more zeros than needed", (r, s) => der(0x30, der(0x02, zeros, r), der(0x02, zeros, s))],
            ["longer lengths than needed", (r, s) => long(0x30, long(0x02, zeros, r), long(0x02, zeros, s))]
        ] as [string, (r: Uint8Array, s: Uint8Array) => Buffer][]) {
            const options = {
                references,
                idAttributes,
                dsaEncoding: "der" as const,
                async sign(data: Uint8Array, request: SignatureRequest) {
                    let value: Buffer;
                    do {
                        value = await sign(data, request);
                    } while (value[0] < 0x80);
                    return encode(value.subarray(0, 32), value.subarray(32));
                }
            };
            assert.ok(verifyXml(await signXmlAsync("<r/>", { ...options, publicKey }), { key: { publicKey }, idAttributes }).valid, what);
            assert.ok(
                verifyXml(await web.signXml("<r/>", { ...options, publicKey: pemOf(publicKey) }), { key: { publicKey }, idAttributes }).valid,
                what
            );
        }
    });

    test("doesn't let anything but a valid signature into a document", async () => {
        const ec = device(fixture("ec.key.pem"));
        const inDer = device(fixture("ec.key.pem"), "der");
        const rsa = device(signerKey);
        const other = device(fixture("other.key.pem"));
        const { publicKey } = ec;
        const notASignature = /not a signature of the data by the publicKey$/;
        for (const [key, message] of [
            [{ publicKey: rsa.publicKey, sign: other.sign }, notASignature],
            [{ publicKey: rsa.publicKey, sign: () => new Uint8Array() }, notASignature],
            [{ publicKey, sign: () => new Uint8Array(64) }, notASignature],
            [{ publicKey, sign: inDer.sign }, /it looks like DER, which needs dsaEncoding: "der"/],
            [{ publicKey, sign: ec.sign, dsaEncoding: "der" }, /not an ECDSA signature in DER/],
            ...[
                [],
                [0x30],
                [0x30, 0x00],
                [0x30, 0x03, 0x02, 0x01, 0x01],
                [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x02, 0x01],
                [0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
                [0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x01],
                [0x30, 0x27, 0x02, 0x22, ...Array(34).fill(1), 0x02, 0x01, 0x01]
            ].map(bytes => [{ publicKey, sign: () => Uint8Array.from(bytes), dsaEncoding: "der" }, /not an ECDSA signature in DER/] as const),
            ...[0, 1].map(
                r =>
                    [
                        { publicKey, sign: () => Uint8Array.of(0x30, 0x06, 0x02, 0x01, r, 0x02, 0x01, 0x01), dsaEncoding: "der" },
                        notASignature
                    ] as const
            )
        ] as [ExternalKey & { publicKey: KeyObject }, RegExp][]) {
            const matches = (error: unknown) => error instanceof XmlSignatureError && message.test(error.message);
            await assert.rejects(signXmlAsync("<r/>", { ...key, references, idAttributes }), matches);
            await assert.rejects(readAll(signXmlStream(streamOf("<r/>"), { ...key, references, idAttributes })), matches);
            await assert.rejects(web.signXml("<r/>", { ...key, publicKey: pemOf(key.publicKey), references, idAttributes }), matches);
        }
        const changing = {
            publicKey: rsa.publicKey,
            references,
            sign(data: Uint8Array, request: SignatureRequest) {
                data.fill(0);
                return rsa.sign(data, request);
            },
            idAttributes
        };
        await assert.rejects(signXmlAsync("<r/>", changing), notASignature);
    });
});

describe("errors", () => {
    test("passes on errors of the function", async () => {
        const failure = new Error("the card was removed");
        const options = { publicKey: signerCertificate, sign: () => Promise.reject(failure), references, idAttributes };
        await assert.rejects(signXmlAsync("<r/>", options), error => error === failure);
        await assert.rejects(readAll(signXmlStream(streamOf("<r/>"), options)), error => error === failure);
    });

    test("rejects what isn't a function, a signature value or the only key", async () => {
        const { publicKey, sign } = device(signerKey);
        const noValue = /^TypeError: sign has to return the signature value as a Uint8Array$/;
        const notUsable = /^TypeError: sign has to be a function/;
        const notOne = /^TypeError: Signing needs either a privateKey, a secret or a sign function$/;
        for (const [key, message] of [
            [{ publicKey, sign: () => "text" }, noValue],
            [{ publicKey, sign: async () => undefined }, noValue],
            [{ sign }, notUsable],
            [{ publicKey }, notOne],
            [{ publicKey, sign: "text" }, notUsable],
            [{ publicKey, sign, privateKey: signerKey }, notOne],
            [{ publicKey, sign, dsaEncoding: "asn1" }, /^TypeError: dsaEncoding has to be "ieee-p1363" or "der"$/]
        ] as const) {
            await assert.rejects(signXmlAsync("<r/>", { ...key, references, idAttributes } as never), message);
            const inPem = "publicKey" in key ? { ...key, publicKey: pemOf(publicKey) } : key;
            await assert.rejects(web.signXml("<r/>", { ...inPem, references, idAttributes } as never), message);
        }
    });

    test("rejects what only belongs to a function next to another key", async () => {
        const { publicKey } = device(signerKey);
        for (const [name, key] of [
            ["publicKey", { privateKey: signerKey, publicKey: pemOf(publicKey) }],
            ["publicKey", { secret: Buffer.from("not much of a secret"), publicKey: pemOf(publicKey), dsaEncoding: "der" }],
            ["dsaEncoding", { privateKey: signerKey, dsaEncoding: "der" }]
        ] as const) {
            const error = { name: "TypeError", message: `${name} is only for a sign function` };
            const options = { ...key, references, idAttributes } as never;
            assert.throws(() => signXml("<r/>", options), error);
            await assert.rejects(pool.signXml("<r/>", options), error);
            await assert.rejects(web.signXml("<r/>", options), error);
        }
    });

    test("doesn't accept a whole key pair, which the compiler says too", async () => {
        const error = new TypeError("publicKey is only for a sign function");
        const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
        // @ts-expect-error
        assert.throws(() => new Signer(pair), error);
        // @ts-expect-error
        assert.throws(() => signXml("<r/>", { ...pair, references, idAttributes }), error);
        const ofBrowser = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
        // @ts-expect-error
        assert.throws(() => new web.Signer(ofBrowser), error);
        // what is undefined is missing
        assert.ok(signXml("<r/>", { ...pair, publicKey: undefined, references, idAttributes }));
    });

    test("checks the algorithm and the key before the function is called", async () => {
        const sign = () => assert.fail("was called");
        const { publicKey } = signerCertificate;
        assert.throws(() => new Signer({ publicKey, sign, signatureAlgorithm: SIGNATURE.ECDSA_SHA256, idAttributes }), /needs an EC key, not rsa/);
        const weak = createPublicKey(fixture("rsa-1024.key.pem"));
        assert.throws(() => new Signer({ publicKey: weak, sign, idAttributes }), /at least 2048 bits, not 1024/);
        await assert.rejects(web.signXml("<r/>", { publicKey: pemOf(weak), sign, references, idAttributes }), /at least 2048 bits/);
        await assert.rejects(signXmlAsync("<r>", { publicKey, sign, references, idAttributes }), XmlParseError);
    });

    test("refuses a function where it can't be waited for or sent to", async () => {
        const key = device(signerKey);
        assert.throws(() => signXml("<r/>", { ...key, references, idAttributes } as never), /use signXmlAsync/);
        assert.throws(() => new Signer(key).signXml("<r/>", { references }), /use signXmlAsync/);
        await assert.rejects(pool.signXml("<r/>", { ...key, references, idAttributes } as never), /can't be sent to a worker/);
        await assert.rejects(
            readAll(pool.signXmlStream(streamOf("<r/>"), { ...key, references, idAttributes } as never)),
            /can't be sent to a worker/
        );
    });
});
