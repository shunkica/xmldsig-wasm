// The option `key.findKey`: a function that looks up the key by what KeyInfo says. How that is read is in spec/key-info and spec/ws-security.
import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { DIGEST, listSignatures, NAMESPACES, SIGNATURE, signXml, Verifier, verifyXml, verifyXmlAsync, verifyXmlStream } from "../../src/index.ts";
import type { KeyInfoDetails, KnownKey, VerifyOptions } from "../../src/index.ts";
import { serialOf } from "../support/certificate.ts";
import { outcomes, pool } from "../support/everywhere.ts";
import {
    enveloped,
    fixture,
    outcome,
    publicPem,
    rootReferences,
    secret,
    signerCertificate,
    signerKey,
    signerPem,
    streamOf,
    verify,
    withoutKeyInfo,
    idAttributes
} from "../support/helpers.ts";
import { trusts } from "../support/issuing.ts";
import { noDetails, otherCertificate, signedWithKeyInfo, signWithKeyInfo, x509Data } from "../support/key-info.ts";

const signed = signXml("<r/>", enveloped);

describe("what it gets", () => {
    test("gives findKey what KeyInfo says, and uses the key that it returns", async () => {
        const certificates = [new Uint8Array(signerCertificate.raw)];
        // too long for a number
        const serialNumber = serialOf(signerCertificate);
        const issuerSerial = `<X509IssuerSerial><X509IssuerName>CN=ca, O=a \n</X509IssuerName><X509SerialNumber> ${serialNumber} </X509SerialNumber></X509IssuerSerial>`;
        const issuerSerials = [{ issuerName: "CN=ca, O=a", serialNumber }];
        const subjectKeyIds = [Uint8Array.of(1, 2, 3)];
        for (const [xml, expected] of [
            [signXml("<r/>", withoutKeyInfo), {}],
            [signed, { certificates }],
            [signedWithKeyInfo("<KeyName> first </KeyName><KeyName>second</KeyName>"), { keyNames: ["first", "second"] }],
            [
                signedWithKeyInfo(`<X509Data>${issuerSerial}<X509SKI>AQID</X509SKI><X509SubjectName>CN=signer</X509SubjectName></X509Data>`),
                { issuerSerials, subjectKeyIds, subjectNames: ["CN=signer"] }
            ],
            [
                signedWithKeyInfo(
                    `<X509Data xmlns:d="${NAMESPACES.dsig11}">${["urn:other", DIGEST.SHA256].map(algorithm => `<d:X509Digest Algorithm="${algorithm}">AQID</d:X509Digest>`).join("")}</X509Data>`
                ),
                { digests: ["urn:other", DIGEST.SHA256].map(algorithm => ({ algorithm, value: Uint8Array.of(1, 2, 3) })) }
            ]
        ] as [string, Partial<KeyInfoDetails>][]) {
            const calls: unknown[][] = [];
            const find =
                <Key>(key: Key) =>
                (...args: unknown[]) => {
                    calls.push(args);
                    return key;
                };
            const node: VerifyOptions = { key: { findKey: find({ publicKey: signerCertificate }) }, idAttributes };
            const waiting: VerifyOptions = { key: { findKey: find(Promise.resolve({ publicKey: signerCertificate })) }, idAttributes };
            assert.ok(verifyXml(xml, node).valid);
            assert.ok((await verifyXmlAsync(xml, node)).valid);
            assert.ok((await verifyXmlAsync(xml, waiting)).valid);
            assert.ok((await verifyXmlStream(streamOf(xml), waiting)).valid);
            assert.ok((await web.verifyXml(xml, { key: { findKey: find(Promise.resolve({ publicKey: publicPem })) }, idAttributes })).valid);
            const details = { ...noDetails, ...expected };
            assert.deepEqual(calls, Array(5).fill([details, SIGNATURE.RSA_SHA256]));
            assert.deepEqual(listSignatures(xml)[0].keyInfo, details);
        }
    });

    test("gives findKey the key in a KeyValue as a JWK", async () => {
        const jwk = signerCertificate.publicKey.export({ format: "jwk" });
        const withKeyValue = signWithKeyInfo({ privateKey: signerKey }, { keyValue: true });
        const findKey = ({ keyValue }: KeyInfoDetails) => (keyValue?.n === jwk.n ? { publicKey: signerCertificate } : undefined);
        assert.deepEqual(verify(withKeyValue, { findKey }), ["r"]);

        const key = listSignatures(withKeyValue)[0].keyInfo.keyValue!;
        assert.deepEqual(key, { kty: "RSA", n: jwk.n, e: jwk.e });
        assert.ok(createPublicKey({ key, format: "jwk" }).equals(signerCertificate.publicKey));
        const imported = await crypto.subtle.importKey("jwk", key, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["verify"]);
        assert.equal((await crypto.subtle.exportKey("jwk", imported)).n, jwk.n);
        // there is no JWK for DSA
        assert.equal(listSignatures(fixture("interop-dsa-sha1.xml"))[0].keyInfo.keyValue, undefined);
    });

    test("leaves out what can't be read in KeyInfo", async () => {
        const expected = { ...noDetails, certificates: [new Uint8Array(signerCertificate.raw)], keyNames: ["a"] };
        const findKey = (details: KeyInfoDetails) => {
            assert.deepEqual(details, expected);
            return { publicKey: publicPem };
        };
        for (const unreadable of [
            x509Data(""),
            x509Data("="),
            "<X509Data><X509SKI></X509SKI></X509Data>",
            "<X509Data><X509SKI>=</X509SKI></X509Data>",
            "<X509Data><X509IssuerSerial><X509IssuerName>CN=a</X509IssuerName></X509IssuerSerial></X509Data>",
            "<X509Data><X509SubjectName><a/></X509SubjectName></X509Data>",
            `<X509Data><X509Digest xmlns="${NAMESPACES.dsig11}">AQID</X509Digest></X509Data>`,
            `<X509Data><X509Digest Algorithm="${DIGEST.SHA256}">AQID</X509Digest></X509Data>`,
            "<KeyValue><x/></KeyValue>"
        ]) {
            const xml = signedWithKeyInfo(`<KeyName>a</KeyName>${x509Data(signerCertificate)}${unreadable}`);
            assert.deepEqual(listSignatures(xml)[0].keyInfo, expected, unreadable);
            assert.deepEqual(await outcomes(xml, { findKey }), Array(3).fill(["r"]), unreadable);
        }
    });
});

describe("what it returns", () => {
    test("trusts only what findKey returns", async () => {
        for (const [key, expected] of [
            [{ publicKey: otherCertificate.toString() }, "The signature value doesn't match SignedInfo and the key"],
            [undefined, "findKey has no key for the signature"],
            [trusts(signerCertificate), ["r"]],
            [trusts(otherCertificate), "The signing certificate is not trusted"]
        ] as const) {
            assert.deepEqual(await outcomes(signed, { findKey: () => key }), Array(3).fill(expected));
            assert.deepEqual(outcome(await verifyXmlAsync(signed, { key: { findKey: async () => key }, idAttributes })), expected);
        }
        const hmac = signXml("<r/>", { secret, references: rootReferences, idAttributes });
        assert.deepEqual(await outcomes(hmac, { findKey: () => ({ secret }) }), Array(3).fill(["r"]));
    });

    test("throws the errors of findKey, instead of calling the signature invalid", async () => {
        const failure = new Error("the database is down");
        const throwing = {
            findKey() {
                throw failure;
            }
        };
        const rejecting = { findKey: () => Promise.reject(failure) };
        const is = (error: unknown) => error === failure;
        assert.throws(() => verifyXml(signed, { key: throwing }), is);
        for (const key of [throwing, rejecting]) {
            await assert.rejects(verifyXmlAsync(signed, { key }), is);
            await assert.rejects(verifyXmlStream(streamOf(signed), { key }), is);
            await assert.rejects(web.verifyXml(signed, { key }), is);
        }
    });

    test("throws if findKey returns what can't be the option key", async () => {
        for (const [key, message] of [
            [{}, /^TypeError: key needs one of publicKey, secret, /],
            [{ findKey: () => undefined }, /^TypeError: findKey can't return another findKey$/],
            [{ trustedKeys: [] }, /^TypeError: trustedCertificates and trustedKeys are empty/]
        ] as [never, RegExp][]) {
            assert.throws(() => verifyXml(signed, { key: { findKey: () => key } }), message);
            await assert.rejects(verifyXmlAsync(signed, { key: { findKey: () => key } }), message);
            await assert.rejects(web.verifyXml(signed, { key: { findKey: () => key } }), message);
        }
    });
});

describe("how it is called", () => {
    test("needs a function", async () => {
        const key = { findKey: "text" as never };
        assert.throws(() => new Verifier({ key }), /^TypeError: key\.findKey has to be a function$/);
        await assert.rejects(web.verifyXml(signed, { key }), /^TypeError: key\.findKey has to be a function$/);
    });

    test("doesn't call findKey if there is no signature", () => {
        const findKey = () => assert.fail("was called");
        assert.equal(verify("<r/>", { findKey }), "The document doesn't contain the signature to verify");
    });

    test("calls findKey as a method of the key", async () => {
        class Directory {
            readonly #key = { publicKey: signerPem };
            findKey() {
                return this.#key;
            }
        }
        const options = { key: new Directory(), idAttributes };
        const [verifier, inBrowser] = [new Verifier(options), new web.Verifier(options)];
        for (const { valid } of [
            verifyXml(signed, options),
            await verifyXmlAsync(signed, options),
            await verifyXmlStream(streamOf(signed), options),
            verifier.verifyXml(signed),
            await verifier.verifyXmlAsync(signed),
            await verifier.verifyXmlStream(streamOf(signed)),
            await web.verifyXml(signed, options),
            await inBrowser.verifyXml(signed)
        ]) {
            assert.ok(valid);
        }
    });

    test("refuses a promise where it can't be waited for", async () => {
        for (const findKey of [async () => ({ publicKey: signerCertificate }), () => Promise.reject(new Error("unhandled"))]) {
            assert.throws(() => verifyXml(signed, { key: { findKey }, idAttributes }), /verifyXml can't wait for findKey; use verifyXmlAsync/);
        }
        // oxlint-disable-next-line unicorn/no-thenable
        const thenable = { then: (resolve: (key: KnownKey) => void) => resolve({ publicKey: signerCertificate }) } as Promise<KnownKey>;
        assert.throws(() => verifyXml(signed, { key: { findKey: () => thenable } }), /can't wait/);
        assert.ok((await verifyXmlAsync(signed, { key: { findKey: () => thenable }, idAttributes })).valid);
    });

    test("refuses a function in a pool", async () => {
        const options = { key: { findKey: () => undefined } };
        await assert.rejects(pool.verifyXml(signed, options), /findKey can't be sent to a worker/);
        await assert.rejects(pool.verifyXmlStream(streamOf(signed), options), /findKey can't be sent to a worker/);
    });

    test("isn't affected by changes to the document while it waits for the key", async () => {
        const bytes = new TextEncoder().encode(signXml("<r>one</r>", enveloped));
        const findKey = async () => {
            bytes.fill(0x20);
            return { publicKey: signerCertificate };
        };
        const result = await verifyXmlAsync(bytes, { key: { findKey }, idAttributes });
        assert.match(result.valid ? result.references[0].getSignedContent().toString() : "", />one</);
    });
});
