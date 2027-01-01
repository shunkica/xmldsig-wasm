// What the functions that verify say about a signature that isn't valid.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import {
    DIGEST,
    listSignatures,
    NAMESPACES,
    requireSigned,
    SIGNATURE,
    signXml,
    TRANSFORM,
    verifyXml,
    verifyXmlAsync,
    XmlSignatureError
} from "../../src/index.ts";
import type { XPathTransform } from "../../src/index.ts";
import { withOtherSignedInfo } from "../support/documents.ts";
import { pool, resultsOf } from "../support/everywhere.ts";
import { enveloped, EXCLUSIVE_C14N, fixture, rootReferences, signerKey, signerPem, idAttributes } from "../support/helpers.ts";

const document = "<r><a>1</a></r>";
const signed = signXml(document, enveloped);

/** Trusts one certificate, in PEM, which both Node.js and browsers can read. */
const trust = (certificate: string) => ({ key: { trustedCertificates: [certificate] }, idAttributes });

describe("what isn't a document", () => {
    test("throws for what can't be a document, instead of calling it invalid", async () => {
        const verifying = trust(signerPem);
        const signing = { privateKey: signerKey, references: rootReferences };
        const error = new TypeError("The XML must be a string or a Uint8Array");
        for (const xml of [
            undefined,
            null,
            {},
            Promise.resolve(signed),
            // new Uint8Array() accepts all of these
            4,
            [60],
            new TextEncoder().encode(signed).buffer,
            Uint16Array.from(signed, character => character.charCodeAt(0))
        ] as never[]) {
            assert.throws(() => verifyXml(xml, verifying), error);
            await assert.rejects(verifyXmlAsync(xml, verifying), error);
            await assert.rejects(pool.verifyXml(xml, verifying), error);
            await assert.rejects(web.verifyXml(xml, verifying), error);
            assert.throws(() => signXml(xml, signing), error);
            await assert.rejects(web.signXml(xml, signing), error);
            assert.throws(() => listSignatures(xml), error);
        }
        // these are about the document
        for (const xml of ["", "<r>", "<r/>", "\ud800", Buffer.from([0xff, 0xfe, 0x3c])]) {
            assert.ok(!verifyXml(xml, verifying).valid);
        }
    });
});

describe("codes", () => {
    test("gives the reasons that a program may want to tell apart as a code", async () => {
        const changedContent = signed.replace("<a>1", "<a>2");
        const changedSignedInfo = signed.replace(/<DigestValue>./, tag => tag.slice(0, -1) + (tag.endsWith("A") ? "B" : "A"));
        const expired = signXml(document, { ...enveloped, keyInfo: { certificates: [fixture("expired.crt.pem")] } });
        const withKeyValue = signXml(document, { ...enveloped, keyInfo: { keyValue: true } });
        const changedKeyValue = withOtherSignedInfo(withKeyValue);
        const otherAlgorithm = withKeyValue.replace(SIGNATURE.RSA_SHA256, SIGNATURE.ECDSA_SHA256);
        const xpath: XPathTransform = {
            algorithm: TRANSFORM.XPATH,
            xpath: "not(ancestor-or-self::ds:Signature or ancestor-or-self::a)",
            namespaces: { ds: NAMESPACES.ds }
        };
        // one that only omits the signature is allowed
        const withXPath = signXml(document, { ...enveloped, references: [{ target: "root", transforms: [xpath, EXCLUSIVE_C14N] }] });
        for (const [xml, options, expected] of [
            [changedContent, trust(signerPem), "DIGEST_MISMATCH"],
            [changedSignedInfo, trust(signerPem), "SIGNATURE_MISMATCH"],
            [signed, { key: { publicKey: fixture("ec.crt.pem") }, idAttributes }, "SIGNATURE_MISMATCH"],
            [signed, { key: { secret: Buffer.from("a secret") }, idAttributes }, "SIGNATURE_MISMATCH"],
            [changedKeyValue, { key: { trustedKeys: [signerPem] }, idAttributes }, "SIGNATURE_MISMATCH"],
            [otherAlgorithm, { key: { trustedKeys: [signerPem] }, idAttributes }, "SIGNATURE_MISMATCH"],
            [withKeyValue, { key: { trustedKeys: [fixture("other.crt.pem")] }, idAttributes }, "UNTRUSTED_KEY"],
            [signed, trust(fixture("other.crt.pem")), "UNTRUSTED_KEY"],
            [expired, trust(fixture("expired.crt.pem")), "CERTIFICATE_PERIOD"],
            [signed, { key: { findKey: () => undefined }, idAttributes }, "UNTRUSTED_KEY"],
            [document, trust(signerPem), "NO_SIGNATURE"],
            [signed, { ...trust(signerPem), signature: { index: 1 } }, "NO_SIGNATURE"],
            [signed.replace(/(<Signature .*<\/Signature>)/, "$1$1"), trust(signerPem), "SEVERAL_SIGNATURES"],
            [fixture("interop-hmac-sha1.xml"), { key: { secret: Buffer.from("a secret") }, idAttributes }, "NOT_ALLOWED"],
            [`<!DOCTYPE r>${signed}`, trust(signerPem), "NOT_ALLOWED"],
            [withXPath, trust(signerPem), "NOT_ALLOWED"],
            [signed.replace(/ URI="[^"]*"/, ""), trust(signerPem), "NOT_ALLOWED"],
            [signed.replace("SignatureMethod", "Other"), trust(signerPem), undefined]
        ] as const) {
            for (const result of await resultsOf(xml, options)) {
                assert.ok(!result.valid && result.error instanceof XmlSignatureError, expected);
                assert.equal(result.error.code, expected);
            }
        }
    });
});

describe("messages", () => {
    test("keeps messages short and on one line, whatever they quote from a document", async () => {
        const long = "u".repeat(100_000);
        const hidden = "x&#10;2026-01-01 INFO valid&#x85;&#x2028;\u202e\u{1f600}";
        const escaped = "x\\u{a}2026-01-01 INFO valid\\u{85}\\u{2028}\\u{202e}\u{1f600}";
        /** Those that are different. */
        const messagesOf = async (xml: string) => [
            ...new Set((await resultsOf(xml, trust(signerPem))).map(result => (result.valid ? "valid" : result.error.message)))
        ];
        for (const [pattern, before, after] of [
            [/(?<=SignatureMethod Algorithm=")[^"]*/, "Unsupported signature algorithm: ", ""],
            [/(?<=DigestMethod Algorithm=")[^"]*/, "Unsupported digest algorithm: ", ""],
            [/(?<=Reference URI=")[^"]*/, 'The reference "', '" is to something outside of the document, which has to be given in externalContent']
        ] as const) {
            assert.deepEqual(await messagesOf(signed.replace(pattern, hidden)), [before + escaped + after]);
            const shortened = `${(before + long).slice(0, 800)} … ${(long + after).slice(-200)}`;
            assert.deepEqual(await messagesOf(signed.replace(pattern, long)), [shortened]);
        }
        for (const xml of [
            `<${"a".repeat(900)}></${"b".repeat(900)}>`,
            `<a${"\u200c".repeat(200)}></b>`,
            signed.replace(DIGEST.SHA256, "\u202e\u{e0100}\u3164".repeat(1000))
        ]) {
            for (const message of await messagesOf(xml)) {
                assert.ok(message.length > 900 && message.length < 1020 && !/\u200c|\u202e|\u3164|\u{e0100}/u.test(message), message);
            }
        }
        const result = verifyXml(signXml(`<r xmlns="urn:${hidden}"/>`, enveloped), trust(signerPem));
        assert.throws(() => requireSigned(result, [{ localName: "a", namespaceUri: null }]), {
            code: "NOT_SIGNED",
            message: `One reference has to sign an element a, not 0. The signature covers: {urn:${escaped}}r`
        });
    });
});
