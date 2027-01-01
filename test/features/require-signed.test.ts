// What the result says about a valid signature, and requireSigned().
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { ANY_NAMESPACE, DIGEST, NAMESPACES, requireSigned, SIGNATURE, signXml, TRANSFORM, verifyXml, verifyXmlStream } from "../../src/index.ts";
import type { ExpectedElement, ReferenceOptions, SignOptions, VerifyOptions } from "../../src/index.ts";
import { hmacKey, signatureWith } from "../support/by-hand.ts";
import { pool, resultsOf } from "../support/everywhere.ts";
import { ENVELOPED_SIGNATURE, EXCLUSIVE_C14N, readAll, signerKey, signerPem, SOAP, soapOptions, streamOf, idAttributes } from "../support/helpers.ts";

const key = { publicKey: signerPem };
const INVOICE = { localName: "invoice", namespaceUri: "urn:i" };
const transforms = [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N];

const sign = (xml: string, options: Partial<SignOptions> = {}) =>
    signXml(xml, { privateKey: signerKey, references: [{ target: "document", transforms }], idAttributes, ...options });

const verify = (xml: string, options: Partial<VerifyOptions> = {}) => verifyXml(xml, { key, idAttributes, ...options });

/** Signs only this element. */
const only = (target: ReferenceOptions["target"]): ReferenceOptions => ({ target, transforms: [EXCLUSIVE_C14N] });

const notSigned = (message: RegExp) => ({ code: "NOT_SIGNED", message });

describe("path and uri of a reference", () => {
    test("names the signed element however the signature refers to it", async () => {
        for (const [target, uri] of [
            ["document", ""],
            ["root", "#a"]
        ] as const) {
            const signed = sign('<invoice xmlns="urn:i" Id="a"><total/></invoice>', { references: [{ target, transforms }] });
            for (const result of [
                verify(signed),
                await verifyXmlStream(streamOf(signed), { key, idAttributes }),
                await web.verifyXml(signed, { key, idAttributes })
            ]) {
                assert.ok(result.valid);
                assert.deepEqual(result.references[0].path, [INVOICE]);
                assert.equal(result.references[0].uri, uri);
            }
        }
    });

    test("doesn't name an element whose name isn't signed", () => {
        const xml = '<r><receipt Id="a">PGEvPg==</receipt></r>';
        const rename = (signed: string) => signed.replace("<receipt", '<invoice xmlns="urn:i"').replace("</receipt>", "</invoice>");
        const result = verify(rename(sign(xml, { references: [{ target: { id: "a" }, transforms: [TRANSFORM.BASE64, EXCLUSIVE_C14N] }] })));
        assert.ok(result.valid);
        assert.deepEqual(result.references[0].path, []);
        assert.equal(result.references[0].getSignedContent().toString(), "<a></a>");
        assert.throws(() => requireSigned(result, [INVOICE]), notSigned(/not 0\. The signature covers: the decoded text of "#a"$/));
        const canonical = verify(rename(sign(xml, { references: [only({ id: "a" })] })));
        assert.throws(() => requireSigned(canonical, [INVOICE]), { code: "DIGEST_MISMATCH" });
    });
});

describe("algorithms of a valid signature", () => {
    test("says which algorithms a valid signature has", async () => {
        const signatureAlgorithm = SIGNATURE.RSA_SHA384;
        const digestAlgorithms = [DIGEST.SHA256, DIGEST.SHA512];
        const references = digestAlgorithms.map((digestAlgorithm): ReferenceOptions => ({ target: "document", transforms, digestAlgorithm }));
        const signed = sign("<r/>", { signatureAlgorithm, references });
        for (const result of await resultsOf(signed, { key })) {
            assert.ok(result.valid);
            assert.equal(result.signatureAlgorithm, signatureAlgorithm);
            assert.deepEqual(
                result.references.map(({ digestAlgorithm }) => digestAlgorithm),
                digestAlgorithms
            );
        }
    });
});

describe("requireSigned", () => {
    test("gives what has to be signed, whatever else is", async () => {
        const xml = '<invoice xmlns="urn:i"><total>42</total></invoice>';
        const signed = sign(xml);
        const [invoice] = requireSigned(verify(signed), [INVOICE]);
        assert.equal(invoice.getSignedContent().toString(), xml);
        const [fromPool] = requireSigned(await pool.verifyXml(signed, { key, idAttributes }), [INVOICE]);
        assert.equal((await fromPool.getSignedContent()).toString(), xml);
        const [streamed] = requireSigned(await verifyXmlStream(streamOf(signed), { key, idAttributes }), [INVOICE]);
        assert.equal(await readAll(streamed.getSignedContent()), xml);
        const [fromWeb] = web.requireSigned(await web.verifyXml(signed, { key, idAttributes }), [INVOICE]);
        assert.equal(new TextDecoder().decode(await fromWeb.getSignedContent()), xml);

        const [withoutNamespace] = requireSigned(verify(sign("<r/>")), [{ localName: "r", namespaceUri: null }]);
        assert.equal(withoutNamespace.getSignedContent().toString(), "<r></r>");

        // in the order that was asked for
        const TIMESTAMP = { localName: "Timestamp", namespaceUri: NAMESPACES.wsu };
        const BODY = { localName: "Body", namespaceUri: "http://schemas.xmlsoap.org/soap/envelope/" };
        const message = verify(signXml(SOAP, soapOptions));
        const [timestamp, body] = requireSigned(message, [TIMESTAMP, BODY]);
        assert.match(timestamp.getSignedContent().toString(), /^<wsu:Timestamp /);
        assert.match(body.getSignedContent().toString(), /^<soapenv:Body /);
        assert.equal(requireSigned(message, [BODY]).length, 1);
    });

    test("throws unless that is signed", () => {
        const twice = '<r><i:invoice xmlns:i="urn:i" Id="a"/><j:invoice xmlns:j="urn:i" Id="b"/></r>';
        for (const [signed, message] of [
            [
                sign('<receipt xmlns="urn:i"/>'),
                /^One reference has to sign an element \{urn:i\}invoice, not 0\. The signature covers: \{urn:i\}receipt$/
            ],
            [sign('<invoice xmlns="urn:other"/>'), /covers: \{urn:other\}invoice$/],
            // it is in what is signed, and it is there without being signed
            [sign('<r><invoice xmlns="urn:i"/></r>'), /covers: r$/],
            [sign('<r><invoice xmlns="urn:i"/><a/></r>', { references: [only({ localName: "a", namespaceUri: null })] }), /covers: a$/],
            [sign(twice, { references: [only({ id: "a" }), only({ id: "b" })] }), /an element \{urn:i\}invoice, not 2/],
            // both sign the same element, but the result only has names
            [
                sign('<invoice xmlns="urn:i"/>', { references: (["document", "root"] as const).map(target => ({ target, transforms })) }),
                /not 2\. The signature covers: \{urn:i\}invoice, \{urn:i\}invoice$/
            ]
        ] as const) {
            assert.throws(() => requireSigned(verify(signed), [INVOICE]), notSigned(message));
        }
        const changed = verify(sign('<invoice xmlns="urn:i"><a/></invoice>').replace("<a/>", ""));
        assert.throws(() => requireSigned(changed, [INVOICE]), { code: "DIGEST_MISMATCH" });
    });

    test("only gives elements of the document", () => {
        const xml = `<r>${signatureWith({ uri: "r", signed: "1" })}</r>`;
        const result = verifyXml(xml, { key: hmacKey, externalContent: new Map([["r", Buffer.from("1")]]) });
        assert.throws(
            () => requireSigned(result, [{ localName: "r", namespaceUri: null }]),
            notSigned(/The signature covers: "r" outside of the document$/)
        );
    });

    test("only accepts that something is left out if it is told so", () => {
        const xpath = {
            algorithm: TRANSFORM.XPATH,
            xpath: "not(ancestor-or-self::ds:Signature) and not(ancestor-or-self::note)",
            namespaces: { ds: NAMESPACES.ds }
        };
        const xml = '<invoice xmlns="urn:i"><note xmlns=""/></invoice>';
        const signed = sign(xml, { references: [{ target: "document", transforms: [xpath, EXCLUSIVE_C14N] }] });
        const result = verify(signed.replace('<note xmlns=""/>', '<note xmlns="">changed</note>'), { allowXPath: true });
        assert.throws(
            () => requireSigned(result, [INVOICE]),
            notSigned(/^The signature of \{urn:i\}invoice leaves out note, which isn't in mayOmit$/)
        );
        const omitting = (namespaceUri: string | null) => [{ ...INVOICE, mayOmit: [{ localName: "note", namespaceUri }] }];
        assert.throws(() => requireSigned(result, omitting("urn:i")), notSigned(/leaves out note/));
        const [invoice] = requireSigned(result, omitting(null));
        assert.equal(invoice.getSignedContent().toString(), '<invoice xmlns="urn:i"></invoice>');
    });

    test("says what is wrong with its arguments", () => {
        const result = verify(sign('<invoice xmlns="urn:i"/>'));
        const mayOmit = { localName: "note", namespaceUri: null };
        for (const [elements, message] of [
            ...[undefined, [], INVOICE].map(
                elements => [elements, /^requireSigned needs an array of .* namespaceUri is null for no namespace$/] as const
            ),
            [[INVOICE, null], /^elements\[1\] has to be an object with localName, namespaceUri, mayOmit$/],
            [[{ namespaceUri: null }], /^The option elements\[0\]\.localName is missing$/],
            [[{ localName: "invoice" }], /^elements\[0\]\.namespaceUri has to be the URI of a namespace, or null for none$/],
            // what somebody in another namespace signed isn't what is required
            [[{ ...INVOICE, namespaceUri: ANY_NAMESPACE }], /^elements\[0\]\.namespaceUri has to be the URI of a namespace, or null for none$/],
            [
                [{ ...INVOICE, mayOmit: [{ localName: "note", namespaceUri: ANY_NAMESPACE }] }],
                /^elements\[0\]\.mayOmit\[0\]\.namespaceUri has to be /
            ],
            [[{ ...INVOICE, localName: 1 }], /^elements\[0\]\.localName has to be a string$/],
            [[{ ...INVOICE, mayOmit }], /^elements\[0\]\.mayOmit has to be an array$/],
            [
                [{ ...INVOICE, mayOmit: [{ localName: "note" }] }],
                /^elements\[0\]\.mayOmit\[0\]\.namespaceUri has to be the URI of a namespace, or null for none$/
            ],
            // without an error, nobody would know why nothing may be left out
            [[{ ...INVOICE, mayOmmit: [mayOmit] }], /^Unknown option elements\[0\]\.mayOmmit: there are only localName, namespaceUri, mayOmit$/],
            [[{ ...INVOICE, mayOmit: [{ ...mayOmit, prefix: "n" }] }], /^Unknown option elements\[0\]\.mayOmit\[0\]\.prefix: there are only /]
        ] as [never, RegExp][]) {
            for (const require of [requireSigned, web.requireSigned]) {
                assert.throws(() => require(result, elements), { name: "TypeError", message });
            }
        }
        const promise = Promise.resolve(result) as never;
        assert.throws(() => requireSigned(promise, [INVOICE]), {
            name: "TypeError",
            message: /^requireSigned needs the result .* not a promise of it$/
        });
        // undefined is the same as not there
        assert.equal(requireSigned(result, [{ ...INVOICE, mayOmit: undefined } as ExpectedElement]).length, 1);
    });
});
