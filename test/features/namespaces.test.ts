// The namespace of elements and ID attributes that options name: one, none, or ANY_NAMESPACE.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { ANY_NAMESPACE, CANONICALIZATION, canonicalizeXml, listSignatures, NAMESPACES, signXml, verifyXml } from "../../src/index.ts";
import type { AnyNamespace, ElementSelector, IdAttribute, SignOptions } from "../../src/index.ts";
import { refusesToSign, signBoth, withReference } from "../support/documents.ts";
import { pool, signEverywhere, verifyEverywhere } from "../support/everywhere.ts";
import { enveloped, EXCLUSIVE_C14N, signerCertificate, signerKey, signerPem, trusted, verify, withoutSignature, wsuId } from "../support/helpers.ts";

const anyId = { localName: "Id", namespaceUri: ANY_NAMESPACE };

const key = { publicKey: signerCertificate };

// "*" is relative, but a namespace URI like any other for the parser
const XML = '<r xmlns:p="urn:p" xmlns:s="*"><a n="none"/><p:a n="p"/><s:a n="*"/><b xmlns="urn:b"/></r>';

const b = { localName: "b", namespaceUri: "urn:b" };

describe("the option namespaceUri", () => {
    const message = (name: string) => `${name}.namespaceUri has to be the URI of a namespace, null for none, or ANY_NAMESPACE`;
    const { transforms } = enveloped.references[0];

    test("can't be left out, or be something that could be meant as any namespace", async () => {
        for (const wrong of [
            {},
            ...[undefined, "", 0, true, [], {}, { any: false }, { any: "true" }, { any: true, uri: "urn:a" }, Symbol("any")].map(namespaceUri => ({
                namespaceUri
            }))
        ]) {
            const name = { localName: "a", ...wrong } as Exclude<IdAttribute, string>;
            for (const [options, place] of [
                [{ references: [{ target: name, transforms }] }, "references[0].target"],
                [{ location: { element: name, position: "append" } }, "location.element"],
                [{ idAttributes: ["Id", name] }, "idAttributes[1]"]
            ] as [Partial<SignOptions>, string][]) {
                const error = { name: "TypeError", message: message(place) };
                await refusesToSign(XML, { ...enveloped, ...options }, error);
                await assert.rejects(web.signXml(XML, { privateKey: signerKey, ...options } as web.SignOptions), error, place);
                if (typeof name.namespaceUri !== "symbol") {
                    await assert.rejects(pool.signXml(XML, { ...enveloped, ...options }), error, place);
                }
            }
            for (const canonicalize of [canonicalizeXml, web.canonicalizeXml]) {
                const error = { name: "TypeError", message: message("element") };
                await assert.rejects(async () => canonicalize(XML, { algorithm: EXCLUSIVE_C14N, element: name }), error);
            }
            const error = { name: "TypeError", message: message("idAttributes[0]") };
            assert.throws(() => verifyXml(XML, { key, idAttributes: [name] }), error);
            assert.throws(() => canonicalizeXml(XML, { algorithm: EXCLUSIVE_C14N, element: { id: "a" }, idAttributes: [name] }), error);
            await assert.rejects(web.verifyXml(XML, { key: { publicKey: signerPem }, idAttributes: [name] }), error);
        }
    });

    test("is only for a name, not for an ID", async () => {
        const element = { id: "a", namespaceUri: "urn:p" } as ElementSelector;
        const error = (place: string) => ({ name: "TypeError", message: `${place}.namespaceUri is only for a localName` });
        await refusesToSign(XML, { ...enveloped, ...withReference(element) }, error("references[0].target"));
        assert.throws(() => canonicalizeXml(XML, { algorithm: EXCLUSIVE_C14N, element }), error("element"));
    });

    test("selects an element in that namespace, without one, or in any", async () => {
        for (const [namespaceUri, name] of [
            [null, "none"],
            ["urn:p", "p"],
            ["*", "\\*"]
        ] as const) {
            const location = { element: { localName: "a", namespaceUri }, position: "append" } as const;
            for (const signed of await signBoth(XML, { ...enveloped, ...withReference(b), location })) {
                assert.match(signed, new RegExp(`n="${name}"><Signature `));
                assert.deepEqual(verify(signed, trusted.key), ["r/b"]);
            }
        }
        // also a copy, which is what a worker gets
        for (const namespaceUri of ["urn:b", ANY_NAMESPACE, { any: true }, structuredClone(ANY_NAMESPACE)] as const) {
            const element = { localName: "b", namespaceUri };
            const options: SignOptions = { ...enveloped, ...withReference(element), location: { element, position: "after" } };
            for (const signed of await signEverywhere(XML, options)) {
                assert.match(signed, /<b xmlns="urn:b" Id="[^"]+"\/><Signature /);
                assert.deepEqual(verify(signed, trusted.key), ["r/b"]);
            }
            for (const canonicalize of [canonicalizeXml, web.canonicalizeXml]) {
                const content = await canonicalize(XML, { algorithm: EXCLUSIVE_C14N, element });
                assert.equal(Buffer.from(content).toString(), '<b xmlns="urn:b"></b>');
            }
        }
    });

    test("never takes one of several elements", async () => {
        const element = { localName: "a", namespaceUri: ANY_NAMESPACE };
        await refusesToSign(XML, { ...enveloped, ...withReference(element) }, /more than one: an element a in any namespace$/);
        await refusesToSign(
            XML,
            { ...enveloped, ...withReference(b), location: { element, position: "append" } },
            /^XmlSignatureError: The location of the signature is ambiguous, there is more than one: an element a in any namespace$/
        );
        assert.throws(
            () => canonicalizeXml(XML, { algorithm: EXCLUSIVE_C14N, element }),
            /exactly once, not 3 times: an element a in any namespace$/
        );
    });

    test("is a constant that can't be changed, and the same in both entries", () => {
        assert.equal(web.ANY_NAMESPACE, ANY_NAMESPACE);
        assert.ok(Object.isFrozen(ANY_NAMESPACE));
        const any: AnyNamespace = ANY_NAMESPACE;
        assert.deepEqual(any, { any: true });
    });
});

describe("ID attributes in any namespace", () => {
    const { wsu } = NAMESPACES;
    const options: SignOptions = { privateKey: signerKey, keyInfo: { certificates: [signerCertificate] }, idAttributes: [anyId] };

    test("find the ID of an element", async () => {
        for (const id of ['Id="x"', `wsu:Id="x" xmlns:wsu="${wsu}"`, 'p:Id="x" xmlns:p="urn:p"']) {
            const xml = `<r><a ${id}/><b ID="x" id="x"/></r>`;
            for (const target of [{ id: "x" }, { localName: "a", namespaceUri: null }]) {
                for (const signed of await signBoth(xml, { ...options, ...withReference(target) })) {
                    assert.equal(withoutSignature(signed), xml);
                    const verified = await verifyEverywhere(signed, { key: { publicKey: signerPem }, idAttributes: [anyId] });
                    assert.deepEqual(
                        verified,
                        verify(signed, key, { idAttributes: [anyId] }) && [{ uri: "#x", names: ["r", "a"], content: canonicalA(xml) }]
                    );
                    assert.deepEqual(listSignatures(signed).length, 1);
                }
            }
            assert.equal(
                canonicalA(xml),
                canonicalizeXml(xml, { algorithm: EXCLUSIVE_C14N, element: { id: "x" }, idAttributes: [anyId] }).toString()
            );
        }
    });

    const canonicalA = (xml: string) =>
        canonicalizeXml(xml, { algorithm: CANONICALIZATION.EXCLUSIVE_C14N, element: { localName: "a", namespaceUri: null } }).toString();

    test("notice an ID that isn't unique, whatever the namespace", async () => {
        const signed = signXml('<r><a Id="x"/><b/></r>', { ...options, ...withReference({ id: "x" }) });
        const added = signed.replace("<b/>", '<b xmlns:p="urn:p" p:Id="x"/>');
        assert.match(
            (await verifyEverywhere(added, { key: { publicKey: signerPem }, idAttributes: [anyId] })) as string,
            /more than one element with/
        );
        // it isn't an ID otherwise
        assert.deepEqual(verify(added, key, { idAttributes: ["Id"] }), ["r/a"]);
    });

    test("aren't added, because that needs to be known", async () => {
        const xml = "<r><a/></r>";
        const byName = withReference({ localName: "a", namespaceUri: null });
        const message =
            "A Reference to the element a needs its ID. ANY_NAMESPACE doesn't say which one to add, so give idAttributes another one as well";
        await refusesToSign(xml, { ...options, ...byName }, { name: "XmlSignatureError", message });
        for (const [idAttribute, added] of [
            ["ID", /<a ID="_[^"]+"\/>/],
            [wsuId, /<a xmlns:wsu="[^"]+" wsu:Id="_[^"]+"\/>/]
        ] as const) {
            const idAttributes = [anyId, idAttribute];
            for (const signed of await signBoth(xml, { ...options, ...byName, idAttributes })) {
                assert.match(signed, added);
                assert.deepEqual(verify(signed, key, { idAttributes }), ["r/a"]);
            }
        }
    });

    test("don't decide between several IDs of an element", async () => {
        const byName = withReference({ localName: "a", namespaceUri: null });
        const twoIds = '<r><a xmlns:p="urn:p" Id="x" p:Id="y"/></r>';
        const message = 'The element a has more than one ID, "x" and "y". Set idAttributes to the one to refer to it by';
        await refusesToSign(twoIds, { ...options, ...byName }, { name: "XmlSignatureError", message });
        for (const signed of [
            ...(await signBoth(twoIds, { ...options, ...withReference({ id: "y" }) })),
            ...(await signBoth(twoIds, { ...options, ...byName, idAttributes: [{ localName: "Id", namespaceUri: "urn:p" }, anyId] }))
        ]) {
            assert.match(signed, / URI="#y"/);
            assert.deepEqual(verify(signed, key, { idAttributes: [anyId] }), ["r/a"]);
        }
        // the same ID twice is no question
        for (const signed of await signBoth(twoIds.replace('"y"', '"x"'), { ...options, ...byName })) {
            assert.match(signed, / URI="#x"/);
        }
    });
});
