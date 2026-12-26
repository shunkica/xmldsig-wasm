// The IDs of what is signed: idAttributes, IDs that are added, and IDs that aren't unique. And those of the signature itself.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { CANONICALIZATION, NAMESPACES, Signer, signXml } from "../../src/index.ts";
import type { SignOptions } from "../../src/index.ts";
import { refusesToSign, signBoth, withReference } from "../support/documents.ts";
import { enveloped, ENVELOPED_SIGNATURE, signerCertificate, signerKey, trusted, verify } from "../support/helpers.ts";

type IdAttributes = NonNullable<SignOptions["idAttributes"]>;

const wsuId = { localName: "Id", namespaceUri: NAMESPACES.wsu, prefix: "wsu" };

describe("adding IDs", () => {
    test("adds the ID attribute that is configured where one is missing", async () => {
        const signing = (idAttributes?: IdAttributes): SignOptions => ({ ...enveloped, ...withReference({ localName: "a" }), idAttributes });
        for (const [xml, idAttributes, expected] of [
            ["<r><a/></r>", undefined, /<a Id="(.*?)"\/>/],
            ["<r><a/></r>", [{ localName: "ref", namespaceUri: null }], /<a ref="(.*?)"\/>/],
            ["<r><a/></r>", [{ localName: "id", namespaceUri: NAMESPACES.xml }], /<a xml:id="(.*?)"\/>/],
            ["<r><a/></r>", [wsuId], new RegExp(`<a xmlns:wsu="${NAMESPACES.wsu}" wsu:Id="(.*?)"/>`)],
            [`<r xmlns:wsu="${NAMESPACES.wsu}"><a/></r>`, [wsuId], /<a wsu:Id="(.*?)"\/>/],
            [`<r><a ID="x"/></r>`, undefined, /<a ID="(x)"\/>/]
        ] as [string, IdAttributes | undefined, RegExp][]) {
            const options = signing(idAttributes);
            // the stream is read twice: the ID is signed the first time, and inserted the second time
            for (const signed of await signBoth(xml, options)) {
                const id = expected.exec(signed)?.[1];
                assert.ok(id && signed.includes(`<Reference URI="#${id}">`), signed);
                assert.deepEqual(verify(signed, trusted.key, { idAttributes }), ["r/a"]);
            }
        }
        assert.throws(
            () => signXml(`<r xmlns:wsu="urn:other"><a/></r>`, signing([wsuId])),
            /prefix "wsu" of the ID attribute is already bound to urn:other/
        );
        assert.throws(() => signXml("<r><a/></r>", signing([{ ...wsuId, prefix: undefined }])), /needs a prefix/);
    });

    test("needs no ID attributes if no ID has to be added", () => {
        const xml = '<r Id="1"/>';
        const options: SignOptions = { ...enveloped, idAttributes: [] };
        const references: SignOptions["references"] = [{ target: "document", transforms: [ENVELOPED_SIGNATURE] }];
        assert.deepEqual(verify(signXml(xml, { ...options, references }), trusted.key), ["(document)"]);
        assert.throws(
            () => signXml(xml, options),
            /^XmlSignatureError: The element r has no ID to refer to it by, and idAttributes has none to add$/
        );
    });

    test("declares the namespace of an added ID for signed elements in that element", async () => {
        const idAttributes = [wsuId, "Id"];
        for (const transform of Object.values(CANONICALIZATION)) {
            // the last one uses the prefix for something else
            for (const [c, id] of [
                ["", ""],
                ["", ' Id="b"'],
                [' xmlns:wsu="urn:other"', ' Id="b"']
            ]) {
                const options: SignOptions = {
                    privateKey: signerKey,
                    idAttributes,
                    references: ["a", "b"].map(localName => ({ target: { localName }, transforms: [transform], inclusiveNamespaces: ["wsu"] }))
                };
                // the first one already declares another namespace
                const xml = `<r><a xmlns:p="urn:p"><c${c}><b${id}/></c></a></r>`;
                for (const signed of await signBoth(xml, options)) {
                    assert.deepEqual(verify(signed, { publicKey: signerCertificate }, { idAttributes }), ["r/a", "r/a/c/b"], transform);
                }
            }
        }
    });

    test("rejects ID attributes that XML can't have", () => {
        const { wsu, xml } = NAMESPACES;
        for (const [idAttribute, message] of [
            ["wsu:Id", /^TypeError: The ID attribute "wsu:Id" has to be written as \{ localName, namespaceUri, prefix \}$/],
            [{ localName: "wsu:Id", namespaceUri: wsu, prefix: "wsu" }, /"wsu:Id" has to be written as/],
            ["a b", /"a b" can't be the name of an ID attribute/],
            ["", /"" can't be the name of an ID attribute/],
            ["1", /"1" can't be the name of an ID attribute/],
            ["xmlns", /"xmlns" can't be the name of an ID attribute/],
            [{ localName: "xmlns", namespaceUri: null }, /"xmlns" can't be the name of an ID attribute/],
            [{ localName: "Id", namespaceUri: "", prefix: "p" }, /Id needs a namespaceUri, which is null for no namespace/],
            [{ localName: "Id" }, /Id needs a namespaceUri, which is null for no namespace/],
            [{ localName: "Id", namespaceUri: wsu, prefix: "a b" }, /Id can't have the prefix "a b"/],
            [{ localName: "Id", namespaceUri: wsu, prefix: "a:b" }, /Id can't have the prefix "a:b"/],
            [{ localName: "Id", namespaceUri: wsu, prefix: "xmlns" }, /Id can't have the prefix "xmlns"/],
            [{ localName: "Id", namespaceUri: wsu, prefix: "xml" }, /Id can't have the prefix "xml"/],
            [{ localName: "Id", namespaceUri: "http://www.w3.org/2000/xmlns/", prefix: "p" }, /Id can't be added to an element: reuse of the xmlns/],
            [{ localName: "Id", namespaceUri: "urn:\u0001", prefix: "p" }, /Id can't be added to an element: invalid character/],
            [{ localName: "Id", namespaceUri: "urn:\ud83d", prefix: "p" }, /Id can't be added to an element: .*half of a surrogate pair/]
        ] as [IdAttributes[0], RegExp][]) {
            assert.throws(() => new Signer({ privateKey: signerKey, idAttributes: ["Id", idAttribute] }), message);
        }
        // these are unusual, but it can have them
        for (const idAttribute of [
            "ид",
            { localName: "id", namespaceUri: xml, prefix: "xml" },
            { localName: "id", namespaceUri: xml },
            { localName: "Id", namespaceUri: `urn:${'a&"<'.repeat(511)}`, prefix: "p" },
            { localName: "Id", namespaceUri: null, prefix: "" },
            { localName: "Id", namespaceUri: "urn:id", prefix: "xml-id" }
        ]) {
            const idAttributes = [idAttribute];
            assert.deepEqual(verify(signXml("<r/>", { ...enveloped, idAttributes }), trusted.key, { idAttributes }), ["r"]);
        }
    });
});

describe("unique IDs", () => {
    const byName = withReference({ localName: "a" });

    test("only signs an element whose ID nothing else has", async () => {
        for (const [xml, options] of [
            ['<r Id="x"><b Id="x"/></r>', {}],
            ['<r Id="x"><b><c wsu:Id="x" xmlns:wsu="urn:wsu"/></b></r>', {}],
            ['<r Id="x"/>', { id: "x" }],
            ['<r Id="x"/>', { signatureValueId: "x" }],
            ['<r Id="x"/>', { objects: ['<b Id="x"/>'] }],
            ['<r Id="x"/>', { objects: [{ xml: "", id: "x" }] }],
            ['<r Id="x"/>', { keyInfo: { id: "x", certificates: [signerCertificate] } }],
            ['<r Id="x"/>', { references: [{ ...enveloped.references[0], id: "x" }] }],
            // the schema makes the Ids of the signature IDs, whatever the ID attributes are
            ['<r ID="x"/>', { idAttributes: ["ID"], objects: [{ xml: "", id: "x" }] }],
            ['<r ID="x"/>', { idAttributes: ["ID"], objects: ['<SignatureProperties Id="x"/>'] }],
            ['<r ID="x"/>', { idAttributes: ["ID"], keyInfo: { id: "x", certificates: [signerCertificate] } }],
            ['<r><a Id="x"/><b xml:id="x"/></r>', byName],
            ['<r><b Id="x"/><a Id="x"/></r>', byName],
            ['<r Id="x"><a Id="x"/></r>', byName],
            ['<r><b Id="x"/></r>', { ...byName, objects: ['<a Id="x"/>'] }],
            ['<r><a/><b Id="x"/></r>', { ...withReference({ localName: "c" }), objects: ['<c Id="x"/>'] }],
            ["<r/>", { ...byName, objects: ['<b xmlns="urn:b" Id="x"/><a xmlns="urn:b" Id="x"/>'] }]
        ] as [string, Partial<SignOptions>][]) {
            const message = { name: "XmlSignatureError", message: /has an ID that is not unique, "x"/ };
            await refusesToSign(xml, { ...enveloped, ...options }, message);
        }
        for (const [xml, options, path] of [
            ['<r><a Id="x" ID="x"/><b Id="y"/><b Id="y"/></r>', byName, "r/a"],
            ['<r><b Id="y"/><b Id="y"/><a/></r>', byName, "r/a"],
            ['<r Id="x"><b Id="X"/></r>', {}, "r"],
            ['<r Id="x"><b id="x"/></r>', { idAttributes: ["Id"] }, "r"]
        ] as [string, Partial<SignOptions>, string][]) {
            const { idAttributes } = options;
            for (const signed of await signBoth(xml, { ...enveloped, ...options })) {
                assert.deepEqual(verify(signed, trusted.key, { idAttributes }), [path], xml);
            }
        }
    });

    test("notices an element whose ID is the percent-decoded one of a target", async () => {
        const encoded = withReference({ id: "a%20b" });
        const notUnique = /has an ID that is not unique, "a%20b" or "a b"/;
        for (const [xml, options, message] of [
            ['<r><b Id="a b"/><a Id="a%20b"/></r>', encoded, notUnique],
            ['<r><a Id="a%20b"/><b Id="a b"/></r>', encoded, notUnique],
            ['<r><b Id="a b"/><a Id="a%20b"/></r>', byName, notUnique],
            ['<r><a Id="a%20b"/><b Id="a b"/></r>', byName, notUnique],
            ['<r ID="a b"><a Id="a%20b"/></r>', encoded, notUnique],
            ['<r><b Id="a b"/></r>', { ...encoded, objects: ['<a Id="a%20b"/>'] }, notUnique],
            ["<r/>", { ...encoded, objects: ['<b Id="a b"/>', '<a Id="a%20b"/>'] }, notUnique],
            ['<r><b Id="a b"/><a Id="a%20b"/></r>', { references: [...encoded.references!, ...withReference({ id: "a b" }).references!] }, notUnique],
            ['<r><b Id="a b"/></r>', encoded, /doesn't contain what is to be signed: an element with the ID "a%20b"/]
        ] as [string, Partial<SignOptions>, RegExp][]) {
            await refusesToSign(xml, { ...enveloped, ...options }, message);
        }
        for (const xml of ['<r><b Id="a+b"/><a Id="a%20b"/></r>', '<r><b Id="a%2520b"/><a ID="a b" Id="a%20b"/></r>']) {
            for (const signed of await signBoth(xml, { ...enveloped, ...encoded })) {
                assert.deepEqual(verify(signed, trusted.key), ["r/a"], xml);
            }
        }
    });

    test("refuses an ID that a URI can't refer to", async () => {
        for (const [id, options] of [
            ["a%20b()", withReference({ id: "a%20b()" })],
            ...["a(b)", "a)", "a%28", ""].map(id => [id, byName] as const)
        ] as const) {
            const xml = `<r><b Id="a b"/><a Id="${id}"/></r>`;
            const message = { name: "XmlSignatureError", message: `A Reference can't refer to an element by the ID "${id}"` };
            await refusesToSign(xml, { ...enveloped, ...options }, message);
        }
    });
});

describe("IDs of the signature", () => {
    const [root] = enveloped.references;
    const { certificates } = enveloped.keyInfo;

    test("only writes IDs that the schema allows", () => {
        for (const id of ["", "1", "a b", "a:b", "a&b", "-a", "\u00d7"]) {
            for (const [name, options] of [
                ["Signature", { id }],
                ["SignatureValue", { signatureValueId: id }],
                ["KeyInfo", { keyInfo: { id, xml: "<x/>" } }],
                ["Object", { objects: [{ xml: "", id }] }],
                ["Reference", { references: [{ ...root, id }] }]
            ] as [string, Partial<SignOptions>][]) {
                const message = `"${id}" can't be the Id of ${name}: it has to be an XML name without a colon`;
                assert.throws(() => signXml("<r/>", { ...enveloped, ...options }), { name: "XmlSignatureError", message });
            }
        }
        for (const id of ["a", "_1", "šifra-1.2", "\u{10000}"]) {
            assert.ok(signXml("<r/>", { ...enveloped, id }).includes(`<Signature xmlns="${NAMESPACES.ds}" Id="${id}">`));
        }
    });

    test("gives no two elements of a signature the same Id", async () => {
        const properties = `<SignatureProperties Id="x"><SignatureProperty Target="#s">1</SignatureProperty></SignatureProperties>`;
        for (const options of [
            { id: "x", signatureValueId: "x" },
            { id: "x", keyInfo: { id: "x", certificates } },
            { id: "x", objects: [{ xml: "", id: "x" }] },
            { id: "x", objects: [properties] },
            { id: "x", references: [{ ...root, id: "x" }] },
            { keyInfo: { id: "x", certificates }, references: [{ ...root, id: "x" }] },
            { references: [{ ...root, id: "x" }], objects: [{ xml: "", id: "x" }] },
            { references: [root, root].map(reference => ({ ...reference, id: "x" })) },
            { objects: [1, 2].map(xml => ({ xml: String(xml), id: "x" })) },
            { idAttributes: ["ID"], id: "x", keyInfo: { id: "x", certificates } }
        ] as Partial<SignOptions>[]) {
            const message = { name: "XmlSignatureError", message: `Two elements of the signature can't have the same Id, "x"` };
            await refusesToSign("<r/>", { ...enveloped, ...options }, message, JSON.stringify(options));
        }
        const different: Partial<SignOptions> = {
            id: "a",
            keyInfo: { id: "b", certificates },
            references: [{ ...root, id: "c" }],
            // the first one is no element of the signature
            objects: [{ xml: '<y xmlns="urn:y" Id="a"/>', id: "d" }, properties]
        };
        assert.deepEqual(verify(signXml("<r/>", { ...enveloped, ...different }), trusted.key), ["r"]);
    });
});
