// The IDs of what is signed: idAttributes, IDs that are added, and IDs that aren't unique. And those of the signature itself.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { ANY_NAMESPACE, CANONICALIZATION, canonicalizeXml, NAMESPACES, Signer, signXml, TRANSFORM, verifyXml } from "../../src/index.ts";
import type { ReferenceOptions, SignOptions } from "../../src/index.ts";
import { refusesToSign, signBoth, withReference } from "../support/documents.ts";
import { verifyEverywhere } from "../support/everywhere.ts";
import {
    enveloped,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    outcome,
    replace,
    secret,
    signerCertificate,
    signerKey,
    signerPem,
    trusted,
    verify,
    withoutSignature,
    wsuId
} from "../support/helpers.ts";

type IdAttributes = NonNullable<SignOptions["idAttributes"]>;

const F2 = "http://www.porezna-uprava.gov.hr/fin/2024/types/eFiskalizacija";
const efisId = { localName: "id", namespaceUri: F2, prefix: "efis" };

describe("adding IDs", () => {
    test("adds the ID attribute that is configured where one is missing", async () => {
        const signing = (idAttributes: IdAttributes): SignOptions => ({
            ...enveloped,
            ...withReference({ localName: "a", namespaceUri: null }),
            idAttributes
        });
        for (const [xml, idAttributes, expected] of [
            ["<r><a/></r>", ["Id", "ID"], /<a Id="(.*?)"\/>/],
            ["<r><a/></r>", [{ localName: "ref", namespaceUri: null }], /<a ref="(.*?)"\/>/],
            ["<r><a/></r>", [{ localName: "id", namespaceUri: NAMESPACES.xml }], /<a xml:id="(.*?)"\/>/],
            ["<r><a/></r>", [wsuId], new RegExp(`<a xmlns:wsu="${NAMESPACES.wsu}" wsu:Id="(.*?)"/>`)],
            [`<r xmlns:wsu="${NAMESPACES.wsu}"><a/></r>`, [wsuId], /<a wsu:Id="(.*?)"\/>/],
            ['<r><a ID="x"/></r>', ["Id", "ID"], /<a ID="(x)"\/>/],
            // not the same in another namespace, whatever comes first
            ['<r xmlns:p="urn:p"><a p:Id="y" Id="x"/></r>', ["Id"], /<a p:Id="y" Id="(x)"\/>/],
            ['<r xmlns:p="urn:p"><a p:Id="y"/></r>', ["Id"], /<a p:Id="y" Id="(_.*?)"\/>/],
            [`<r xmlns:wsu="${NAMESPACES.wsu}"><a Id="y" wsu:Id="x"/></r>`, [wsuId], /<a Id="y" wsu:Id="(x)"\/>/]
        ] as [string, IdAttributes, RegExp][]) {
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
                    references: ["a", "b"].map(localName => ({
                        target: { localName, namespaceUri: null },
                        transforms: [transform],
                        inclusiveNamespaces: ["wsu"]
                    }))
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
            [
                { localName: "Id", namespaceUri: "", prefix: "p" },
                /^TypeError: idAttributes\[1\]\.namespaceUri has to be the URI of a namespace, null /
            ],
            [{ localName: "Id" }, /^TypeError: idAttributes\[1\]\.namespaceUri has to be the URI of a namespace, null for none, or ANY_NAMESPACE$/],
            [{ localName: "Id", namespaceUri: null, prefix: "p" }, /Id can only have a prefix for the URI of a namespace/],
            [{ localName: "Id", namespaceUri: ANY_NAMESPACE, prefix: "p" }, /Id can only have a prefix for the URI of a namespace/],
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
    const byName = withReference({ localName: "a", namespaceUri: null });

    test("only signs an element whose ID nothing else has", async () => {
        for (const [xml, options] of [
            ['<r Id="x"><b Id="x"/></r>', {}],
            [`<r Id="x"><b><c wsu:Id="x" xmlns:wsu="${NAMESPACES.wsu}"/></b></r>`, {}],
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
            ['<r><b Id="x"/></r>', { ...byName, objects: ['<a xmlns="" Id="x"/>'] }],
            ['<r><a/><b Id="x"/></r>', { ...withReference({ localName: "c", namespaceUri: null }), objects: ['<c xmlns="" Id="x"/>'] }],
            ["<r/>", { ...withReference({ localName: "a", namespaceUri: "urn:b" }), objects: ['<b xmlns="urn:b" Id="x"/><a xmlns="urn:b" Id="x"/>'] }]
        ] as [string, Partial<SignOptions>][]) {
            const message = { name: "XmlSignatureError", message: /has an ID that is not unique, "x"/ };
            await refusesToSign(xml, { ...enveloped, ...options }, message);
        }
        for (const [xml, options, path] of [
            ['<r><a Id="x" ID="x"/><b Id="y"/><b Id="y"/></r>', { ...byName, idAttributes: ["Id", "ID"] }, "r/a"],
            ['<r><b Id="y"/><b Id="y"/><a/></r>', byName, "r/a"],
            ['<r Id="x"><b Id="X"/></r>', {}, "r"],
            ['<r Id="x"><b id="x" p:Id="x" xmlns:p="urn:p"/></r>', {}, "r"]
        ] as [string, Partial<SignOptions>, string][]) {
            for (const signed of await signBoth(xml, { ...enveloped, ...options })) {
                assert.deepEqual(verify(signed, trusted.key, options.idAttributes && { idAttributes: options.idAttributes }), [path], xml);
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
            ['<r ID="a b"><a Id="a%20b"/></r>', { ...encoded, idAttributes: ["Id", "ID"] }, notUnique],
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

describe("without idAttributes", () => {
    const key = { publicKey: signerPem };
    const document = '<r><a Id="x"/><b/></r>';
    const hint = /\. Set idAttributes to the attribute that holds the IDs of the document, such as \["Id"\]$/;

    test("signs and verifies a whole document", async () => {
        for (const signed of await signBoth(document, { privateKey: signerKey })) {
            assert.ok(signed.startsWith('<r><a Id="x"/><b/><Signature '));
            assert.deepEqual(outcome(verifyXml(signed, { key })), ["(document)"]);
        }
    });

    test("says what is missing to sign an element, also one that has an Id", async () => {
        for (const idAttributes of [undefined, []]) {
            const base: SignOptions = { privateKey: signerKey, idAttributes };
            for (const [options, message] of [
                [{ references: [{ target: "root" }] }, "A Reference to the element r needs its ID"],
                [withReference({ localName: "a", namespaceUri: null }), "A Reference to the element a needs its ID"],
                [withReference({ id: "x" }), `The document doesn't contain what is to be signed: an element with the ID "x"`],
                [
                    { ...withReference({ localName: "k", namespaceUri: null }), keyInfo: { xml: '<k xmlns="" Id="k"/>' } },
                    "The element k in the signature has no ID to refer to it by"
                ],
                [
                    { location: { element: { id: "x" }, position: "after" } },
                    `The document doesn't contain the location of the signature: an element with the ID "x"`
                ]
            ] as [Partial<SignOptions>, string][]) {
                await refusesToSign(document, { ...base, ...options }, (error: Error) => {
                    assert.equal(error.name, "XmlSignatureError");
                    assert.ok(error.message.startsWith(`${message}. Set`), error.message);
                    assert.match(error.message, hint);
                    return true;
                });
            }
        }
        // what is searched by its name doesn't need one
        const options = { privateKey: signerKey, idAttributes: ["Id"] };
        await refusesToSign(
            document,
            { ...options, location: { element: { localName: "y", namespaceUri: null }, position: "after" } },
            /signature: an element y without a namespace$/
        );
    });

    test("finds a signature with a reference to an element invalid, and says what is missing", async () => {
        const signed = signXml(document, { ...enveloped, ...withReference({ id: "x" }) });
        assert.deepEqual(await verifyEverywhere(signed, { key }), [{ uri: "#x", names: ["r", "a"], content: '<a Id="x"></a>' }]);
        for (const idAttributes of [undefined, []]) {
            const message = await verifyEverywhere(signed, { key, idAttributes });
            assert.match(message as string, /^The document doesn't contain the signed element "#x"\. Set idAttributes /);
            assert.match(message as string, hint);
        }
        const another =
            /^The document doesn't contain the signed element "#x"\. If the ID is in an attribute that is missing in idAttributes, add it there$/;
        assert.match(verify(signed, key, { idAttributes: ["ID"] }) as string, another);
    });
});

describe("ID attributes that SignedInfo has for something else", () => {
    const b = { localName: "b", namespaceUri: null };
    const xpath = { algorithm: TRANSFORM.XPATH_FILTER, xpath: "//c" };
    const objects = [{ id: "o", xml: "" }];
    const pathFrom = (id: string) => ({ path: [{ id }, b] }) as const;

    for (const [attribute, value, reference] of [
        ["Type", "t", { target: "document", type: "t" }],
        // only known once the Object has been found
        ["URI", "#o", { target: { localName: "Object", namespaceUri: NAMESPACES.ds } }],
        ["Algorithm", EXCLUSIVE_C14N, { target: "document" }],
        ["PrefixList", "p", { target: "document", inclusiveNamespaces: ["p"] }],
        ["Filter", "subtract", { target: "document", transforms: [ENVELOPED_SIGNATURE, xpath, EXCLUSIVE_C14N] }]
    ] as [string, string, ReferenceOptions][]) {
        test(`refuses what ${attribute} would make ambiguous`, async () => {
            const idAttributes = [attribute];
            const idOfB = { target: pathFrom(value) };
            for (const [options, error] of [
                [{ references: [reference, { target: { id: value } }] }, /What is to be signed has an ID that is not unique/],
                [{ references: [reference, { uri: null, target: { id: value } }] }, /What is to be signed is ambiguous, there is more than one/],
                [{ references: [reference, { uri: null, ...idOfB }] }, /A path starts with an ID that is not unique/],
                [{ references: [reference, idOfB] }, /A path starts with an ID that is not unique/],
                [{ references: [reference], location: { element: { id: value }, position: "before" } }, /can't have the ID that its location/],
                [{ references: [reference], location: { element: pathFrom(value), position: "before" } }, /can't have the ID that its location/]
            ] as [Pick<SignOptions, "references" | "location">, RegExp][]) {
                const all: SignOptions = { ...options, secret, objects, idAttributes };
                const documentWith = (id: string) => `<r xmlns:p="urn:p"><a ${attribute}="${id}"><b ${attribute}="b"/></a><c/></r>`;
                await refusesToSign(documentWith(value), all, error, `${error}`);
                // not if it has another value there
                const other = JSON.parse(JSON.stringify(options).replaceAll(`"id":"${value}"`, '"id":"other"')) as typeof options;
                for (const signed of await signBoth(documentWith("other"), { ...all, ...other })) {
                    const references = other.references!.flatMap(({ uri, target }) => (uri === undefined ? [] : [{ uri, target }]));
                    const outcome = await verifyEverywhere(signed, { key: { secret }, idAttributes, references, allowXPath: true });
                    assert.equal(outcome.length, other.references!.length, `${error}: ${JSON.stringify(outcome)}`);
                }
            }
        });
    }
});

describe("IDs of the signature", () => {
    const [root] = enveloped.references;
    const { certificates } = enveloped.keyInfo;
    const key = { publicKey: signerCertificate };
    const { ds, dsig11 } = NAMESPACES;

    test("knows the elements that have one by their schema", () => {
        const find = (element: string) =>
            canonicalizeXml(`<r>${element}</r>`, { algorithm: CANONICALIZATION.EXCLUSIVE_C14N, element: { id: "x" } }).toString();
        for (const [namespaceUri, names] of [
            [ds, "Signature SignedInfo SignatureValue Reference KeyInfo Object Manifest SignatureProperties SignatureProperty"],
            [dsig11, "ECKeyValue DEREncodedKeyValue KeyInfoReference"]
        ]) {
            for (const name of names.split(" ")) {
                assert.equal(find(`<p:${name} xmlns:p="${namespaceUri}" Id="x"/>`), `<p:${name} xmlns:p="${namespaceUri}" Id="x"></p:${name}>`);
            }
        }
        for (const element of [
            `<X509Data xmlns="${ds}" Id="x"/>`,
            `<Object xmlns="${ds}" ID="x"/>`,
            `<Object xmlns="${ds}" id="x"/>`,
            `<p:Object xmlns:p="${ds}" p:Id="x"/>`,
            '<Object Id="x"/>',
            `<Object xmlns="${ds}"><a xmlns="" Id="x"/></Object>`,
            '<SignedProperties xmlns="http://uri.etsi.org/01903/v1.3.2#" Id="x"/>'
        ]) {
            assert.throws(() => find(element), /exactly once, not 0 times/, element);
        }
    });

    test("needs only the attribute of the document beside them", async () => {
        const xml = `<efis:E xmlns:efis="${F2}" efis:id="e"/>`;
        const options: SignOptions = {
            ...enveloped,
            idAttributes: [efisId],
            references: [root, { target: { id: "o" } }, { target: { id: "k" } }],
            keyInfo: { id: "k", certificates },
            objects: [{ xml: "", id: "o" }]
        };
        for (const signed of await signBoth(xml, options)) {
            assert.equal(withoutSignature(signed), `<efis:E xmlns:efis="${F2}" efis:id="e"></efis:E>`);
            assert.deepEqual(verify(signed, key, { idAttributes: [efisId] }), ["E", "E/Signature/Object", "E/Signature/KeyInfo"]);
        }
    });

    test("doesn't know those of other standards in it, such as XAdES, and says so", async () => {
        const hint = '"#?sp"\\. If the ID is in an attribute that is missing in idAttributes, add it there$';
        for (const version of ["v1.1.1", "v1.2.2", "v1.3.2"]) {
            const properties = `<QualifyingProperties xmlns="http://uri.etsi.org/01903/${version}#"><SignedProperties Id="sp"/></QualifyingProperties>`;
            const options = { ...enveloped, references: [root, { target: { id: "sp" } }], objects: [properties] };
            const xml = `<efis:E xmlns:efis="${F2}" efis:id="e"/>`;
            await refusesToSign(xml, { ...options, idAttributes: [efisId] }, new RegExp(`what is to be signed: an element with the ID ${hint}`));
            for (const signed of await signBoth(xml, { ...options, idAttributes: [efisId, "Id"] })) {
                const message = await verifyEverywhere(signed, { key: { publicKey: signerPem }, idAttributes: [efisId] });
                assert.match(message as string, new RegExp(`the signed element ${hint}`));
                const paths = ["E", "E/Signature/Object/QualifyingProperties/SignedProperties"];
                assert.deepEqual(verify(signed, key, { idAttributes: [efisId, "Id"] }), paths);
            }
        }
    });

    test("doesn't take an attribute of the document with the same name for one", async () => {
        const options = { privateKey: signerKey, ...withReference({ id: "p" }), objects: [{ xml: "1", id: "p" }] };
        const xml = '<Report><Record Id="p"/></Report>';
        for (const signed of await signBoth(xml, options)) {
            assert.deepEqual(outcome(verifyXml(signed, { key })), ["Report/Signature/Object"]);
            assert.match(verify(signed, key, { idAttributes: ["Id"] }) as string, /more than one element with the signed ID "p"/);
        }
        await refusesToSign(xml, { ...options, idAttributes: ["Id"] }, /ambiguous, there is more than one: an element with the ID "p"/);
    });

    test("notices one that was given the ID of a signed element, whatever the attributes of the document are", () => {
        const signed = signXml('<r><a ID="p"/></r>', { ...enveloped, ...withReference({ id: "p" }), idAttributes: ["ID"] });
        assert.deepEqual(verify(signed, key, { idAttributes: ["ID"] }), ["r/a"]);
        const added = replace(signed, "</Signature>", '<Object Id="p">1</Object></Signature>');
        assert.match(verify(added, key, { idAttributes: ["ID"] }) as string, /more than one element with the signed ID "p"/);
    });

    test("adds an Id to an element of an earlier signature, and not the attribute of the document", async () => {
        const xml = signXml(`<efis:E xmlns:efis="${F2}"/>`, { privateKey: signerKey });
        for (const idAttributes of [undefined, [efisId]]) {
            const options: SignOptions = {
                privateKey: signerKey,
                ...withReference({ localName: "SignatureValue", namespaceUri: NAMESPACES.ds }),
                idAttributes
            };
            for (const signed of await signBoth(xml, options)) {
                assert.match(signed, /<SignatureValue Id="_[^"]+">/);
                const signature = { index: 1 };
                assert.deepEqual(outcome(verifyXml(signed, { key, idAttributes, signature })), ["E/Signature/SignatureValue"]);
            }
        }
    });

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
