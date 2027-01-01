// signXml(): what it signs by default, what it inserts and where, and what it refuses to sign.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import {
    ANY_NAMESPACE,
    CANONICALIZATION,
    NAMESPACES,
    Signer,
    signXml,
    signXmlStream,
    verifyXml,
    XmlParseError,
    XmlSignatureError
} from "../../src/index.ts";
import { PIECE_SIZE } from "../../src/xml-parser.ts";
import type { ReferenceOptions, SignOptions, TransformUri } from "../../src/index.ts";
import { refusesToSign, signBoth, withReference } from "../support/documents.ts";
import {
    enveloped,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    signerCertificate,
    signerKey,
    signStream,
    streamOf,
    trusted,
    verify,
    withoutSignature,
    idAttributes
} from "../support/helpers.ts";

const XML = `<r xmlns="urn:r" Id="1"><a>x</a><b/></r>`;

const key = { publicKey: signerCertificate };

describe("defaults", () => {
    const xml = '<r Id="r"><a Id="a" xmlns:x="urn:x"><x:b/></a></r>';
    const options = { privateKey: signerKey, id: "s", idAttributes };
    const signed = (target: ReferenceOptions["target"], transforms?: TransformUri[]) =>
        signXml(xml, { ...options, references: [{ target, transforms }] });

    test("signs the whole document in the usual way by default", async () => {
        const expected = signed("document", [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N]);
        assert.match(expected, /^<r Id="r"><a Id="a" xmlns:x="urn:x"><x:b\/><\/a><Signature /);
        assert.equal(signXml(xml, options), expected);
        assert.equal(await signStream(streamOf(xml), options), expected);
        assert.equal(await web.signXml(xml, options), expected);
        const signer = new Signer({ privateKey: signerKey });
        assert.equal(signer.signXml(xml, { id: "s" }), expected);
        assert.deepEqual(verify(signer.signXml(xml), key), ["(document)"]);
    });

    test("only removes the signature by default from what always contains it", () => {
        assert.equal(signed("document"), signed("document", [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N]));
        assert.equal(signed("root"), signed("root", [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N]));
        assert.equal(signed({ id: "a" }), signed({ id: "a" }, [EXCLUSIVE_C14N]));
        // it would be needed here, but nothing is signed in another way than the options say
        assert.throws(() => signed({ id: "r" }), { name: "XmlSignatureError", message: /needs the enveloped-signature transform/ });
    });

    test("takes options that are a constant", () => {
        const constant = {
            privateKey: signerKey,
            references: [{ target: { id: "a" }, transforms: [EXCLUSIVE_C14N], inclusiveNamespaces: ["x"] }],
            idAttributes
        } as const;
        assert.deepEqual(verify(signXml(xml, constant), key), ["r/a"]);
    });
});

describe("location", () => {
    test("puts the signature into the document, which stays as it is", async () => {
        const at = (element: "a" | "root", position: "append" | "prepend" | "before" | "after") =>
            ({ element: element === "root" ? element : { localName: element, namespaceUri: ANY_NAMESPACE }, position }) as const;
        const wide = "<p:a xmlns:p='urn:😀' b='>'>š€😀</p:a >";
        const long = "š".repeat(50_000);
        for (const [xml, location, expected] of [
            // an element with content, and characters of several bytes or UTF-16 code units
            [`<r Id='1'>${wide}</r >\r`, at("a", "append"), "<r Id='1'><p:a xmlns:p='urn:😀' b='>'>š€😀S</p:a ></r >\r"],
            [`<r Id='1'>${wide}</r >\r`, at("a", "prepend"), "<r Id='1'><p:a xmlns:p='urn:😀' b='>'>Sš€😀</p:a ></r >\r"],
            [`<r Id='1'>${wide}</r >\r`, at("a", "before"), `<r Id='1'>S${wide}</r >\r`],
            [`<r Id='1'>${wide}</r >\r`, at("a", "after"), `<r Id='1'>${wide}S</r >\r`],
            // an empty-element tag
            ["<r Id='1'>\r\n<a\n/>&#65;</r>", at("a", "append"), "<r Id='1'>\r\n<a\n>S</a>&#65;</r>"],
            ["<r Id='1'>\r\n<a\n/>&#65;</r>", at("a", "prepend"), "<r Id='1'>\r\n<a\n>S</a>&#65;</r>"],
            ["<r Id='1'>\r\n<a\n/>&#65;</r>", at("a", "before"), "<r Id='1'>\r\nS<a\n/>&#65;</r>"],
            ["<r Id='1'>\r\n<a\n/>&#65;</r>", at("a", "after"), "<r Id='1'>\r\n<a\n/>S&#65;</r>"],
            ["<r Id='1'><p:a xmlns:p='urn:😀' b='/>'/></r>", at("a", "append"), "<r Id='1'><p:a xmlns:p='urn:😀' b='/>'>S</p:a></r>"],
            // the document element
            ["<!--<r>--><r Id = '1' ><![CDATA[]]></r>", at("root", "append"), "<!--<r>--><r Id = '1' ><![CDATA[]]>S</r>"],
            ["<r a='&#10;'/>", at("root", "append"), "<r a='&#10;' Id=\"_\">S</r>"],
            ["<r a='&#10;' />\n", at("root", "prepend"), "<r a='&#10;'  Id=\"_\">S</r>\n"],
            // without the byte order mark
            [
                `\u{feff}<?xml version='1.0' encoding="utf-8"?><r Id='1'>${long}</r>`,
                at("root", "append"),
                `<?xml version='1.0' encoding="utf-8"?><r Id='1'>${long}S</r>`
            ]
        ] as const) {
            const options: SignOptions = { ...enveloped, location };
            const results: string[] = [signXml(xml, options), signXml(new TextEncoder().encode(xml), options)];
            for (const size of xml.length < 1000 ? [1, 2, 3, 1000] : [1001, 65_536]) {
                results.push(await signStream(streamOf(xml, size), options));
            }
            for (const signed of results) {
                assert.equal(signed.replace(/<Signature .*<\/Signature>/s, "S").replace(/_[0-9a-f-]{36}/, "_"), expected);
                assert.deepEqual(verify(signed, trusted.key), ["r"]);
            }
        }
    });

    test("puts a signature into a document whose DTD has line breaks of Windows", async () => {
        const xml = '<?xml version="1.0"?>\r\n<!DOCTYPE r [\r\n<!ENTITY e "1\r\n2\r\n">\r\n]>\r\n<r\r\n a="&e;"><b/>&e;</r>\r\n';
        for (const position of ["append", "prepend"] as const) {
            const options: SignOptions = {
                ...enveloped,
                allowDtd: true,
                references: [{ target: "document", transforms: [ENVELOPED_SIGNATURE] }],
                location: { element: "root", position }
            };
            for (const signed of await signBoth(xml, options, 7)) {
                assert.equal(withoutSignature(signed), xml);
                assert.deepEqual(verify(signed, trusted.key, { allowDtd: true }), ["(document)"]);
            }
        }
    });

    test("refuses a location outside of the document element, or that isn't there", () => {
        const place =
            (localName: string, position: "append" | "before" | "after", namespaceUri: string | null = "urn:r") =>
            () =>
                signXml(XML, { ...enveloped, location: { element: { localName, namespaceUri }, position } });
        assert.throws(place("r", "before"), /outside the document element/);
        assert.throws(place("r", "after"), /outside the document element/);
        assert.throws(place("c", "append"), /doesn't contain the location of the signature: an element \{urn:r\}c$/);
        assert.throws(place("r", "append", null), /doesn't contain the location of the signature: an element r without a namespace$/);
        assert.throws(place("r", "append", "urn:x"), /doesn't contain the location of the signature: an element \{urn:x\}r$/);
    });

    test("refuses a location that isn't unique, also in any namespace", async () => {
        const options = { privateKey: signerKey, id: "s", idAttributes: ["Id"] };
        const xml = '<r xmlns:p="urn:p"><a p:Id="x"/><a Id="x"/><b Id="y"/><b Id="y"/><c/><p:c/></r>';
        const at = (element: NonNullable<SignOptions["location"]>["element"]): SignOptions => ({
            ...options,
            location: { element, position: "append" }
        });
        for (const signed of await signBoth(xml, at({ localName: "c", namespaceUri: "urn:p" }))) {
            assert.match(signed, /<c\/><p:c><Signature .*<\/Signature><\/p:c><\/r>$/);
        }
        for (const signed of await signBoth(xml, at({ localName: "c", namespaceUri: null }))) {
            assert.match(signed, /<c><Signature .*<\/Signature><\/c><p:c\/><\/r>$/);
        }
        for (const signed of await signBoth(xml, at({ id: "x" }))) {
            assert.match(signed, /<a p:Id="x"\/><a Id="x"><Signature .*<\/Signature><\/a><b Id="y"\/>/);
        }
        for (const [element, description] of [
            [{ id: "y" }, 'an element with the ID "y"'],
            [{ localName: "b", namespaceUri: null }, "an element b without a namespace"],
            [{ localName: "c", namespaceUri: ANY_NAMESPACE }, "an element c in any namespace"]
        ] as const) {
            const message = `The location of the signature is ambiguous, there is more than one: ${description}`;
            await refusesToSign(xml, at(element), { name: "XmlSignatureError", message });
        }
    });

    test("puts the signature into a string, wherever that is divided", () => {
        const tricky = "😀š&amp;\r\n<![CDATA[😀]]š]]>&#13;<a b='š'/>";
        for (let offset = 0; offset <= Buffer.byteLength(tricky) + 1; offset++) {
            const start = '<r Id="1">'.padEnd(PIECE_SIZE - offset, "x") + tricky;
            const signed = signXml(`${start}</r>`, enveloped);
            assert.ok(signed.startsWith(`${start}<Signature `), `${offset} characters in the first piece`);
            assert.ok(verifyXml(signed, trusted).valid);
            // which are divided elsewhere
            assert.ok(verifyXml(Buffer.from(signed), trusted).valid);
        }
    });
});

describe("KeyInfo and Object", () => {
    test("signs its own KeyInfo", () => {
        const signed = signXml(XML, {
            ...enveloped,
            references: [...enveloped.references, { target: { id: "KI" }, transforms: [CANONICALIZATION.C14N] }],
            keyInfo: { id: "KI", certificates: [signerCertificate] }
        });
        assert.deepEqual(verify(signed, trusted.key), ["r", "r/Signature/KeyInfo"]);
    });

    test("puts attributes on Object elements, and signs them by ID", () => {
        const signed = signXml(XML, {
            ...enveloped,
            references: [{ target: { id: "O-1" }, transforms: [EXCLUSIVE_C14N] }],
            objects: [
                { xml: "eA==", id: "O-1", mimeType: "text/plain", encoding: `${NAMESPACES.ds}base64` },
                { xml: "<x/>", mimeType: "a&b", encoding: "" },
                { xml: "" },
                "<y/>"
            ]
        });
        assert.ok(
            signed.includes(
                `<Object Id="O-1" MimeType="text/plain" Encoding="${NAMESPACES.ds}base64">eA==</Object><Object MimeType="a&amp;b" Encoding=""><x/></Object><Object/><Object><y/></Object></Signature>`
            ),
            signed
        );
        assert.deepEqual(verify(signed, trusted.key), ["r/Signature/Object"]);
        assert.match(String(verify(signed.replace("eA==", "eQ=="), trusted.key)), /was changed/);
        assert.match(String(verify(signed.replace("text/plain", "text/html"), trusted.key)), /was changed/);
    });

    test("doesn't write an empty KeyInfo, which the schema doesn't allow", () => {
        for (const keyInfo of [{}, { id: "KI" }, { certificates: [] }, { xml: "" }]) {
            assert.throws(() => signXml("<r/>", { ...enveloped, keyInfo }), /can't be empty/);
        }
    });

    test("only puts XML into the signature that is well-formed on its own", async () => {
        const xml = '<r xmlns:q="urn:q"><a>1</a></r>';
        const base = { privateKey: signerKey, ...withReference({ localName: "a", namespaceUri: null }), idAttributes };
        const outOf = (name: string) => `</${name}></Signature><evil/><Signature xmlns="urn:x"><${name}>`;
        for (const [options, name] of [
            [{ objects: [outOf("Object")] }, "objects[0]"],
            [{ objects: ["<o/>", { xml: outOf("Object"), id: "o" }] }, "objects[1]"],
            [{ keyInfo: { xml: `<k/>${outOf("KeyInfo")}` } }, "keyInfo.xml"],
            [{ objects: ["</Object><Object>"] }, "objects[0]"],
            [{ objects: ["<open>"] }, "objects[0]"],
            // together they would be well-formed
            [{ objects: ["<open>", "</open>"] }, "objects[0]"],
            [{ objects: ["<!--", "-->"] }, "objects[0]"],
            [{ objects: ["<o/><![CDATA[", "]]>"] }, "objects[0]"],
            [{ keyInfo: { xml: "<k/><!--" }, objects: ["--></KeyInfo>"] }, "keyInfo.xml"],
            // what can only be in a document
            [{ objects: ["<!DOCTYPE o><o/>"] }, "objects[0]"],
            [{ objects: ["<?xml version='1.0'?><o/>"] }, "objects[0]"],
            [{ objects: ["&entity;"] }, "objects[0]"],
            [{ objects: ["<ds:o/>"] }, "objects[0]"],
            // the name of the element that it is parsed in
            [{ objects: ["</fragment><fragment>"] }, "objects[0]"],
            [{ objects: ["</fragment><!--"] }, "objects[0]"]
        ] as [Partial<SignOptions>, string][]) {
            const message = (error: Error) =>
                error instanceof XmlSignatureError &&
                error.cause instanceof XmlParseError &&
                error.message.startsWith(`${name} has to be well-formed on its own: `);
            assert.throws(() => signXml(xml, { ...base, ...options }), message, name);
            await assert.rejects(signXmlStream(streamOf(xml), { ...base, ...options }).next(), message, name);
            await assert.rejects(web.signXml(xml, { ...base, ...options } as web.SignOptions), message, name);
        }
        const content = "text &amp; &#x161;<!-- </Object> --><![CDATA[</Object>]]><?p </Object>?><q:o xmlns='urn:o'/><ds:o/><o/>";
        const signed = signXml(xml, { ...base, prefix: "ds", keyInfo: { xml: content }, objects: [content, ""] });
        assert.ok(signed.endsWith(`<ds:KeyInfo>${content}</ds:KeyInfo><ds:Object>${content}</ds:Object><ds:Object/></ds:Signature></r>`));
        assert.deepEqual(verify(signed, key), ["r/a"]);
    });
});

describe("refusals", () => {
    test("refuses to make a signature that is ambiguous or can't be valid", () => {
        for (const [xml, options, message] of [
            [XML, withReference("root"), /needs the enveloped-signature transform: the document element/],
            [XML, withReference("document"), /needs the enveloped-signature transform: the document/],
            [XML, withReference({ id: "2" }), /doesn't contain what is to be signed: an element with the ID "2"/],
            ["<r><a/><a/></r>", withReference({ localName: "a", namespaceUri: null }), /ambiguous, there is more than one: an element a/],
            [XML, withReference({ localName: "X509Data", namespaceUri: NAMESPACES.ds }), /X509Data in the signature has no ID/],
            [XML, { signatureAlgorithm: "urn:unknown" as never }, /Unsupported signature algorithm: urn:unknown/]
        ] as [string, Partial<SignOptions>, RegExp][]) {
            assert.throws(() => signXml(xml, { ...enveloped, ...options }), { name: "XmlSignatureError", message });
        }
    });
});
