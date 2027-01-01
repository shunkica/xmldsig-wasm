// XML 1.0: documents with a DTD, and what a DTD can do to a signature.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { CANONICALIZATION, NAMESPACES, signXml, verifyXml, verifyXmlStream } from "../../src/index.ts";
import type { SignOptions } from "../../src/index.ts";
import { PIECE_SIZE } from "../../src/xml-parser.ts";
import { assertInvalid, withReference } from "../support/documents.ts";
import {
    canonicalForms,
    canonicalize,
    enveloped,
    EXCLUSIVE_C14N,
    outcome,
    replace,
    rootReferences,
    signerKey,
    signStream,
    streamOf,
    trusted,
    verify,
    withoutSignature
} from "../support/helpers.ts";

const signOptions: SignOptions = { ...enveloped, allowDtd: true };
const verifyOptions = { ...trusted, allowDtd: true };

const canonicalizeWithDtd = (xml: string) => canonicalize(xml, CANONICALIZATION.C14N, [], { allowDtd: true });

describe("document type declaration (section 2.8)", () => {
    test("rejects documents with a DTD", async () => {
        const dtd = '<!DOCTYPE r [<!ENTITY e "x">]>';
        const inBrowser = { privateKey: signerKey, references: rootReferences };
        for (const prolog of [dtd, `\n${dtd}`, `<?xml version="1.0"?>\n${dtd}`, `<!-- <r> --> <?pi <r>?>\n<!---->${dtd}`, `\ufeff${dtd}`]) {
            assertInvalid(`${prolog}<r/>`, /with a DTD are not accepted, unless allowDtd is set/);
            assert.throws(() => signXml(`${prolog}<r Id="1"/>`, enveloped), /with a DTD are not accepted, unless allowDtd is set/);
            await assert.rejects(web.signXml(`${prolog}<r/>`, inBrowser), /with a DTD are not accepted, unless allowDtd is set/);
        }
        assert.ok(verifyXml(`<!-- ${dtd} --><?pi ${dtd}?>${signXml('<r Id="1"/>', enveloped)}`, trusted).valid);
    });

    test("signs and verifies documents with a DTD if that is allowed", () => {
        for (const { xml: document, forms } of canonicalForms.filter(({ allowDtd }) => allowDtd)) {
            const around = `<?xml version="1.0"?>\n<!-- 1 -->\n<?pi 2?>\n${document.replace("><r", ">\n<!-- 3 -->\n<r")}\n<!-- 4 -->`;
            assert.equal(canonicalizeWithDtd(around), `<?pi 2?>\n${forms.C14N.document}`);
            for (const xml of [document, around]) {
                const signed = signXml(xml, signOptions);
                const unsigned = withoutSignature(signed).replace(/ Id="_[^"]*"/, "");
                assert.equal(unsigned, xml.replace("<r/>", "<r></r>").replace('<r e="i"/>', '<r e="i"></r>'));
                assert.deepEqual(outcome(verifyXml(signed, verifyOptions)), ["r"], xml);
            }
        }
    });

    test("notices a change to a DTD that changes what is signed", () => {
        const signed = signXml('<!DOCTYPE r [<!ENTITY e "x"><!ATTLIST a d CDATA "1">]><r><a/>&e;</r>', signOptions);
        assert.deepEqual(outcome(verifyXml(signed, verifyOptions)), ["r"]);
        for (const [search, replacement] of [
            ['"1">]', '"2">]'],
            ["d CDATA", "e CDATA"],
            ['e "x"', 'e "y"']
        ]) {
            assertInvalid(replace(signed, search, replacement), /was changed/, verifyOptions);
        }
        assert.deepEqual(outcome(verifyXml(replace(signed, 'e "x"', "e '&#120;'"), verifyOptions)), ["r"]);
    });

    test("rejects a malformed DTD", () => {
        for (const [xml, message] of [
            ["<!DOCTYPE", /^Space required after 'DOCTYPE'$/],
            ["<!DOCTYPE r [", /^Content error in the internal subset$/],
            // libxml2 has no message for this
            ['<!DOCTYPE r [<!ENTITY e "', /./],
            ["<!DOCTYPE r [<!--", /^Comment not terminated$/],
            ["<!DOCTYPE r [<!ENTITY e 'x'>]<r/>", /^DOCTYPE improperly terminated$/],
            ["<!DOCTYPE r [<!ENTITY e 'x'>]><r>&f;</r>", /^Entity 'f' not defined$/]
        ] as const) {
            assert.throws(() => signXml(xml, signOptions), { name: "XmlParseError", message }, xml);
        }
    });

    test("finds the end of a DTD, whatever its comments and processing instructions say", async () => {
        // libxml2 looks for the end before it reads the DTD, but only if it doesn't have the rest of the document yet
        const options: SignOptions = {
            ...signOptions,
            references: [{ target: { localName: "a", namespaceUri: null }, transforms: [EXCLUSIVE_C14N] }]
        };
        for (const size of [30_000, 70_000]) {
            for (const text of [
                "<?p see [1]> ?>",
                "<?p it's?>",
                '<?p "?>',
                "<?p <!-- ?>",
                "<!-- ]> -->",
                "<!-- it's -->",
                '<!--"-->',
                "<!-- <! -->"
            ]) {
                for (const subset of [`${text}<!--${"x".repeat(size)}-->`, `<!--${"x".repeat(size)}-->${text}`]) {
                    const xml = `<?xml version="1.0"?><!-- ' --><?p "?><!DOCTYPE r [${subset}<!ENTITY e "]>'v"><!ATTLIST a b CDATA ']>"'>]><r><a Id="a">&e;</a></r>`;
                    const signed = signXml(xml, options);
                    assert.equal(signXml(Buffer.from(xml), options), signed, text);
                    assert.equal(await signStream(streamOf(xml, 1000), options), signed, text);
                    assert.deepEqual(outcome(verifyXml(Buffer.from(signed), verifyOptions)), ["r/a"], text);
                    assert.deepEqual(outcome(await verifyXmlStream(streamOf(signed, 1000), verifyOptions)), ["r/a"], text);
                }
            }
        }
        // would wait for the end of the document, or until it has more than 10 MB
        const content = "x".repeat(12_000_000);
        for (const text of ["<?p it's?>", "<!-- it's -->", '<?p "?>', "<?p <!-- ?>"]) {
            assert.ok(signXml(Buffer.from(`<!DOCTYPE r [${text}]><r><a>${content}</a></r>`), options), text);
        }
    });

    test("keeps what comments and processing instructions say in the content, and in entities", () => {
        const xml = `<!DOCTYPE r [<!ENTITY e "<!--it's ]> <--><?p it's ]> <?>"><?p it's ]> <?>]><?p it's ]> <?><r>&e;<!--it's ]> <--><?p it's ]> <?></r>`;
        const [comment, instruction] = ["<!--it's ]> <-->", "<?p it's ]> <?>"];
        const canonical = `${instruction}\n<r>${comment}${instruction}${comment}${instruction}</r>`;
        assert.equal(canonicalize(xml, CANONICALIZATION.C14N_WITH_COMMENTS, [], { allowDtd: true }), canonical);
    });
});

describe("entities (section 4)", () => {
    test("rejects a DTD that isn't all there", () => {
        const external = /external subset, external entities or parameter entities is not supported/;
        for (const dtd of [
            '<!DOCTYPE r SYSTEM "r.dtd">',
            "<!DOCTYPE r\nPUBLIC '-//r' 'r.dtd' []>",
            '<!DOCTYPE r [<!ENTITY x SYSTEM "x.xml">]>',
            "<!DOCTYPE r [<!ENTITY\tx\nPUBLIC '-//x' 'x.xml'\n>]>",
            '<!DOCTYPE r [<!ENTITY % p SYSTEM "p.ent">%p;]>',
            // declares an external entity when it is expanded
            `<!DOCTYPE r [<!ENTITY % p "<!ENTITY x &#83;YSTEM 'x.xml'>">%p;]>`,
            `<!DOCTYPE r [<!-- " --><!ENTITY a '"'><?p '?><!ENTITY x SYSTEM "x.xml"><!-- " -->]>`,
            '<!DOCTYPE r [<!ENTITY a "NDATA g"><!ENTITY x SYSTEM " NDATA g">]>'
        ]) {
            assert.throws(() => signXml(`${dtd}<r/>`, signOptions), external, dtd);
            assertInvalid(`${dtd}<r/>`, external, verifyOptions);
        }
    });

    test("only accepts an unparsed entity with a notation", () => {
        const canonicalizeWith = (notation: string) => canonicalizeWithDtd(`<!DOCTYPE r [<!ENTITY e SYSTEM "x" NDATA ${notation}>]><r/>`);
        assert.equal(canonicalizeWith("n"), "<r></r>");
        assert.throws(() => canonicalizeWith(""), /NDATA needs the name of a notation/);
    });

    test("signs what is in an entity, but puts nothing into one", async () => {
        const dtd = '<!DOCTYPE r [<!ENTITY e "<a><b Id=\'b\'/>&#38;amp;</a>"><!ATTLIST c c CDATA "1">]>\n';
        const xml = `${dtd}<r Id="r">&e;<c/></r>`;
        const optionsFor = (position: "append" | "prepend" | "before" | "after", localName: string, target: string): SignOptions => ({
            ...signOptions,
            references: [{ target: { localName: target, namespaceUri: null }, transforms: [EXCLUSIVE_C14N] }],
            location: { element: { localName, namespaceUri: null }, position }
        });
        // without the new ID, and what depends on it
        const comparable = (text: string) => text.replaceAll(/_[0-9a-f-]{36}/g, "_").replaceAll(/<(DigestValue|SignatureValue)>[^<]*/g, "<$1>");
        const signBoth = async (options: SignOptions) => {
            const signed = signXml(xml, options);
            const streamed = await signStream(streamOf(xml, 1), options);
            assert.equal(comparable(streamed), comparable(signed));
            assert.ok((await verifyXmlStream(streamOf(streamed, 1), verifyOptions)).valid);
            return signed;
        };
        for (const position of ["append", "prepend", "before", "after"] as const) {
            const signed = await signBoth(optionsFor(position, "c", "b"));
            assert.ok(signed.startsWith(`${dtd}<r Id="r">&e;<`));
            assert.deepEqual(outcome(verifyXml(signed, verifyOptions)), ["r/a/b"]);
            const withId = await signBoth(optionsFor(position === "append" || position === "prepend" ? "before" : position, "c", "c"));
            assert.match(withId, /<c Id="_[^"]*"\/>/);
            assert.deepEqual(outcome(verifyXml(withId, verifyOptions)), ["r/c"]);

            for (const impossible of [optionsFor(position, "a", "c"), optionsFor(position, "b", "c"), optionsFor("after", "c", "a")]) {
                assert.throws(() => signXml(xml, impossible), /can be put into an entity/);
                await assert.rejects(signStream(streamOf(xml, 1), impossible), /can be put into an entity/);
            }
        }
    });

    test("normalizes the line breaks in the values of entities and default attributes", () => {
        const canonicalizeWith = (value: string, body: string, declarations = "") =>
            canonicalizeWithDtd(`<!DOCTYPE r [${declarations}<!ENTITY e "${value}">]>${body}`);
        for (const [value, expected] of [
            ["\n", "\n"],
            ["\r", "\n"],
            ["\r\n", "\n"],
            ["\r\r\n\n", "\n\n\n"],
            ["\r&#10;", "\n\n"],
            ["\n\r", "\n\n"]
        ]) {
            // 0, and those that put each of the characters at the end of a piece
            for (const size of [0, ...Array.from({ length: 12 }, (_, i) => PIECE_SIZE - 40 + i)]) {
                const comment = `<!--${"x".repeat(size)}-->`;
                assert.equal(canonicalizeWith(value, "<r>x&e;y</r>", comment), `<r>x${expected}y</r>`);
                assert.equal(canonicalizeWith(value, '<r a="x&e;y"/>', comment), `<r a="x${" ".repeat(expected.length)}y"></r>`);
            }
        }
        const declaration = "<!ATTLIST r b CDATA 'x\r\ny\rz'>\r\n";
        assert.equal(canonicalizeWith("", "<r a='1\r\n2'>\r\n3\r</r>", declaration), '<r a="1 2" b="x y z">\n3\n</r>');
    });
});

describe("attribute declarations (section 3.3)", () => {
    /** With an attribute of the element a. */
    const canonicalizeDeclaring = (attribute: string) => canonicalizeWithDtd(`<!DOCTYPE r [<!ATTLIST a ${attribute}>]><r xmlns:p="urn:p"><a/></r>`);

    test("only accepts qualified names", () => {
        const message = /declares an attribute with a name that is not a qualified name/;
        for (const name of ["a:b:c", ":b", "b:", "a:1", "xmlns:", "xmlns:a:b", "xmlns:1"]) {
            assert.throws(() => canonicalizeDeclaring(`${name} CDATA "urn:x"`), message, name);
        }
        assert.throws(() => canonicalizeWithDtd('<!DOCTYPE r [<!ATTLIST a:b:c d CDATA "">]><r/>'), message);
        assert.equal(canonicalizeDeclaring('p:b CDATA "1"'), '<r xmlns:p="urn:p"><a p:b="1"></a></r>');
    });

    test("doesn't accept a namespace from a DTD that a tag can't declare", () => {
        const { xml } = NAMESPACES;
        const xmlns = "http://www.w3.org/2000/xmlns/";
        for (const attribute of [
            'xmlns:p CDATA ""',
            `xmlns:p CDATA "${xml}"`,
            `xmlns CDATA "${xml}"`,
            `xmlns CDATA "${xmlns}"`,
            'xmlns:xmlns CDATA "urn:x"',
            'xmlns:xml CDATA "urn:x"'
        ]) {
            const error = { name: "XmlParseError", message: "The DTD declares a namespace that is not allowed" };
            assert.throws(() => canonicalizeDeclaring(attribute), error, attribute);
        }
        for (const [attribute, expected] of [
            ['xmlns:p CDATA "urn:q"', '<a xmlns:p="urn:q"></a>'],
            ['xmlns:č CDATA "urn:x"', '<a xmlns:č="urn:x"></a>'],
            ['xmlns CDATA ""', "<a></a>"],
            [`xmlns:xml CDATA "${xml}"`, "<a></a>"],
            ["xmlns:xml CDATA #IMPLIED", "<a></a>"]
        ]) {
            assert.equal(canonicalizeDeclaring(attribute), `<r xmlns:p="urn:p">${expected}</r>`);
        }
    });

    test("only accepts xml:id as an ID in a DTD", () => {
        const xml = (type: string) => `<!DOCTYPE r [<!ATTLIST r xml:id ${type} #IMPLIED>]><r xml:id="a"/>`;
        assert.match(signXml(xml("ID"), signOptions), /<Signature /);
        for (const type of ["CDATA", "NMTOKEN", "(a|b)", "NOTATION (a)"]) {
            assert.throws(() => signXml(xml(type), signOptions), /xml:id has to be declared as an ID/, type);
        }
    });

    test("notices an ID that a DTD adds", () => {
        const signed = signXml('<r><a Id="a">1</a><b/></r>', { ...enveloped, ...withReference({ id: "a" }) });
        const dtd = '<!DOCTYPE r [<!ATTLIST b Id CDATA "a">]>';
        assert.match(verify(dtd + signed, trusted.key, { allowDtd: true }) as string, /more than one element with the signed ID "a"/);
    });
});

describe("default attributes in the new signature", () => {
    const options: SignOptions = {
        ...signOptions,
        references: [
            { ...enveloped.references[0], type: " a  b" },
            { target: { id: "o" }, transforms: [EXCLUSIVE_C14N] }
        ],
        objects: [{ id: "o", xml: "<approval> <by/> </approval>" }]
    };
    /** Signs a document with these declarations, also as a stream. */
    const signBoth = (declarations: string, changes: Partial<SignOptions> = {}) => {
        const xml = `<!DOCTYPE r [${declarations}]><r Id="r"/>`;
        const all = { ...options, ...changes };
        return [async () => signXml(xml, all), () => signStream(streamOf(xml, 10), all)];
    };

    test("rejects a DTD that changes the new signature", async () => {
        for (const name of ["Signature", "SignedInfo", "Reference", "DigestValue", "SignatureValue", "KeyInfo", "Object", "approval"]) {
            for (const attribute of ['xml:lang CDATA "en"', 'a CDATA "1"', 'ID CDATA "r"', 'xmlns:p CDATA "urn:p"']) {
                for (const sign of signBoth(`<!ATTLIST ${name} ${attribute}>`)) {
                    await assert.rejects(sign, new RegExp(`DTD of the document changes the attributes of ${name} in the signature`));
                }
            }
        }
        for (const [declaration, changes] of [
            ['SignedInfo xmlns CDATA "urn:other"', {}],
            ["Reference Type NMTOKENS #IMPLIED", {}],
            // whatever canonicalizes SignedInfo
            ['Signature xml:lang CDATA "en"', { signedInfo: { canonicalizationAlgorithm: CANONICALIZATION.C14N } }],
            ['ds:SignedInfo a CDATA "1"', { prefix: "ds" }],
            ['ds:Reference xmlns:ds CDATA "urn:other"', { prefix: "ds" }]
        ] as const) {
            for (const sign of signBoth(`<!ATTLIST ${declaration}>`, changes)) {
                await assert.rejects(sign, /changes the attributes of/, declaration);
            }
        }
    });

    test("accepts a DTD that doesn't change the new signature", async () => {
        for (const [declarations, changes] of [
            ['<!ATTLIST SignedInfo xml:lang CDATA "en"><!ATTLIST Object a CDATA "1">', { prefix: "ds" }],
            [`<!ATTLIST Signature xmlns CDATA #FIXED "${NAMESPACES.ds}" Id ID #IMPLIED><!ATTLIST Reference URI CDATA "">`, {}],
            ["<!ELEMENT Signature (SignedInfo)><!ELEMENT approval (by)><!ATTLIST approval by CDATA #IMPLIED>", {}],
            ['<!ATTLIST r xml:lang CDATA "en" xmlns:p CDATA "urn:p"><!ATTLIST context q:a CDATA "1">', {}]
        ] as const) {
            for (const sign of signBoth(declarations, { signedInfo: { canonicalizationAlgorithm: CANONICALIZATION.C14N }, ...changes })) {
                assert.deepEqual(outcome(verifyXml(await sign(), verifyOptions)), ["r", "r/Signature/Object"], declarations);
            }
        }
    });
});
