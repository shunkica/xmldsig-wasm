// XML 1.0 and Namespaces in XML 1.0: which documents are accepted, and what they say. Sections are those of XML 1.0; DTDs are in dtd.test.ts.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import {
    CANONICALIZATION,
    canonicalizeXml,
    listSignatures,
    NAMESPACES,
    signXml,
    verifyXml,
    verifyXmlStream,
    XmlParseError
} from "../../src/index.ts";
import { signatureWith, verifyHmac } from "../support/by-hand.ts";
import { withReference } from "../support/documents.ts";
import { readXml } from "../support/events.ts";
import {
    canonicalize,
    enveloped,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    outcome,
    publicPem,
    replace,
    streamOf,
    trusted,
    verify
} from "../support/helpers.ts";

const { C14N } = CANONICALIZATION;

describe("well-formed documents (section 2.1)", () => {
    test("says what is wrong with a document, and where", () => {
        const cases: [xml: string, message: RegExp, line: number, column: number][] = [
            ["", /^Document is empty$/, 1, 1],
            ["not XML", /^Start tag expected, '<' not found$/, 1, 1],
            ["<a>\n  <b></a>", /^Opening and ending tag mismatch: b line 2 and a$/, 2, 10],
            ['<a b="" b=""/>', /^Attribute b redefined$/, 1, 13],
            ["<a>\u0001</a>", /^PCDATA invalid Char value 1$/, 1, 4],
            // ends strings in C
            ["<a>\0</a>", /^Invalid character: Char 0x0 out of allowed range$/, 1, 4],
            ["<a/><b/>", /^Extra content at the end of the document$/, 1, 5],
            ["<n:a/>", /^Namespace prefix n on a is not defined$/, 1, 5],
            ['<?xml version="1.1"?><a/>', /^Only XML 1\.0 is supported$/, 1, 22],
            [`${"<a>\n".repeat(256)}<b/>`, /^Elements are nested more than 256 levels deep$/, 257, 3]
        ];
        for (const [xml, message, line, column] of cases) {
            const check = (error: unknown) => {
                assert(error instanceof XmlParseError);
                assert.match(error.message, message);
                assert.deepEqual([error.line, error.column], [line, column], xml);
                return true;
            };
            assert.throws(() => readXml(xml), check);
            // doesn't throw it
            const result = verifyXml(xml, trusted);
            assert.ok(!result.valid && check(result.error));
        }
    });

    test("reports a malformed document as an XmlParseError in browsers too", async () => {
        const result = await web.verifyXml("<r>", { key: { publicKey: publicPem } });
        assert.ok(!result.valid && result.error instanceof web.XmlParseError);
    });

    test("notices what follows the document element, also after a namespace name that isn't a URI", async () => {
        const signed = signXml("<r/>", { ...enveloped, references: [{ target: "document", transforms: [ENVELOPED_SIGNATURE] }] });
        // isn't signed, so anyone can add it
        const changed = replace(signed, "</Signature>", '<Object><x xmlns="a b"/></Object></Signature>');
        assert.ok(verifyXml(changed, trusted).valid);
        for (const content of ["<b/>", "text", "<b", "<", "&amp;", "</r>", "\0", "<![CDATA[]]>", "<!DOCTYPE r>"]) {
            for (const xml of [signed + content, changed + content]) {
                for (const result of [verifyXml(xml, trusted), await verifyXmlStream(streamOf(xml, 7), trusted)]) {
                    assert.ok(!result.valid && result.error instanceof XmlParseError, content);
                }
                assert.throws(() => listSignatures(xml), XmlParseError, content);
            }
            assert.throws(() => canonicalizeXml(`<a xmlns="urn:račun"/>${content}`, { algorithm: EXCLUSIVE_C14N }), XmlParseError, content);
        }
        // only that isn't part of what is signed
        assert.ok(verifyXml(`${changed}\n<!-- c -->`, trusted).valid);
        assert.match(verify(`${changed}<?p?>`, trusted.key) as string, /was changed/);
    });
});

describe("version (section 2.8)", () => {
    test("only accepts XML 1.0, with or without a DTD", () => {
        for (const dtd of ["", "<!DOCTYPE a>"]) {
            const read = (version: string) => readXml(`<?xml version="${version}"?>${dtd}<a/>`, {}, { allowDtd: dtd !== "" });
            read("1.0");
            for (const version of ["1.1", "1.2", "1.00", "2.0"]) {
                assert.throws(() => read(version), /^XmlParseError: (Only XML 1\.0 is supported|Unsupported version '2\.0')$/, version);
            }
        }
    });
});

describe("encodings of bytes (section 4.3.3)", () => {
    const little = (text: string) => Buffer.from(`\ufeff${text}`, "utf16le");
    const big = (text: string) => little(text).swap16();

    test("rejects bytes that say they are in another encoding than UTF-8", async () => {
        const signed = signXml('<?xml version="1.0" encoding="UTF-8"?><r>č</r>', enveloped);
        for (const encoding of ["us-ascii", "ISO-8859-1", "windows-1250"]) {
            const xml = signed.replace("UTF-8", encoding);
            assert.match(outcome(verifyXml(Buffer.from(xml), trusted)) as string, new RegExp(`must be UTF-8 .*not ${encoding}`));
            assert.match(outcome(await verifyXmlStream(streamOf(xml), trusted)) as string, new RegExp(`must be UTF-8, not ${encoding}`));
            // means nothing for a string
            assert.deepEqual(outcome(verifyXml(xml, trusted)), ["r"]);
        }
        for (const encoding of ["UTF-8", "utf-8", "utf8"]) {
            assert.deepEqual(outcome(verifyXml(Buffer.from(signed.replace("UTF-8", encoding)), trusted)), ["r"]);
        }
    });

    test("rejects bytes in another encoding that don't say so", async () => {
        const xml = "<r>č</r>";
        for (const [bytes, message] of [
            [Buffer.from("<r>\xe9</r>", "latin1"), /Invalid bytes in character encoding/],
            // without a byte order mark
            [Buffer.from(xml, "utf16le"), /Char 0x0 out of allowed range/]
        ] as const) {
            assert.match(outcome(verifyXml(bytes, trusted)) as string, message);
        }
        assert.match(outcome(await verifyXmlStream(streamOf(little(xml)), trusted)) as string, /must be UTF-8, not utf-16le/);
    });

    test("reads UTF-16", () => {
        const xml = '<?xml version="1.0" encoding="UTF-16"?>\n<r Id="a">žćčđš 😀</r>';
        const signed = signXml(xml, enveloped);
        for (const encode of [little, big]) {
            assert.equal(signXml(encode(xml), enveloped), signed);
            assert.deepEqual(outcome(verifyXml(encode(signed), trusted)), ["r"]);
            assert.deepEqual(outcome(verifyXml(encode(replace(signed, /<\?xml.*\?>\n/, "")), trusted)), ["r"]);
            assert.match(outcome(verifyXml(encode(replace(signed, "žćčđš", "zccds")), trusted)) as string, /was changed/);
            // half of a surrogate pair, and half of a code unit
            assert.throws(() => signXml(encode("<r>\ud800</r>"), enveloped), /not valid UTF-16/);
            assert.throws(() => signXml(encode(xml).subarray(0, -1), enveloped), /not valid UTF-16/);
        }
    });

    test("rejects bytes whose XML declaration has another encoding than their byte order mark", () => {
        const xml = '<?xml version="1.0" encoding="UTF-16"?><r Id="a"/>';
        const signed = signXml(xml, enveloped);
        for (const [encode, own, other] of [
            [little, "UTF-16LE", "UTF-16BE"],
            [big, "UTF-16BE", "UTF-16LE"]
        ] as const) {
            const signDeclaring = (encoding: string) => signXml(encode(xml.replace("UTF-16", encoding)), enveloped);
            assert.equal(signDeclaring(own), signed.replace("UTF-16", own));
            assert.throws(() => signDeclaring(other), new RegExp(`are ${own}, but it says that they are ${other}`));
            const changed = encode(signed.replace("UTF-16", "UTF-8"));
            assert.match(outcome(verifyXml(changed, trusted)) as string, /are UTF-16, but it says that they are UTF-8/);
        }
        assert.match(outcome(verifyXml(Buffer.from(signed), trusted)) as string, /must be UTF-8 or UTF-16 with a byte order mark, not UTF-16/);
    });

    test("accepts only one byte order mark", async () => {
        const signed = signXml("<r>č</r>", enveloped);
        const once = `\ufeff${signed}`;
        const twice = `\ufeff${once}`;
        for (const encode of [(xml: string) => xml, (xml: string) => Buffer.from(xml), (xml: string) => Buffer.from(xml, "utf16le")]) {
            assert.deepEqual(outcome(verifyXml(encode(once), trusted)), ["r"]);
            assert.match(outcome(verifyXml(encode(twice), trusted)) as string, /more than one byte order mark/);
            assert.throws(() => signXml(encode("\ufeff\ufeff<r/>"), enveloped), /more than one byte order mark/);
        }
        for (const size of [1, 2, 3, 4, 5, 6, 7, 1000]) {
            assert.deepEqual(outcome(await verifyXmlStream(streamOf(once, size), trusted)), ["r"]);
            assert.match(outcome(await verifyXmlStream(streamOf(twice, size), trusted)) as string, /more than one byte order mark/);
        }
    });

    test("only reads the part of a buffer that it is given", () => {
        const signed = signXml('<r><a Id="a">1</a><b/></r>', { ...enveloped, ...withReference({ id: "a" }) });
        const bytes = Buffer.from(`junk${signed}junk`);
        assert.deepEqual(outcome(verifyXml(new Uint8Array(bytes.buffer, bytes.byteOffset + 4, bytes.length - 8), trusted)), ["r/a"]);
    });
});

describe("strings (section 2.2)", () => {
    test("rejects half of a surrogate pair in a string", () => {
        const message = /can't have half of a surrogate pair/;
        const error = { name: "XmlSignatureError", message };
        const signed = signXml("<r>\u{fffd}</r>", enveloped);
        for (const half of ["\u{d83d}", "\u{de00}", "\u{d83d}\u{d83d}\u{de00}", "\u{de00}\u{d83d}"]) {
            assert.throws(() => signXml(`<r>${half}</r>`, enveloped), error);
            // would become the character that is signed
            assert.match(outcome(verifyXml(replace(signed, "\u{fffd}", half), trusted)) as string, message);
        }
        const half = "\u{d83d}";
        for (const xml of [`<r a="${half}"/>`, `<!--${half}--><r/>`, `<r>${"x".repeat(100_000)}${half}</r>`]) {
            assert.throws(() => signXml(xml, enveloped), error);
            assert.match(outcome(verifyXml(xml, trusted)) as string, message);
        }
        const [reference] = enveloped.references;
        for (const options of [
            { objects: [`<a>${half}</a>`] },
            { objects: [{ xml: "", mimeType: half }] },
            { keyInfo: { xml: `<a b="${half}"/>` } },
            { signedInfo: { inclusiveNamespaces: [half] } },
            { references: [{ ...reference, type: half }] }
        ]) {
            assert.throws(() => signXml("<r/>", { ...enveloped, ...options }), error);
        }
    });
});

describe("attribute values (section 3.3.3)", () => {
    // The table in https://www.w3.org/TR/xml/#AVNormalize; "a" is NMTOKENS and "b" is CDATA.
    test("normalizes attribute values as the XML recommendation shows", () => {
        const dtd = '<!DOCTYPE r [<!ENTITY d "&#xD;"><!ENTITY a "&#xA;"><!ENTITY da "&#xD;&#xA;"><!ATTLIST e a NMTOKENS #IMPLIED b CDATA #IMPLIED>]>';
        for (const [value, asTokens, asText] of [
            ["\n\nxyz", "xyz", "  xyz"],
            ["&d;&d;A&a;&#x20;&a;B&da;", "A B", "  A   B  "],
            ["&#xd;&#xd;A&#xa;&#xa;B&#xd;&#xa;", "&#xD;&#xD;A&#xA;&#xA;B&#xD;&#xA;", "&#xD;&#xD;A&#xA;&#xA;B&#xD;&#xA;"]
        ]) {
            const xml = `${dtd}<r><e a="${value}" b="${value}"/></r>`;
            const canonical = `<e a="${asTokens}" b="${asText}"></e>`;
            assert.equal(canonicalize(xml, C14N, [], { allowDtd: true }), `<r>${canonical}</r>`, value);
            assert.equal(canonicalize(xml, C14N, [], { allowDtd: true, element: { localName: "e", namespaceUri: null } }), canonical, value);
        }
    });
});

describe("namespaces (Namespaces in XML 1.0)", () => {
    test("accepts namespace names that aren't URIs, but no other namespace errors", () => {
        for (const uri of ["urn:račun", "http://localhost/a b", "http://localhost/{a}", "urn:a&lt;b", "urn:x%zz", "urn:' is not a valid URI"]) {
            const element = `<a xmlns="${uri}" Id="a"></a>`;
            assert.deepEqual(
                verifyHmac(`<r>${element}${signatureWith({ uri: "#a", transforms: [EXCLUSIVE_C14N], signed: element })}</r>`),
                ["r/a"],
                uri
            );

            const signed = signXml(`<r xmlns:p="${uri}"><p:a/><b/></r>`, enveloped);
            assert.deepEqual(verify(signed, trusted.key), ["r"], uri);
            assert.match(verify(replace(signed, "<p:a", "<p:b"), trusted.key) as string, /was changed/, uri);
            for (const [search, replacement, message] of [
                ["<p:a", "<q:a", /Namespace prefix q on a is not defined/],
                ["<b/>", '<b q:x="1"/>', /Namespace prefix q for x on b is not defined/],
                ["<b/>", '<b xmlns:p=""/>', /Empty XML namespace is not allowed/],
                ["<b/>", '<b xmlns:xml="urn:x"/>', /xml namespace prefix mapped to wrong URI/],
                ["<b/>", `<b xmlns:p="${NAMESPACES.xml}"/>`, /xml namespace URI mapped to wrong prefix/],
                ["<b/>", '<b xmlns:c="u:1" xmlns:d="u:1" c:x="1" d:x="1"/>', /Namespaced Attribute x in 'u:1' redefined/],
                ["<b/>", "<b>", /tag mismatch/],
                ["</r>", "", /Premature end of data/]
            ] as const) {
                assert.match(verify(replace(signed, search, replacement), trusted.key) as string, message, uri);
            }
        }
    });

    test("notices errors after any number of namespace names that aren't URIs", () => {
        // libxml2 stops reporting errors of namespaces after 100
        const declarations = Array.from({ length: 150 }, (_, i) => `xmlns:p${i}="urn:č ${i}"`).join(" ");
        let count = 0;
        readXml(`<r ${declarations}><p1:a/></r>`, { startElement: ({ declarations }) => (count += declarations.length) });
        assert.equal(count, 150);
        assert.throws(() => readXml(`<r ${declarations}><undeclared:a/></r>`), /prefix undeclared on a is not defined/);
    });
});
