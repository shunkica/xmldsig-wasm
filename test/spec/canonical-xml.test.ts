// Canonical XML 1.0 and 1.1, and Exclusive XML Canonicalization 1.0. Sections are those of Canonical XML 1.1, unless it says otherwise.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { joinBaseUris, NormalizedPath } from "../../src/base-uri.ts";
import { Canonicalizer, wholeDocument } from "../../src/c14n.ts";
import { CANONICALIZATION, NAMESPACES, signXml, TRANSFORM, verifyXml } from "../../src/index.ts";
import type { SignOptions, TransformUri } from "../../src/index.ts";
import { getAttribute, parse, readSource } from "../../src/parse.ts";
import type { ElementNode } from "../../src/parse.ts";
import { canonicalForms, canonicalize, elementNames, fixture, numbered, signerCertificate, signerKey } from "../support/helpers.ts";

const { C14N, C14N_11, C14N_11_WITH_COMMENTS, C14N_WITH_COMMENTS, EXCLUSIVE_C14N, EXCLUSIVE_C14N_WITH_COMMENTS } = CANONICALIZATION;

const ALGORITHMS = Object.entries(CANONICALIZATION) as [keyof typeof CANONICALIZATION, string][];

/** Whether the attribute `n` of an element is this. */
const isNumbered = (n: string) => (element: ElementNode) => getAttribute(element, "n") === n;

/** The first element that `isApex` accepts, without the elements in it that `isSkipped` accepts, which canonicalizeXml() has no option for. */
function canonicalizeWithout(
    xml: string,
    algorithm: string,
    isApex: (element: ElementNode) => boolean,
    isSkipped: (element: ElementNode) => boolean,
    inclusiveNamespaces: string[] = []
): string {
    const chunks: Buffer[] = [];
    const canonicalizer = new Canonicalizer(chunk => chunks.push(Buffer.from(chunk)), [{ algorithm, inclusiveNamespaces }]);
    let apex: ElementNode | undefined;
    parse(readSource(xml), {
        filter: { elements: elementNames(xml), subtrees: [], attributes: [] },
        attach: parser => canonicalizer.attach(parser, true),
        startElement(element) {
            if (!apex && isApex(element)) {
                apex = element;
                canonicalizer.beginElement(element);
            } else if (apex && isSkipped(element)) {
                canonicalizer.skipElement();
            }
        }
    });
    return Buffer.concat(chunks).toString();
}

describe("canonical forms", () => {
    test("gives the expected canonical forms, which are canonical already", () => {
        for (const { xml, allowDtd, prefixes, element, skipped, forms } of canonicalForms) {
            for (const [name, algorithm] of ALGORITHMS) {
                const context = `${name} of ${xml}`;
                assert.equal(canonicalize(xml, algorithm, prefixes, { allowDtd }), forms[name].document, context);
                assert.equal(canonicalize(forms[name].document, algorithm, prefixes), forms[name].document, `again: ${context}`);
                if (element !== undefined) {
                    assert.equal(canonicalize(xml, algorithm, prefixes, numbered(element)), forms[name].element, `element ${element}: ${context}`);
                    const without = canonicalizeWithout(xml, algorithm, isNumbered("0"), isNumbered(skipped!), prefixes);
                    assert.equal(without, forms[name].without, `without ${skipped}: ${context}`);
                }
            }
        }
    });

    test("keeps what is canonical already, however long it is", () => {
        const long = "x".repeat(100_000);
        const name = "n".repeat(1000);
        const many = (write: (n: number) => string) => Array.from({ length: 500 }, (_, i) => write(1000 + i));
        const documents: [before: string, attributes: string[], after: string][] = [
            [
                "<r",
                [` xmlns:p="urn:${long.slice(0, 2000)}"`, ` a="${long}&amp;${long}"`],
                `><p:${name}></p:${name}><!--${long}--><?${name} ${long}?>${long}</r>`
            ],
            ["<r", [], `>${"&amp;".repeat(100_000)}</r>`],
            ["<r", [], `>${"<a>".repeat(200)}${"</a>".repeat(200)}</r>`],
            ["<r", many(n => ` a${n}="${n}"`), "></r>"],
            ["<r", many(n => ` xmlns:p${n}="urn:n${n}"`), "></r>"],
            [`<r${many(n => ` xmlns:p${n}="urn:n${n}"`).join("")}><a`, many(n => ` p${n}:a="${n}"`), "></a></r>"]
        ];
        for (const [before, attributes, after] of documents) {
            const canonical = before + attributes.join("") + after;
            for (const xml of [canonical, before + attributes.toReversed().join("") + after]) {
                assert.equal(canonicalize(xml, C14N_WITH_COMMENTS), canonical);
            }
        }
    });

    test("signs exactly the canonical form", () => {
        for (const { xml, allowDtd, prefixes: inclusiveNamespaces, element, forms } of canonicalForms) {
            for (const [name, algorithm] of ALGORITHMS) {
                const references: SignOptions["references"] = (["document", ...(element ? [{ id: element }] : [])] as const).map(target => ({
                    target,
                    transforms: [TRANSFORM.ENVELOPED_SIGNATURE, algorithm as TransformUri],
                    inclusiveNamespaces
                }));
                const signed = signXml(xml, { privateKey: signerKey, references, idAttributes: ["n"], allowDtd });
                const result = verifyXml(signed, { key: { publicKey: signerCertificate }, idAttributes: ["n"], allowDtd });
                assert.ok(result.valid, `${name} of ${xml}`);
                // references leave out comments
                const expected = forms[name.replace("_WITH_COMMENTS", "") as keyof typeof CANONICALIZATION];
                assert.deepEqual(
                    result.references.map(reference => reference.getSignedContent().toString()),
                    element ? [expected.document, expected.element] : [expected.document],
                    `${name} of ${xml}`
                );
            }
        }
    });
});

describe("start tags (section 2.3)", () => {
    test("writes the first start tag like all others", () => {
        const value = "\ufeff&#9;&#10;&#13;&amp;&lt;&quot;>'\u007f\u0085\u00a0\u2028\u{10000}";
        const canonicalValue = value.replace("&#9;&#10;&#13;", "&#x9;&#xA;&#xD;");
        const xml = `<r><a:e n="1" \uff5e="" \u{10000}="" b="${value}" xmlns:a="urn:b" xmlns:b="urn:a" xmlns:B="urn:B${value}" B:x="" a:x="" b:x="" xml:lang=""/></r>`;
        const canonical = `<a:e xmlns:B="urn:B${canonicalValue}" xmlns:a="urn:b" xmlns:b="urn:a" b="${canonicalValue}" n="1" \uff5e="" \u{10000}="" xml:lang="" B:x="" b:x="" a:x=""></a:e>`;
        for (const [name, algorithm] of ALGORITHMS) {
            assert.equal(canonicalize(xml, algorithm), `<r>${canonical}</r>`, name);
            assert.equal(canonicalize(xml, algorithm, [], numbered("1")), canonical, name);
        }
    });

    test("orders any number of attributes by namespace URI and local name", () => {
        const uris = ["b", "a", "", "\u{10000}", "\u{ff5e}", "aa"].flatMap(end => [
            `urn:${end}`,
            `urn:${"x".repeat(11)}${end}`,
            `urn:${"x".repeat(2000)}${end}`
        ]);
        const localNames = ["b", "a", "\u{10000}", "\u{ff21}", "aa"];
        const xmlns = uris.map((uri, i) => ` xmlns:p${i}="${uri}" xmlns:q${i}="${uri}"`).join("");
        const attributes = localNames.flatMap((localName, i) => [
            { uri: "", localName, text: ` ${localName}=""` },
            ...uris.map((uri, j) => ({ uri, localName, text: ` ${i % 2 ? "p" : "q"}${j}:${localName}=""` })),
            { uri: NAMESPACES.xml, localName: `x${i}`, text: ` xml:x${i}=""` }
        ]);
        const bytes = ({ uri, localName }: { uri: string; localName: string }) => Buffer.from(`${uri}\0${localName}`);
        for (const count of [2, 3, 16, 17, 40, attributes.length]) {
            for (let start = 0; start + count <= attributes.length; start += count) {
                const some = [...attributes.slice(start, start + count), { uri: "", localName: "n", text: ' n="1"' }];
                const xml = `<r${xmlns}><e${some.map(({ text }) => text).join("")}/></r>`;
                const sorted = some.sort((a, b) => Buffer.compare(bytes(a), bytes(b)));
                const expected = `${sorted.map(({ text }) => text).join("")}></e>`;
                assert.ok(canonicalize(xml, C14N).endsWith(`<e${expected}</r>`), xml);
                assert.ok(canonicalize(xml, C14N, [], numbered("1")).endsWith(expected), xml);
            }
        }
    });
});

describe("namespaces (section 2.3, and 3 of Exclusive XML Canonicalization)", () => {
    test("declares all namespaces that are in scope, or only those that are used", () => {
        const xml = `<a xmlns="urn:a" xmlns:p="urn:p" xmlns:q="urn:q"><p:b n="1"><!-- --><q:c/><p:c><q:c/></p:c></p:b><c xmlns="" n="2"><p:c/></c></a>`;
        // each of them once, where the output starts
        const all = '<p:b xmlns="urn:a" xmlns:p="urn:p" xmlns:q="urn:q" n="1"><q:c></q:c><p:c><q:c></q:c></p:c></p:b>';
        // each of them where it is used, and nothing around that in the output has it
        const used = '<p:b xmlns:p="urn:p" n="1"><q:c xmlns:q="urn:q"></q:c><p:c><q:c xmlns:q="urn:q"></q:c></p:c></p:b>';
        // xmlns="" isn't declared where nothing around it in the output has a default namespace
        for (const [algorithm, prefixes, first, second] of [
            [C14N, [], all, '<c xmlns:p="urn:p" xmlns:q="urn:q" n="2"><p:c></p:c></c>'],
            [C14N_11, [], all, '<c xmlns:p="urn:p" xmlns:q="urn:q" n="2"><p:c></p:c></c>'],
            [EXCLUSIVE_C14N, [], used, '<c n="2"><p:c xmlns:p="urn:p"></p:c></c>'],
            [EXCLUSIVE_C14N_WITH_COMMENTS, [], used.replace("<q:c ", "<!-- --><q:c "), '<c n="2"><p:c xmlns:p="urn:p"></p:c></c>'],
            [EXCLUSIVE_C14N, ["q", "#default"], all, '<c xmlns:q="urn:q" n="2"><p:c xmlns:p="urn:p"></p:c></c>']
        ] as [string, string[], string, string][]) {
            const context = `${algorithm} ${prefixes.join()}`;
            assert.equal(canonicalize(xml, algorithm, prefixes, numbered("1")), first, context);
            assert.equal(canonicalize(xml, algorithm, prefixes, numbered("2")), second, context);
        }
    });

    test("handles the namespaces in the PrefixList like inclusive canonicalization", () => {
        const xml = '<a xmlns="urn:a" xmlns:p="urn:p" xmlns:q="urn:q" xml:lang="hr"><p:b xmlns="" n="1"><c xmlns:q="urn:r"/></p:b></a>';
        for (const [prefixes, document, element] of [
            [[], '<a xmlns="urn:a" xml:lang="hr"><p:b xmlns:p="urn:p" n="1"><c xmlns=""></c></p:b></a>', '<p:b xmlns:p="urn:p" n="1"><c></c></p:b>'],
            // "" is only declared where the output has another default namespace
            [
                ["#default"],
                '<a xmlns="urn:a" xml:lang="hr"><p:b xmlns="" xmlns:p="urn:p" n="1"><c></c></p:b></a>',
                '<p:b xmlns:p="urn:p" n="1"><c></c></p:b>'
            ],
            // xml is never declared, and xml:lang isn't inherited
            [
                ["xml", "missing", "q", "p\tq\n p"],
                '<a xmlns="urn:a" xmlns:p="urn:p" xmlns:q="urn:q" xml:lang="hr"><p:b n="1"><c xmlns="" xmlns:q="urn:r"></c></p:b></a>',
                '<p:b xmlns:p="urn:p" xmlns:q="urn:q" n="1"><c xmlns:q="urn:r"></c></p:b>'
            ]
        ] as [string[], string, string][]) {
            assert.equal(canonicalize(xml, EXCLUSIVE_C14N, prefixes), document, prefixes.join());
            assert.equal(canonicalize(xml, EXCLUSIVE_C14N, prefixes, numbered("1")), element, prefixes.join());
        }
    });

    // section 2.1
    test("fails on relative namespace URIs", () => {
        const message = /relative namespace URI/;
        for (const [, algorithm] of ALGORITHMS) {
            for (const uri of ["relative", "../x", "/x", "//host/x", "?x", "#x", "x/y:z", "1x:y", "{x:y", "x{:y"]) {
                for (const xml of [
                    `<a n="1" xmlns="${uri}"/>`,
                    `<a n="1"><b xmlns:p="${uri}"/></a>`,
                    `<!DOCTYPE a [<!ATTLIST a xmlns:p CDATA "${uri}">]><a n="1"/>`
                ]) {
                    assert.throws(() => canonicalize(xml, algorithm, [], { allowDtd: true }), message, `${algorithm} of ${xml}`);
                    const element = { ...numbered("1"), allowDtd: true };
                    assert.throws(() => canonicalize(xml, algorithm, [], element), message, `element, ${algorithm} of ${xml}`);
                }
            }
        }
        // those of ancestors only matter if they are declared in the output
        const unused = '<a xmlns:b="relative"><c n="1"/></a>';
        const used = '<b:a xmlns:b="relative"><b:c n="1"/></b:a>';
        for (const [algorithm, prefixes, xml] of [
            [C14N, [], unused],
            [C14N_11, [], unused],
            [EXCLUSIVE_C14N, ["b"], unused],
            [EXCLUSIVE_C14N, [], used]
        ] as [string, string[], string][]) {
            assert.throws(() => canonicalize(xml, algorithm, prefixes, numbered("1")), message, `${algorithm} ${prefixes.join()} of ${xml}`);
        }
        assert.equal(canonicalize(unused, EXCLUSIVE_C14N, [], numbered("1")), '<c n="1"></c>');
    });
});

describe("what an element gets from its ancestors (section 2.4)", () => {
    test("inherits xml:* attributes as each version of C14N says", () => {
        const xml = `<a xml:base="http://h/x/y?q" xml:id="a" xml:lang="en" xml:other="o"><b xml:base="../z/" xml:lang="hr" xml:space="preserve"><c xml:base="c" n="1"><d n="2"/></c></b></a>`;
        for (const [algorithm, n, expected] of [
            [C14N, "2", '<d n="2" xml:base="c" xml:id="a" xml:lang="hr" xml:other="o" xml:space="preserve"></d>'],
            [C14N_11, "2", '<d n="2" xml:base="http://h/z/c" xml:lang="hr" xml:space="preserve"></d>'],
            [C14N_11, "1", '<c n="1" xml:base="http://h/z/c" xml:lang="hr" xml:space="preserve"><d n="2"></d></c>'],
            [EXCLUSIVE_C14N, "2", '<d n="2"></d>']
        ]) {
            assert.equal(canonicalize(xml, algorithm, [], numbered(n)), expected, algorithm);
        }
    });

    test("inherits the attributes and namespaces that the DTD adds to ancestors", () => {
        // the example of section 3.8, but e1 is left out as well
        const xml = `<!DOCTYPE doc [<!ATTLIST doc xmlns:w3c CDATA "http://www.w3.org" xml:base CDATA "something/else"><!ATTLIST e2 xml:space (default|preserve) 'preserve'>]>
<doc xmlns="http://www.ietf.org"><e1><e2 xmlns="" xml:id="abc" xml:base="bar/"><e3 n="1" xml:base="foo"/></e2></e1></doc>`;
        for (const [algorithm, expected] of [
            [C14N, '<e3 xmlns:w3c="http://www.w3.org" n="1" xml:base="foo" xml:id="abc" xml:space="preserve"></e3>'],
            [C14N_11, '<e3 xmlns:w3c="http://www.w3.org" n="1" xml:base="something/bar/foo" xml:space="preserve"></e3>'],
            [EXCLUSIVE_C14N, '<e3 n="1" xml:base="foo"></e3>']
        ]) {
            assert.equal(canonicalize(xml, algorithm, [], { ...numbered("1"), allowDtd: true }), expected, algorithm);
        }
    });

    test("joins xml:base with those of the ancestors, and leaves out an empty result", () => {
        for (const [xml, expected] of [
            ['<a xml:base="x/y"><b n="1" xml:base="../"/></a>', '<b n="1"></b>'],
            ['<a xml:base=""><b n="1"/></a>', '<b n="1"></b>'],
            ['<a><b n="1" xml:base=""/></a>', '<b n="1" xml:base=""></b>'],
            ['<a xml:base="./x/../y#z"><b n="1"/></a>', '<b n="1" xml:base="./x/../y#z"></b>'],
            // another attribute with that name
            ['<a xml:base="x/" xmlns:q="urn:q" q:base="y/"><b n="1" q:base="z/"/></a>', '<b xmlns:q="urn:q" n="1" xml:base="x/" q:base="z/"></b>']
        ]) {
            assert.equal(canonicalize(xml, C14N_11, [], numbered("1")), expected, xml);
        }
    });

    test("joins base URIs", () => {
        for (const [expected, ...values] of [
            ["http://h/x", "x", "http://h"],
            ["http://h/a/x?q", "x?q#f", "http://h/a/b?p#g"],
            ["http://h/a/b?p", "", "http://h/a/b?p#g"],
            ["http://h/a/b?q", "?q", "http://h/a/b?p"],
            ["http://h/x", "/../x", "http://h/a/b"],
            ["http://i/x", "a/../x", "//i/", "http://h/a/b"],
            ["urn:x", "urn:x", "http://h/a/b"],
            ["/x", "../../../x", "/a//b/"],
            ["../x", "../x", "../a/", "..", "b/"],
            ["../a", "", "../a", "b"],
            ["b", "", "../", "a/x", "b"],
            // the examples in the text of section 2.4
            ["", "../", "abc/"],
            ["../../", "../", "../"],
            ["../../", "..", ".."],
            ["../../x", "x", "..", ".."],
            // e3 in the example of section 3.8, as corrected by the erratum E11-01, and in the test case xmlbase-c14n11spec-102
            ["bar/foo", "foo", "bar/"],
            ["../bar/foo", "foo", "../bar/"]
        ]) {
            assert.equal(joinBaseUris(values), expected, values.join(" in "));
        }
    });
});

describe("leaving out elements", () => {
    // The line break comes before what follows the document element, even if that isn't in the output. libxml2 puts it after.
    test("writes line breaks around a document element that is left out", () => {
        for (const [xml, expected] of [
            ["<r/>", ""],
            ["<?a?><r/>", "<?a?>\n"],
            ["<r/><?b?>", "\n<?b?>"],
            ["<?a?><r>text<?c?></r><?b?>", "<?a?>\n\n<?b?>"]
        ]) {
            const chunks: Buffer[] = [];
            const canonicalizer = new Canonicalizer(chunk => chunks.push(Buffer.from(chunk)), [{ algorithm: EXCLUSIVE_C14N }]);
            parse(readSource(xml), { ...wholeDocument(canonicalizer), startElement: () => canonicalizer.skipElement() });
            assert.equal(Buffer.concat(chunks).toString(), expected, xml);
        }
    });
});

describe("examples of the W3C", () => {
    const w3c = (name: string) => fixture(`w3c/${name}`);

    const named =
        (...localNames: string[]) =>
        (element: ElementNode) =>
            localNames.includes(element.localName);

    const withoutDoctype = (xml: string) => xml.replace(/<!DOCTYPE[^[>]*(\[[^\]]*\])?>\r?\n/, "");

    test("follows the examples in sections 3.1 to 3.6, which are the same in version 1.0", () => {
        for (const [c14n, withComments] of [
            [C14N, C14N_WITH_COMMENTS],
            [C14N_11, C14N_11_WITH_COMMENTS]
        ]) {
            // its DTD is in another file
            const outside = withoutDoctype(w3c("c14n-3.1.input.xml"));
            assert.equal(canonicalize(outside, c14n), w3c("c14n-3.1.canonical.xml"), c14n);
            assert.equal(canonicalize(outside, withComments), w3c("c14n-3.1.with-comments.xml"), withComments);

            assert.equal(canonicalize(w3c("c14n-3.2.input.xml"), c14n), w3c("c14n-3.2.canonical.xml"), c14n);

            const withDtd = (xml: string) => canonicalize(xml, c14n, [], { allowDtd: true });
            // the page has a space after e5 that isn't in the input
            assert.equal(withDtd(w3c("c14n-3.3.input.xml")), w3c("c14n-3.3.canonical.xml").replace("</e5> \n", "</e5>\n"), c14n);
            assert.equal(withDtd(w3c("c14n-3.4.input.xml")), w3c("c14n-3.4.canonical.xml"), c14n);
            // external entities are never loaded
            const entities = w3c("c14n-3.5.input.xml").replace('SYSTEM "world.txt"', '"world"');
            assert.equal(withDtd(entities), w3c("c14n-3.5.canonical.xml"), c14n);

            // the page writes the bytes as #xC2#xA9
            assert.equal(canonicalize(w3c("c14n-3.6.input.xml"), c14n), w3c("c14n-3.6.canonical.xml").replace("#xC2#xA9", "\u00a9"), c14n);
        }
    });

    test("matches the C14N 1.1 vectors", () => {
        const vector = (name: string) => w3c(`c14n11/${name}`);
        for (const [input, output, apexes, skipped] of [
            ["xmllang", "xmllang-1", ["e1"]],
            ["xmllang", "xmllang-2", ["e2"]],
            ["xmllang", "xmllang-3", ["e11"]],
            ["xmllang", "xmllang-4", ["e11", "e12"]],
            ["xmlspace", "xmlspace-1", ["e1"]],
            ["xmlspace", "xmlspace-2", ["e2"]],
            ["xmlspace", "xmlspace-3", ["e11"]],
            ["xmlspace", "xmlspace-4", ["e11", "e12"]],
            ["xmlid", "xmlid-1", ["e1"]],
            ["xmlid", "xmlid-2", ["e11", "e12"]],
            ["xmlbase-prop", "xmlbase-prop-1", ["c14n11XmlBaseDoc1"], ["e2"]],
            ["xmlbase-prop", "xmlbase-prop-2", ["e1"]],
            ["xmlbase-prop", "xmlbase-prop-3", ["e11"]],
            ["xmlbase-prop", "xmlbase-prop-4", ["e111"]],
            ["xmlbase-prop", "xmlbase-prop-5", ["e21"]],
            ["xmlbase-prop", "xmlbase-prop-6", ["e3"]],
            ["xmlbase-prop", "xmlbase-prop-7", ["c14n11XmlBaseDoc1"], ["e1", "e2"]]
        ] as const) {
            // the DTD adds this attribute
            const xml = withoutDoctype(vector(`${input}-input.xml`)).replace("<e2 xmlns=", '<e2 xml:space="preserve" xmlns=');
            const outputs = apexes.map(apex => canonicalizeWithout(xml, C14N_11, named(apex), named(...(skipped ?? []))));
            assert.equal(outputs.join(""), vector(`${output}.output`), output);
        }
    });

    test("removes dot segments as C14N 1.1 shows", () => {
        const [inputs, outputs] = ["inputs", "outputs"].map(name => w3c(`c14n11/dot-segments.${name}.txt`).trimEnd().split("\n"));
        assert.equal(inputs.length, 64);
        assert.deepEqual(
            inputs.map(input => String(NormalizedPath.from(input))),
            outputs
        );
    });

    // Without the line breaks and indentation of the page
    test("follows the examples in sections 2.1 and 2.2 of the exclusive C14N recommendation", () => {
        // 2.1
        const elem1 = '<n1:elem1 xmlns:n1="http://b.example">content</n1:elem1>';
        const pdu1 = `<n0:pdu xmlns:n0="http://a.example">${elem1}</n0:pdu>`;
        const elem1Only = { element: { localName: "elem1", namespaceUri: "http://b.example" } };
        assert.equal(canonicalize(elem1, C14N), elem1);
        assert.equal(canonicalize(pdu1, C14N, [], elem1Only), '<n1:elem1 xmlns:n0="http://a.example" xmlns:n1="http://b.example">content</n1:elem1>');
        assert.equal(canonicalize(pdu1, EXCLUSIVE_C14N, [], elem1Only), elem1);

        // 2.2
        const elem2 = '<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"/></n1:elem2>';
        const local = `<n0:local xmlns:n0="foo:bar" xmlns:n3="ftp://example.org">${elem2}</n0:local>`;
        const pdu2 = `<n2:pdu xmlns:n1="http://example.com" xmlns:n2="http://foo.example" xml:lang="fr" xml:space="retain">${elem2}</n2:pdu>`;
        const elem2Only = { element: { localName: "elem2", namespaceUri: "http://example.net" } };
        assert.equal(
            canonicalize(local, C14N, [], elem2Only),
            '<n1:elem2 xmlns:n0="foo:bar" xmlns:n1="http://example.net" xmlns:n3="ftp://example.org" xml:lang="en"><n3:stuff></n3:stuff></n1:elem2>'
        );
        assert.equal(
            canonicalize(pdu2, C14N, [], elem2Only),
            '<n1:elem2 xmlns:n1="http://example.net" xmlns:n2="http://foo.example" xml:lang="en" xml:space="retain"><n3:stuff xmlns:n3="ftp://example.org"></n3:stuff></n1:elem2>'
        );
        const exclusive = '<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"></n3:stuff></n1:elem2>';
        assert.equal(canonicalize(local, EXCLUSIVE_C14N, [], elem2Only), exclusive);
        assert.equal(canonicalize(pdu2, EXCLUSIVE_C14N, [], elem2Only), exclusive);
    });
});
