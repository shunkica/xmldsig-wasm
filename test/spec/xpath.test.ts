// XPath Filtering (XMLDSig 1.1, section 6.6.3) and XPath Filter 2.0.
import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { ANY_NAMESPACE, CANONICALIZATION, NAMESPACES, signXml, TRANSFORM, verifyXml, verifyXmlStream } from "../../src/index.ts";
import type { ReferenceOptions, SignOptions, VerifyOptions, XPathTransform } from "../../src/index.ts";
import { resign } from "../support/by-hand.ts";
import { pool } from "../support/everywhere.ts";
import {
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    fixture,
    outcome,
    publicPem,
    replace,
    secret,
    signStream,
    streamOf,
    verify
} from "../support/helpers.ts";
import { details, optionsFor, permissive, publicKeyOnly, vectors, xpathTransform } from "../support/xpath.ts";

const { C14N, XPATH, XPATH_FILTER } = TRANSFORM;

const locationIn = (localName: string): SignOptions["location"] => ({ element: { localName, namespaceUri: ANY_NAMESPACE }, position: "append" });

const withoutSignature = xpathTransform("not(ancestor-or-self::ds:Signature)");

describe("supported expressions", () => {
    test("digests the expected content for each supported form", async () => {
        const key = { publicKey: createPublicKey({ key: Buffer.from(vectors.publicKey, "base64"), format: "der", type: "spki" }) };
        for (const { algorithm, xpath, digested, signed } of vectors.signatures) {
            const name = xpath.join(", ");
            assert.equal(details(signed, { key, allowXPath: true }).content, digested, name);
            const streamed = await verifyXmlStream(streamOf(signed, 7), { key, allowXPath: true });
            assert.ok(streamed.valid, name);

            const options = optionsFor([...xpath.map(expression => xpathTransform(expression, algorithm)), EXCLUSIVE_C14N], {
                location: locationIn("sac")
            });
            const own = signXml(vectors.xml, options);
            assert.equal(details(own, permissive).content, digested, name);
            assert.equal(await signStream(streamOf(vectors.xml, 7), options), own);
            assert.equal(await web.signXml(vectors.xml, options as web.SignOptions), own);
            const inBrowser = await web.verifyXml(own, { key: { publicKey: publicPem }, allowXPath: true });
            assert.ok(inBrowser.valid, name);
            assert.deepEqual(inBrowser.references, (verifyXml(own, permissive) as unknown as typeof inBrowser).references);
        }
    });

    test("accepts the words of the grammar as names", () => {
        const words = ["node", "text", "comment", "processing-instruction", "here", "not", "count", "and", "or", "ancestor-or-self", "local-name"];
        for (const name of words) {
            const step = `ancestor-or-self::${name}`;
            for (const [algorithm, xpath] of [
                [XPATH, `not(${step})`],
                [XPATH, `not(${step} or ${step}[@${name}='1' and @b='2']) and count(${step} | ${step}) = 0`],
                [XPATH, `count(${step} | here()/ancestor::${name}[1]) > count(${step})`],
                [XPATH_FILTER, `//${name} | /descendant::${name} [@${name}='1']`],
                [XPATH_FILTER, `here()/ancestor::${name}[1]`]
            ] as const) {
                const options = optionsFor([xpathTransform(xpath, algorithm), EXCLUSIVE_C14N], { location: locationIn(name) });
                const signed = signXml(`<r><${name}/><a/></r>`, options);
                assert.deepEqual(details(signed, permissive), { omitted: [`r/${name}`], content: "<r><a></a></r>" }, xpath);
            }
        }
    });

    test("writes expressions so that they are read the same", () => {
        const xml = `<r><a b="&lt;&amp;&quot;&#10;"/></r>`;
        // the XPath elements of a filter get a prefix that is neither the one of the signature nor in `namespaces`
        for (const prefix of ["ds", undefined, "filter"]) {
            for (const algorithm of [XPATH, XPATH_FILTER] as const) {
                const test = `*[@b='<&"\n']`;
                const transform = {
                    algorithm,
                    xpath: algorithm === XPATH ? `not(ancestor-or-self::${test} | ancestor-or-self::d:Signature)` : `//${test} | //d:Signature`,
                    namespaces: { d: NAMESPACES.ds, filter_: 'urn:&"<' }
                };
                const signed = signXml(xml, optionsFor([transform, EXCLUSIVE_C14N], { prefix }));
                assert.deepEqual(details(signed, permissive), { omitted: ["r/a"], content: "<r></r>" });
            }
        }
    });

    test("sees the attributes that a DTD adds", () => {
        const xml = '<!DOCTYPE r [<!ATTLIST a t CDATA "1">]><r><a/><b/></r>';
        const options = optionsFor([xpathTransform("not(ancestor-or-self::*[@t='1'])"), ENVELOPED_SIGNATURE], { allowDtd: true });
        assert.equal(details(signXml(xml, options), { ...permissive, allowDtd: true }).content, "<r><b></b></r>");
    });
});

describe("leaving out the signature", () => {
    const notEnveloped = /The signature would be inside what it signs/;

    test("needs the signature to be in something that is left out", () => {
        const xml = "<r><a/><b/></r>";
        for (const [localName, position, isAccepted] of [
            ["a", "append", true],
            ["a", "prepend", true],
            ["a", "before", false],
            ["a", "after", false],
            ["b", "append", false]
        ] as const) {
            const options = optionsFor([xpathTransform("not(ancestor-or-self::a)"), EXCLUSIVE_C14N], {
                location: { element: { localName, namespaceUri: null }, position }
            });
            if (isAccepted) {
                assert.ok(verifyXml(signXml(xml, options), permissive).valid);
            } else {
                assert.throws(() => signXml(xml, options), notEnveloped);
            }
        }
    });

    test("lets an expression leave out the signature by its Id", async () => {
        for (const transform of [
            xpathTransform("not(ancestor-or-self::ds:Signature[@Id='s'])"),
            xpathTransform("not(ancestor-or-self::*[@Id='s'])"),
            xpathTransform("//ds:Signature[@Id='s']", XPATH_FILTER),
            xpathTransform("//*[@Id='s']", XPATH_FILTER)
        ]) {
            const optionsWith = (id?: string) => optionsFor([transform, EXCLUSIVE_C14N], { id });
            const signed = signXml("<r/>", optionsWith("s"));
            assert.deepEqual(verify(signed, publicKeyOnly), ["(document)"], transform.xpath);
            assert.equal(await signStream(streamOf("<r/>"), optionsWith("s")), signed);
            for (const id of ["other", undefined]) {
                assert.throws(() => signXml("<r/>", optionsWith(id)), notEnveloped, transform.xpath);
            }
        }
        const otherAttribute = xpathTransform("not(ancestor-or-self::ds:Signature[@a='s'])");
        assert.throws(() => signXml("<r/>", optionsFor([otherAttribute], { id: "s" })), notEnveloped);
    });

    test("finds the nearest element around the signature with here()", () => {
        const aroundIt = xpathTransform("count(ancestor-or-self::b | here()/ancestor::b[1]) > count(ancestor-or-self::b)");
        const optionsIn = (id: string, target: ReferenceOptions["target"] = "document") =>
            optionsFor([], {
                references: [{ target, transforms: [aroundIt, EXCLUSIVE_C14N] }],
                location: { element: { id }, position: "append" }
            });
        const signed = signXml('<r><a Id="a"/><b><c Id="c"/></b></r>', optionsIn("c"));
        assert.deepEqual(details(signed, permissive), { omitted: ["r/b"], content: '<r><a Id="a"></a></r>' });
        for (const changed of [
            replace(signed, "<b>", "<b/><b>"),
            replace(signed, "</b></r>", "</b><b/></r>"),
            replace(replace(signed, "<b>", "<b><b>"), "</b></r>", "</b></b></r>")
        ]) {
            assert.match(outcome(verifyXml(changed, permissive)) as string, /was changed/);
        }
        assert.ok(verifyXml(signed.replace("<c ", "<b/><c "), permissive).valid);
        const outside = signed.replace(/(<c Id="c">)(<ds:Signature.*<\/ds:Signature>)<\/c><\/b>/, "$1</c></b>$2");
        assert.match(outcome(verifyXml(outside, permissive)) as string, /needs the signature to be in an element b/);

        for (const [xml, options, message] of [
            ['<r><a Id="a"/><b/></r>', optionsIn("a"), notEnveloped],
            ['<r><a Id="a"/><b/><c Id="c"/></r>', optionsIn("c", { id: "a" }), /needs the signature to be in an element b/],
            ['<r><b Id="a"/><b/></r>', optionsIn("a"), /needs the document to have only one element b/],
            ['<r><b><b Id="a"/></b></r>', optionsIn("a"), /needs the document to have only one element b/],
            ['<b><c Id="c"/></b>', optionsIn("c"), /leaves out all of what is to be signed/]
        ] as const) {
            assert.throws(() => signXml(xml, options), message, xml);
        }
    });
});

describe("leaving out other elements", () => {
    test("lists what was left out, unless that is only the signature itself", () => {
        const omittedBy = (xpath: string, algorithm?: XPathTransform["algorithm"]) => {
            const signed = signXml(
                vectors.xml,
                optionsFor([xpathTransform(xpath, algorithm), ENVELOPED_SIGNATURE, EXCLUSIVE_C14N], { location: locationIn("sac") })
            );
            const { omitted } = details(signed, permissive);
            if (omitted.length === 0) {
                assert.deepEqual(verify(signed, publicKeyOnly), ["(document)"]);
            } else {
                assert.match(
                    verify(signed, publicKeyOnly) as string,
                    /^An XPath transform leaves out an element \S+, which is not accepted unless allowXPath is set$/
                );
            }
            return omitted;
        };
        assert.deepEqual(omittedBy("not(ancestor-or-self::ds:Signature)"), []);
        assert.deepEqual(omittedBy("//ds:Signature", XPATH_FILTER), []);
        assert.deepEqual(omittedBy("not(ancestor-or-self::*[local-name()='none'])"), []);
        assert.deepEqual(omittedBy("not(ancestor-or-self::ext:UBLExtensions or ancestor-or-self::cac:Signature)"), [
            "Invoice/UBLExtensions",
            "Invoice/Signature"
        ]);
        assert.deepEqual(omittedBy("//sig:UBLDocumentSignatures | //ext:X | //i:ID", XPATH_FILTER), ["Invoice/UBLExtensions/X", "Invoice/ID"]);

        const transforms = [xpathTransform("not(ancestor-or-self::ext:open)"), ENVELOPED_SIGNATURE];
        const result = verifyXml(signXml('<r><open xmlns="urn:ext"/></r>', optionsFor(transforms)), permissive);
        assert.deepEqual(result.valid && result.references[0].omitted, [
            [
                { localName: "r", namespaceUri: null },
                { localName: "open", namespaceUri: "urn:ext" }
            ]
        ]);
    });

    test("what is left out isn't protected, but everything else is", () => {
        const signed = signXml(
            "<r><a>1</a><open>2</open></r>",
            optionsFor([xpathTransform("not(ancestor-or-self::open)"), ENVELOPED_SIGNATURE, EXCLUSIVE_C14N])
        );
        assert.deepEqual(outcome(verifyXml(signed.replace("2<", "<b>3</b><"), permissive)), ["(document)"]);
        assert.deepEqual(details(signed.replace("<a>", "<open/><a>"), permissive).omitted, ["r/open", "r/open"]);
        for (const [from, to] of [
            ["1<", "2<"],
            ["<open>", "<b/><open>"],
            ["</open>", "</open> "],
            ["<open>", '<open xmlns="urn:other">'],
            ["not(ancestor-or-self::open)", "not(ancestor-or-self::a)"]
        ]) {
            assert.match(
                String(outcome(verifyXml(replace(signed, from, to), permissive))),
                /was changed|signature value doesn't match/,
                `${from} => ${to}`
            );
        }
    });

    test("another signature isn't the signature itself", () => {
        const signed = signXml("<r/>", optionsFor([withoutSignature, EXCLUSIVE_C14N], { id: "own" }));
        const added = signed.replace("<r>", `<r><x:Signature xmlns:x="${NAMESPACES.ds}"><evil/></x:Signature>`);
        const signature = { id: "own" };
        assert.deepEqual(verify(signed, publicKeyOnly), ["(document)"]);
        assert.match(verify(added, publicKeyOnly, { signature }) as string, /leaves out an element x:Signature/);
        assert.deepEqual(details(added, { ...permissive, signature }).omitted, ["r/Signature"]);
    });

    // with the expression that the README recommends for this
    test("lets several parties sign the same document independently", () => {
        const withoutSignatures = xpathTransform("/descendant::ds:Signature", XPATH_FILTER);
        const party = (id: string, name: string) => optionsFor([withoutSignatures, EXCLUSIVE_C14N], { id, privateKey: fixture(`${name}.key.pem`) });
        const once = signXml("<r/>", party("first", "signer"));
        const twice = signXml(once, party("second", "other"));
        assert.deepEqual(verify(once, publicKeyOnly), ["(document)"]);
        for (const [id, name] of [
            ["first", "signer"],
            ["second", "other"]
        ]) {
            const options = { key: { publicKey: fixture(`${name}.crt.pem`) }, signature: { id } };
            assert.match(outcome(verifyXml(twice, options)) as string, /leaves out an element ds:Signature, .* unless allowXPath is set/);
            assert.deepEqual(details(twice, { ...options, allowXPath: true }), { omitted: ["r/Signature"], content: "<r></r>" });
        }
    });

    test("rejects expressions that leave out all of what is referenced", () => {
        const optionsWith = (xpath: string, target: ReferenceOptions["target"] = { id: "x" }) =>
            optionsFor([], { references: [{ target, transforms: [xpathTransform(xpath), EXCLUSIVE_C14N] }] });
        for (const [xml, options] of [
            ['<r><a Id="x"/></r>', optionsWith("not(ancestor-or-self::a)")],
            ['<r><a><b Id="x"/></a></r>', optionsWith("not(ancestor-or-self::a)")],
            ['<r t="1"><a><b Id="x"/></a></r>', optionsWith("not(ancestor-or-self::*[@t='1'])")],
            ["<r/>", optionsWith("not(ancestor-or-self::r)", "document")]
        ] as const) {
            assert.throws(() => signXml(xml, options), /leaves out all of what is to be signed/, xml);
        }

        const signed = signXml('<r><a Id="y"/><a Id="x"><c/></a></r>', optionsWith("not(ancestor-or-self::*[@Id='y'])"));
        assert.deepEqual(verify(signed, publicKeyOnly), ["r/a"]);
        const moved = signed.replace('<a Id="y"/>', '<a Id="y">').replace("</a>", "</a></a>");
        assert.match(outcome(verifyXml(moved, permissive)) as string, /leaves out all of what the reference "#x" is to/);
        const whole = signXml("<r/>", optionsFor([xpathTransform("not(ancestor-or-self::*[@t='1'])"), ENVELOPED_SIGNATURE]));
        assert.match(outcome(verifyXml(whole.replace("<r>", '<r t="1">'), permissive)) as string, /leaves out all of what the reference "" is to/);
    });

    test("leaves out something else for each reference, also in a pool", async () => {
        const xml = '<r><s Id="a"><x/><y/></s><s Id="b"><x/><y/></s></r>';
        const options = optionsFor([], {
            references: [
                { target: { id: "a" }, transforms: [xpathTransform("not(ancestor-or-self::x)")] },
                { target: { id: "b" }, transforms: [xpathTransform("//y", XPATH_FILTER)] },
                { target: "document", transforms: [ENVELOPED_SIGNATURE] }
            ]
        });
        const signed = signXml(xml, options);
        const result = verifyXml(signed, permissive);
        assert.deepEqual(
            result.valid &&
                result.references
                    .slice(0, 2)
                    .map(reference => [reference.getSignedContent().toString(), reference.omitted.map(path => path.at(-1)!.localName)]),
            [
                ['<s Id="a"><y></y></s>', ["x"]],
                ['<s Id="b"><x></x></s>', ["y"]]
            ]
        );
        assert.equal(await pool.signXml(xml, options), signed);
        assert.deepEqual(await pool.verifyXml(signed, permissive), verifyXml(signed, permissive));
    });
});

describe("namespace prefixes of expressions", () => {
    test("protects the prefixes of an expression", () => {
        const transform = { algorithm: XPATH, xpath: "not(ancestor-or-self::e:open)", namespaces: { e: "urn:e", unused: "urn:unused" } };
        const options = optionsFor([transform, ENVELOPED_SIGNATURE, EXCLUSIVE_C14N]);
        const xml = '<r><open xmlns="urn:e"/></r>';
        const signed = signXml(xml, options);
        assert.match(signed, /CanonicalizationMethod[^>]*><ec:InclusiveNamespaces [^>]*PrefixList="e"/);
        const rebound = signed.replace('xmlns:e="urn:e"', 'xmlns:e="urn:other"').replace('<open xmlns="urn:e"/>', "");
        assert.match(outcome(verifyXml(rebound, permissive)) as string, /signature value doesn't match/);
        const listed = signXml(xml, { ...options, signedInfo: { inclusiveNamespaces: ["e", "a"] } });
        assert.match(listed, /CanonicalizationMethod[^>]*><ec:InclusiveNamespaces [^>]*PrefixList="e a"/);
        const inclusive = signXml(xml, { ...options, signedInfo: { canonicalizationAlgorithm: CANONICALIZATION.C14N } });
        assert.doesNotMatch(inclusive, /PrefixList/);
        assert.ok(verifyXml(inclusive, permissive).valid);
        assert.doesNotMatch(signXml(xml, optionsFor([withoutSignature])), /PrefixList/);
    });

    test("protects the prefix of the signature in XPath Filter 2.0, which has another one", () => {
        for (const [namespaceUri, localName] of [
            ["urn:app", "notes"],
            [NAMESPACES.ds, "Signature"]
        ]) {
            const filter = { algorithm: XPATH_FILTER, xpath: `//ds:${localName}`, namespaces: { ds: namespaceUri } };
            const filtered: ReferenceOptions = { target: "document", transforms: [filter, ENVELOPED_SIGNATURE] };
            const other: ReferenceOptions = { target: { id: "b" }, transforms: [withoutSignature] };
            for (const references of [[filtered], [filtered, other], [other, filtered], [{ ...filtered, transforms: [withoutSignature, filter] }]]) {
                const xml = `<r><x:${localName} xmlns:x="${namespaceUri}">1</x:${localName}><b Id="b"/></r>`;
                const signed = signXml(xml, optionsFor([], { id: "own", references }));
                assert.match(signed, /CanonicalizationMethod[^>]*><ec:InclusiveNamespaces [^>]*PrefixList="ds"/);
                const options = { ...permissive, signature: { id: "own" } };
                assert.ok(verifyXml(signed, options).valid);
                const rebound = signed
                    .replace(/(<filter:XPath [^>]*xmlns:ds=)"[^"]*"/, '$1"urn:other"')
                    .replace(`xmlns:x="${namespaceUri}">1<`, 'xmlns:x="urn:other">2<');
                assert.equal(rebound.split('"urn:other"').length, 3);
                assert.match(outcome(verifyXml(rebound, options)) as string, /signature value doesn't match/);
            }
        }
    });

    describe("that aren't signed", () => {
        /** Signs like software that doesn't put the prefixes of an expression into the PrefixList. */
        const signWithoutPrefixList = (xml: string, transforms: ReferenceOptions["transforms"], id?: string) => {
            const signed = signXml(xml, { secret, id, references: [{ target: "document", transforms }] }).replace(
                /<ec:InclusiveNamespaces [^>]*>/,
                ""
            );
            const [last] = signed.match(/<Signature (?!.*<Signature ).*<\/Signature>/s)!;
            return signed.replace(last, resign(last));
        };

        /** The elements that are left out, or the error. */
        const omittedFrom = async (xml: string, options: Partial<VerifyOptions> = {}) => {
            const result = verifyXml(xml, { ...options, key: { secret } });
            const inBrowser = await web.verifyXml(xml, { ...options, key: { secret } } as web.VerifyOptions);
            assert.equal(inBrowser.valid || inBrowser.error.message, result.valid || result.error.message);
            return result.valid ? result.references[0].omitted.map(path => path.at(-1)) : result.error.message;
        };

        test("accepts one for the signature itself, whatever the document says", async () => {
            for (const transform of [
                withoutSignature,
                xpathTransform("count(ancestor-or-self::ds:Signature | here()/ancestor::ds:Signature[1]) > count(ancestor-or-self::ds:Signature)"),
                xpathTransform("//ds:Signature", XPATH_FILTER),
                xpathTransform("here()/ancestor::ds:Signature[1]", XPATH_FILTER)
            ]) {
                const signed = signWithoutPrefixList("<r>1</r>", [transform, EXCLUSIVE_C14N]);
                assert.match(signed, new RegExp(`<CanonicalizationMethod Algorithm="${EXCLUSIVE_C14N}"></CanonicalizationMethod>`), transform.xpath);
                assert.deepEqual(await omittedFrom(signed), [], transform.xpath);
                const rebound = signed.replaceAll(`xmlns:ds="${NAMESPACES.ds}"`, 'xmlns:ds="urn:other"');
                assert.deepEqual(await omittedFrom(rebound), [], transform.xpath);
                assert.match((await omittedFrom(signed.replace("<r>1", "<r>2"))) as string, /was changed/, transform.xpath);
            }

            // two parties that both leave out all signatures
            const first = signWithoutPrefixList("<r/>", [withoutSignature, EXCLUSIVE_C14N], "a");
            const both = signWithoutPrefixList(first, [withoutSignature, EXCLUSIVE_C14N], "b");
            for (const id of ["a", "b"]) {
                assert.match((await omittedFrom(both, { signature: { id } })) as string, /not accepted unless allowXPath is set/);
                assert.deepEqual(await omittedFrom(both, { signature: { id }, allowXPath: true }), [
                    { localName: "Signature", namespaceUri: NAMESPACES.ds }
                ]);
            }
        });

        test("rejects one for anything else", async () => {
            const xml = '<r><n:open xmlns:n="urn:a">1</n:open></r>';
            for (const xpath of [
                "not(ancestor-or-self::n:open)",
                "not(ancestor-or-self::*[@n:Signature='1'])",
                "not(ancestor-or-self::open[@n:a='1'])"
            ]) {
                const transform = { algorithm: XPATH, xpath, namespaces: { n: "urn:a" } };
                const signed = signWithoutPrefixList(xml, [transform, ENVELOPED_SIGNATURE, EXCLUSIVE_C14N]);
                for (const document of [signed, signed.replaceAll("urn:a", "urn:evil").replace(">1<", ">evil<")]) {
                    assert.match(
                        (await omittedFrom(document, { allowXPath: true })) as string,
                        /the prefix "n" isn't declared, or not in what is signed/,
                        xpath
                    );
                }
            }

            // UBL has an element Signature too, and what is signed doesn't say that it was meant
            const cac = "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2";
            const invoice = `<Invoice xmlns:cac="${cac}"><cac:Signature>1</cac:Signature></Invoice>`;
            const withoutParty: ReferenceOptions["transforms"] = [
                { algorithm: XPATH, xpath: "not(ancestor-or-self::cac:Signature)", namespaces: { cac } },
                ENVELOPED_SIGNATURE,
                EXCLUSIVE_C14N
            ];
            const withPrefixList = signXml(invoice, { secret, references: [{ target: "document", transforms: withoutParty }] });
            assert.deepEqual(await omittedFrom(withPrefixList, { allowXPath: true }), [{ localName: "Signature", namespaceUri: cac }]);
            for (const allowXPath of [false, true]) {
                assert.match(
                    (await omittedFrom(signWithoutPrefixList(invoice, withoutParty), { allowXPath })) as string,
                    /was changed after it was signed, or its XPath has another namespace for the prefix "cac", whose declaration isn't signed/
                );
            }
        });
    });
});

describe("what isn't supported", () => {
    const signWith = (xpath: unknown, algorithm?: XPathTransform["algorithm"], others: Partial<XPathTransform> = {}) =>
        signXml("<r/>", optionsFor([{ ...xpathTransform(xpath as string, algorithm), ...others }, ENVELOPED_SIGNATURE]));

    test("rejects expressions that it doesn't support", () => {
        for (const xpath of [
            "",
            " ",
            "true()",
            "self::text()",
            "ancestor-or-self::a",
            "not(ancestor::a)",
            "not(self::a)",
            "not(parent::a)",
            "not(descendant-or-self::a)",
            "not(a)",
            "not(.)",
            "not(not(ancestor-or-self::a))",
            "not(ancestor-or-self::a and ancestor-or-self::b)",
            "not(ancestor-or-self::a) or not(ancestor-or-self::b)",
            "not(ancestor-or-self::a) | not(ancestor-or-self::b)",
            "not(ancestor-or-self::a",
            "not(ancestor-or-self::a))",
            "not(ancestor-or-self::a) and",
            "not(ancestor-or-self::a/b)",
            "not(ancestor-or-self::a[1])",
            "not(ancestor-or-self::a[b])",
            "not(ancestor-or-self::a[@b])",
            "not(ancestor-or-self::a[@b=1])",
            "not(ancestor-or-self::a[@b!='1'])",
            "not(ancestor-or-self::a[@*='1'])",
            "not(ancestor-or-self::a[@ext:*='1'])",
            "not(ancestor-or-self::a[@b='1' or @c='1'])",
            "not(ancestor-or-self::a[text()='1'])",
            "not(ancestor-or-self::a[.='1'])",
            "not(ancestor-or-self::a[name()='a'])",
            "not(ancestor-or-self::a[local-name(b)='a'])",
            "not(ancestor-or-self::a[contains(@b, '1')])",
            "not(ancestor-or-self::a[@b='1)",
            "not(ancestor-or-self::ext:ext:a)",
            "not(ancestor-or-self::ext :a)",
            "count(ancestor-or-self::a)=1",
            "count(ancestor-or-self::a)>0",
            "count(ancestor-or-self::a)",
            "0=count(ancestor-or-self::a)",
            "count(ancestor-or-self::a) < 1",
            "not(id('a'))",
            "not($a)",
            "//a",
            "here()/ancestor::a[1]",
            "count(ancestor-or-self::a | here()/ancestor::a[2]) > count(ancestor-or-self::a)",
            "count(ancestor-or-self::a | here()/ancestor::a) > count(ancestor-or-self::a)",
            "count(ancestor-or-self::a | here()/ancestor-or-self::a[1]) > count(ancestor-or-self::a)",
            "count(ancestor-or-self::a | here()/ancestor::a[1]) = count(ancestor-or-self::a)",
            "count(here()/ancestor::a[1] | here()/ancestor::a[1]) > count(ancestor-or-self::a)"
        ]) {
            assert.throws(() => signWith(xpath), /^XmlSignatureError: Unsupported XPath expression, /, xpath);
        }
        for (const xpath of [
            "",
            "a",
            "/a",
            "//a/b",
            "//a[1]",
            "//@a",
            "//text()",
            "//node()",
            "//node(a)",
            "//comment()",
            "//here()",
            "/descendant-or-self::a",
            "/",
            "not(ancestor-or-self::a)",
            "id('a')",
            "//a |"
        ]) {
            assert.throws(() => signWith(xpath, XPATH_FILTER), /^XmlSignatureError: Unsupported XPath expression, /, xpath);
        }
        for (const [xpath, message] of [
            ["not(//ancestor-or-self::ext:UBLExtensions)", /selects nothing at all/],
            ["not(ancestor-or-self::none:a)", /the prefix "none" isn't declared/],
            ["not(ancestor-or-self::constructor:a)", /the prefix "constructor" isn't declared/],
            ["not(ancestor-or-self::a[@none:b='1'])", /the prefix "none" isn't declared/],
            ["not(ancestor-or-self::*)", /has to name the element or an attribute/],
            ["not(ancestor-or-self::ext:*)", /has to name the element or an attribute/],
            ["not(ancestor-or-self::*[namespace-uri()='urn:ext'])", /has to name the element or an attribute/],
            ["not(ancestor-or-self::node()[local-name()='a'])", /node\(\) also selects what isn't an element/],
            ["count(ancestor-or-self::a | here()/ancestor::a[1]) > count(ancestor-or-self::b)", /the same name three times/],
            [
                "count(ancestor-or-self::ds:Reference | here()/ancestor::ds:Reference[1]) > count(ancestor-or-self::ds:Reference)",
                /only leave out a part/
            ],
            ["count(ancestor-or-self::* | here()/ancestor::*[1]) > count(ancestor-or-self::*)", /has to name the element or an attribute/],
            ["count(here()/ancestor::*[1] | ancestor-or-self::*) > count(ancestor-or-self::*)", /here\(\) needs the name of an element/],
            [`${"(".repeat(3000)}`, /longer than 2000 characters/]
        ] as const) {
            assert.throws(() => signWith(xpath), message, xpath);
        }
    });

    test("rejects transforms that can't be written", () => {
        assert.throws(() => signWith(undefined), TypeError);
        assert.throws(() => signWith("not(ancestor-or-self::a)", EXCLUSIVE_C14N as never), TypeError);
        assert.throws(() => signXml("<r/>", optionsFor([XPATH as never])), /Unsupported transforms/);
        for (const prefix of ["", "a b", "xmlns", "xml", "a:b"]) {
            assert.throws(() => signWith("not(ancestor-or-self::a)", XPATH, { namespaces: { [prefix]: "urn:a" } }), /can't have the prefix/, prefix);
        }
        assert.throws(() => signWith("not(ancestor-or-self::ds:a)", XPATH, { namespaces: { ds: "urn:a" } }), /is the one of the signature/);
    });

    test("doesn't sign with XPath after a canonicalization, or inside of the signature", () => {
        for (const transforms of [
            [EXCLUSIVE_C14N, withoutSignature],
            [C14N, ENVELOPED_SIGNATURE, withoutSignature]
        ]) {
            assert.throws(() => signXml("<r/>", optionsFor(transforms)), /XPath has to come before the canonicalization/);
        }

        const references = [{ target: { id: "x" }, transforms: [xpathTransform("not(ancestor-or-self::a)"), EXCLUSIVE_C14N] }];
        assert.throws(
            () => signXml("<r/>", optionsFor([], { references, objects: [{ id: "x", xml: "<b/>" }] })),
            /What is inside the signature can't have an XPath transform/
        );
    });

    test("rejects malformed transforms, and filters other than subtract", () => {
        const signed = signXml("<r/>", optionsFor([withoutSignature, EXCLUSIVE_C14N]));
        const filtered = signXml("<r/>", optionsFor([xpathTransform("//ds:Signature", XPATH_FILTER), EXCLUSIVE_C14N]));
        for (const [xml, from, to, message] of [
            [signed, /<ds:XPath.*<\/ds:XPath>/, "", /has to have an XPath element/],
            [signed, /(<ds:XPath.*<\/ds:XPath>)/, "$1$1", /more than one XPath/],
            [signed, /(<ds:XPath.*<\/ds:XPath>)/, "$1<b/>", /has to have an XPath element/],
            [signed, /ds:XPath/g, "XPath", /has to have an XPath element/],
            [signed, /not\(/, "not(<b/>", /child elements instead of text/],
            [filtered, /subtract/, "intersect", /Unsupported XPath filter: intersect/],
            [filtered, /subtract/, "union", /Unsupported XPath filter: union/],
            [filtered, / Filter="subtract"/, "", /Unsupported XPath filter: undefined/],
            [filtered, /<filter:XPath.*<\/filter:XPath>/, "", /has to have an XPath element/]
        ] as const) {
            const changed = xml.replace(from, to);
            assert.notEqual(changed, xml);
            assert.match(outcome(verifyXml(changed, permissive)) as string, message);
        }
    });
});
