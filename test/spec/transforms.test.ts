// XMLDSig 1.1, section 6.6: the transforms of a Reference. What XPath expressions can say is in xpath.test.ts.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { Base64Decoder } from "../../src/base64.ts";
import { Canonicalizer } from "../../src/c14n.ts";
import { ANY_NAMESPACE, CANONICALIZATION, canonicalizeXml, NAMESPACES, signXml, TRANSFORM, verifyXml, verifyXmlStream } from "../../src/index.ts";
import type { ReferenceOptions, SignOptions, TransformUri } from "../../src/index.ts";
import { parse, readSource } from "../../src/parse.ts";
import { filterElement, hmacKey, resign, signatureWith, verifyHmac, xpathElement } from "../support/by-hand.ts";
import { refusesToSign, signedContent, signTarget } from "../support/documents.ts";
import { verifyEverywhere } from "../support/everywhere.ts";
import {
    enveloped,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    replace,
    signerCertificate,
    signerKey,
    signStream,
    streamOf,
    trusted,
    verify,
    withoutKeyInfo,
    idAttributes
} from "../support/helpers.ts";

const { BASE64, C14N, C14N_11, C14N_WITH_COMMENTS, EXCLUSIVE_C14N_WITH_COMMENTS, XPATH, XPATH_FILTER } = TRANSFORM;

const DS = NAMESPACES.ds;

// expressions for all signatures, and for the one that they are in, as the enveloped-signature transform is defined
const NO_SIGNATURES = "not(ancestor-or-self::ds:Signature)";
const NOT_THIS_SIGNATURE = "count(ancestor-or-self::ds:Signature | here()/ancestor::ds:Signature[1]) &gt; count(ancestor-or-self::ds:Signature)";
const THIS_SIGNATURE = "here()/ancestor::ds:Signature[1]";

describe("canonicalization (6.6.1)", () => {
    test("applies any number of canonicalizations, and writes no other transforms than these", () => {
        const xml = '<r xmlns:p="urn:p" xml:lang="hr"><a Id="a"><!-- x --><p:b/></a></r>';
        for (const [transforms, expected] of [
            [[C14N, EXCLUSIVE_C14N], '<a Id="a" xml:lang="hr"><p:b xmlns:p="urn:p"></p:b></a>'],
            [[EXCLUSIVE_C14N, C14N], '<a Id="a"><p:b xmlns:p="urn:p"></p:b></a>'],
            [[C14N, EXCLUSIVE_C14N_WITH_COMMENTS, C14N], '<a Id="a" xml:lang="hr"><p:b xmlns:p="urn:p"></p:b></a>'],
            // without any, C14N is the default
            [[], '<a xmlns:p="urn:p" Id="a" xml:lang="hr"><p:b></p:b></a>'],
            [[ENVELOPED_SIGNATURE], '<a xmlns:p="urn:p" Id="a" xml:lang="hr"><p:b></p:b></a>'],
            [[ENVELOPED_SIGNATURE, ENVELOPED_SIGNATURE], '<a xmlns:p="urn:p" Id="a" xml:lang="hr"><p:b></p:b></a>']
        ] as const) {
            const signed = signTarget(xml, { id: "a" }, [...transforms]);
            assert.equal(signedContent(signed), expected, transforms.join(", "));
            const written = transforms.map(algorithm => `<Transform Algorithm="${algorithm}"/>`).join("");
            // the schema doesn't allow an empty Transforms
            assert.ok(signed.includes(`<Reference URI="#a">${written && `<Transforms>${written}</Transforms>`}<DigestMethod `), signed);
        }
    });

    test("canonicalizes the same element and nested ones, each any number of times", async () => {
        const large = `<a Id="a">${"š&amp;".repeat(200_000)}</a>`;
        const nested = '<a Id="a"><b Id="b">1</b></a>';
        for (const [element, references] of [
            [
                large,
                [
                    ["a", [C14N, EXCLUSIVE_C14N, C14N], large],
                    ["a", [EXCLUSIVE_C14N], large],
                    ["a", [C14N, C14N], large]
                ]
            ],
            [
                nested,
                [
                    ["a", Array(60).fill(C14N), nested],
                    ["b", [C14N], '<b Id="b">1</b>']
                ]
            ]
        ] as [string, [string, TransformUri[], string][]][]) {
            const xml = `<r>${element}</r>`;
            const options: SignOptions = { ...enveloped, references: references.map(([id, transforms]) => ({ target: { id }, transforms })) };
            const signed = signXml(xml, options);
            const result = verifyXml(signed, trusted);
            assert.ok(result.valid);
            // not deepEqual(), which would take long to describe a difference
            assert.ok(references.every(([, , content], i) => result.references[i].getSignedContent().toString() === content));
            assert.ok((await signStream(streamOf(xml), options)) === signed);
        }
    });

    test("canonicalizes several times as if each time was separate", () => {
        const canonical =
            '<!-- 1 --><r xmlns="urn:d" xmlns:a="urn:a" xmlns:b="urn:b" xml:lang="hr" xml:base="http://h/x/" xml:other="o"><c xmlns:c="urn:c" xml:base="y/">' +
            '<e Id="e" a:z="1" y="2" xml:base="z"><!-- 2 --><b:f xmlns:a="urn:a2" a:x=""/><g xmlns="" xmlns:b="urn:b"/><?p i?></e></c></r>';
        const relative = canonical.replace("<r ", '<r xmlns:p="./x" ');
        const lists = [undefined, ["a", "p"], ["#default", "b", "a"]];
        const steps = Object.values(CANONICALIZATION).flatMap(algorithm =>
            (algorithm.includes("exc") ? lists : [undefined]).map(inclusiveNamespaces => ({ algorithm, inclusiveNamespaces }))
        );
        const attempt = (run: () => Buffer | string) => {
            try {
                return run().toString();
            } catch (error) {
                return String(error);
            }
        };
        let failed = 0;
        for (const chain of steps.flatMap(first => steps.flatMap(second => steps.map(third => [first, second, third])))) {
            for (const xml of [canonical, relative]) {
                const separate = attempt(() =>
                    chain.reduce<Buffer | string>(
                        (document, step, i) => canonicalizeXml(document, { ...step, ...(i === 0 ? { element: { id: "e" }, idAttributes } : {}) }),
                        xml
                    )
                );
                const merged = attempt(() => {
                    const chunks: Buffer[] = [];
                    const canonicalizer = new Canonicalizer(chunk => chunks.push(Buffer.from(chunk)), chain);
                    parse(readSource(xml), {
                        filter: { elements: ["e"], subtrees: [], attributes: [] },
                        attach: parser => canonicalizer.attach(parser, true),
                        startElement: element => element.localName === "e" && canonicalizer.beginElement(element)
                    });
                    return Buffer.concat(chunks);
                });
                assert.equal(merged, separate, JSON.stringify(chain));
                failed += Number(separate.startsWith("XmlSignatureError: A relative namespace URI"));
            }
        }
        // those that begin with an inclusive canonicalization, or with p in the PrefixList
        assert.equal(failed, (4 + 2) * steps.length ** 2);
    });

    test("fails to sign if any of several canonicalizations would write a relative namespace URI", () => {
        for (const [xml, transforms, fails] of [
            // the first one would write what only an ancestor declares, whether it is used or not
            ['<r xmlns="./x"><a Id="a"/></r>', [C14N_11, C14N, EXCLUSIVE_C14N, C14N], true],
            ['<r xmlns:p="./x"><a Id="a"/></r>', [EXCLUSIVE_C14N, C14N], false],
            ['<r xmlns:p="./x"><a Id="a"><p:b/></a></r>', [EXCLUSIVE_C14N, C14N], true],
            // no longer in scope
            ['<r xmlns:p="./x"><s xmlns:p="urn:x"><a Id="a"/></s></r>', [C14N, EXCLUSIVE_C14N], false]
        ] as [string, TransformUri[], boolean][]) {
            const sign = () => signTarget(xml, { id: "a" }, transforms);
            if (fails) {
                assert.throws(sign, /A relative namespace URI can't be canonicalized: \.\/x/, xml);
            } else {
                assert.doesNotThrow(sign, xml);
            }
        }
    });
});

describe("base64 (6.6.2)", () => {
    const signBase64 = (text: string, ...others: TransformUri[]) => signTarget(`<r><a Id="a">${text}</a></r>`, { id: "a" }, [BASE64, ...others]);
    const toBase64 = (content: string | Buffer) => Buffer.from(content as string).toString("base64");

    test("signs what base64 stands for", () => {
        const signed = signBase64("aGVs\n bG8=");
        assert.ok(signed.includes(`<Transforms><Transform Algorithm="${BASE64}"/></Transforms>`));
        assert.equal(signedContent(signed), "hello");
        assert.equal(signedContent(replace(signed, "aGVs\n bG8=", "<b/>aGVsb<![CDATA[G8]]><!-- x -->=")), "hello");
        assert.match(verify(replace(signed, "aGVs", "aGVt"), trusted.key) as string, /was changed/);
        for (const text of ["a", "aGVsbG8", "aGVs!bG8=", "aGVs=bG8=", "aGVsbG8=aGVs", "š"]) {
            assert.throws(() => signBase64(text), /not valid base64/, text);
            assert.match(verify(replace(signed, "aGVs\n bG8=", text), trusted.key) as string, /not valid base64/, text);
        }
    });

    test("decodes base64 whatever chunks it comes in", () => {
        const data = Buffer.from(Array.from({ length: 1000 }, (_, i) => (i * 7) % 256));
        const text = data.toString("base64").replace(/.{76}/g, "$&\r\n");
        for (const size of [1, 2, 3, 5, 77, 5000]) {
            const chunks: Uint8Array[] = [];
            const decoder = new Base64Decoder(chunk => chunks.push(chunk));
            for (let i = 0; i < text.length; i += size) {
                decoder.write(Buffer.from(text.slice(i, i + size)));
            }
            decoder.finish();
            assert.ok(Buffer.concat(chunks).equals(data), String(size));
        }
        const decoder = new Base64Decoder(() => {});
        decoder.write(Buffer.from("aGVsbG8="));
        assert.throws(() => decoder.write(Buffer.from("aGVs")), /not valid base64/, "more after the padding");
    });

    test("canonicalizes a document that is in base64", () => {
        const text = toBase64("<?xml version='1.0'?><!-- x --><d  a = '1'/>");
        assert.equal(signedContent(signBase64(text, C14N)), '<d a="1"></d>');
        assert.equal(signedContent(signBase64(text, EXCLUSIVE_C14N_WITH_COMMENTS)), '<!-- x -->\n<d a="1"></d>');

        const withDtd = `<r><a Id="a">${toBase64('<!DOCTYPE d [<!ENTITY e "x">]><d>&e;</d>')}</a></r>`;
        assert.throws(() => signTarget(withDtd, { id: "a" }, [BASE64, C14N]), /DTD are not accepted/);
        const signed = signTarget(withDtd, { id: "a" }, [BASE64, C14N], { allowDtd: true });
        assert.equal(signedContent(signed, { ...trusted, allowDtd: true }), "<d>x</d>");
        assert.match(verify(signed, trusted.key) as string, /DTD are not accepted/);
    });

    test("canonicalizes what is in base64 as it comes, in any encoding and any chunks", async () => {
        const long = `<d>${"š".repeat(100_000)}</d>`;
        const prolog = `<!--${"x".repeat(10_000)}-->`;
        const utf16le = (xml: string) => Buffer.from(`\ufeff${xml}`, "utf16le");
        const utf16be = (xml: string) => utf16le(xml).swap16();
        const options: SignOptions = { ...withoutKeyInfo, allowDtd: true, references: [{ target: { id: "a" }, transforms: [BASE64, C14N] }] };
        const withDtd = { key: { publicKey: signerCertificate }, allowDtd: true, idAttributes };
        const documentWith = (content: string | Buffer) => `<r><a Id="a">${toBase64(content)}</a></r>`;
        for (const [content, expected] of [
            [long, long],
            [`\ufeff${long}`, long],
            [utf16le(long), long],
            [utf16be(`<?xml version="1.0" encoding="utf-16"?>${prolog}${long}`), long],
            [`${prolog}${long}`, long],
            [`${prolog}<!DOCTYPE d [${prolog}<!ENTITY e "y">]><d>&e;</d>`, "<d>y</d>"],
            [utf16le(`<!DOCTYPE d [${prolog}<!ENTITY e "y">]><d>&e;</d>`), "<d>y</d>"]
        ] as const) {
            const xml = documentWith(content);
            const signed = signXml(xml, options);
            assert.equal(signedContent(signed, withDtd), expected);
            assert.equal(await signStream(streamOf(xml, 777), options), signed);
            assert.ok((await verifyXmlStream(streamOf(signed, 777), withDtd)).valid);
        }
        for (const [content, message] of [
            ["", /Document is empty/],
            ["<d>", /Premature end of data/],
            [`<d>${"x".repeat(10_000)}</e>`, /mismatch/],
            ['<?xml version="1.0" encoding="ISO-8859-2"?><d/>', /must be UTF-8 or UTF-16 with a byte order mark, not ISO-8859-2/],
            [Buffer.concat([utf16le("<d/>"), Buffer.of(0x20)]), /not valid UTF-16/],
            [utf16le('<?xml version="1.0" encoding="utf-8"?><d/>'), /are UTF-16, but it says that they are utf-8/]
        ] as const) {
            const xml = documentWith(content);
            await refusesToSign(xml, options, message);
        }
    });

    test("finishes the steps of a reference in order", () => {
        assert.equal(signedContent(signBase64(toBase64(toBase64("<b  x='1'/>")), BASE64, C14N)), '<b x="1"></b>');
        // neither the base64 nor the XML in it is complete
        assert.throws(() => signBase64(`${toBase64("<b>")}QQ`, C14N), /not valid base64: it is incomplete/);
    });

    test("decodes the text of what XPath gives, but not the markup that a canonicalization does", async () => {
        const withoutB = xpathElement("not(ancestor-or-self::b)");
        for (const transforms of [
            [withoutB, BASE64],
            [C14N, withoutB, BASE64]
        ]) {
            const xml = `<r><a Id="x"><b>zzz</b>aG<!-- -->Vs</a>${signatureWith({ uri: "#x", transforms, signed: "hel" })}</r>`;
            assert.deepEqual(await verifyEverywhere(xml, { allowXPath: true }), [{ uri: "#x", names: [], content: "hel" }], transforms.join(" "));
        }
        const octets = `<r><a Id="x">aGVs</a>${signatureWith({ uri: "#x", transforms: [C14N, BASE64], signed: "hel" })}</r>`;
        assert.match((await verifyEverywhere(octets)) as string, /not valid base64/);
    });
});

describe("enveloped-signature (6.6.4)", () => {
    // Everything in such a signature could be replaced, because it would only cover what is around the document element.
    test("rejects a signature that is the document element and leaves itself out", async () => {
        for (const transforms of [
            [ENVELOPED_SIGNATURE],
            [ENVELOPED_SIGNATURE, BASE64],
            [xpathElement("not(ancestor-or-self::*[local-name()='Signature'])")],
            [xpathElement(NOT_THIS_SIGNATURE)],
            [filterElement("//*[local-name()='Signature']")]
        ]) {
            const withObject = signatureWith({ uri: "", transforms, signed: "" }).replace("</Signature>", "<Object>anything</Object>$&");
            const betweenOthers = `<?a?>${signatureWith({ uri: "", transforms, signed: "<?a?>\n\n<?b?>" })}<?b?>`;
            for (const xml of [withObject, betweenOthers]) {
                for (const settings of [{}, { allowXPath: true }]) {
                    assert.equal(await verifyEverywhere(xml, settings), 'A transform leaves out all of what the reference "" is to', xml);
                }
            }
        }
    });

    // By the standard, the transform leaves nothing of what is inside its own signature. Here it has no effect on its Objects and KeyInfo.
    test("does nothing to parts of the signature when verifying", () => {
        const object = `<Object xmlns="${DS}" Id="a"><n>1</n></Object>`;
        const withObject = (signed: string, transform: string = ENVELOPED_SIGNATURE) =>
            `<r>${signatureWith({ uri: "#a", transforms: [transform, EXCLUSIVE_C14N], signed }).replace("</Signature>", `${object}$&`)}</r>`;
        const whole = withObject(object);
        assert.deepEqual(verifyHmac(whole), ["r/Signature/Object"]);
        const changed = 'The content of the reference "#a" was changed after it was signed';
        assert.equal(verifyHmac(replace(whole, "<n>1", "<n>2")), changed);
        assert.equal(verifyHmac(withObject("")), changed);
        const leavesNothing = 'A transform leaves out all of what the reference "#a" is to';
        for (const transform of [xpathElement(NOT_THIS_SIGNATURE), filterElement(THIS_SIGNATURE)]) {
            assert.equal(verifyHmac(withObject(object, transform)), leavesNothing);
        }
    });

    test("isn't used to sign parts of the signature", async () => {
        const transforms = [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N];
        for (const [target, content] of [
            [{ id: "x" }, { objects: [{ id: "x", xml: "<n/>" }] }],
            [{ localName: "n", namespaceUri: ANY_NAMESPACE }, { objects: ['<n Id="x"/>'] }],
            [{ id: "x" }, { keyInfo: { id: "x", xml: "<KeyName>k</KeyName>" } }]
        ] as [ReferenceOptions["target"], Partial<SignOptions>][]) {
            const optionsWith = (transforms: TransformUri[]): SignOptions => ({
                privateKey: signerKey,
                ...content,
                references: [...enveloped.references, { target, transforms }],
                idAttributes
            });
            const message = /inside the signature can't have the enveloped-signature transform/;
            await refusesToSign("<r/>", optionsWith(transforms), message);
            assert.ok(verifyXml(signXml("<r/>", optionsWith([EXCLUSIVE_C14N])), { key: { publicKey: signerCertificate }, idAttributes }).valid);
        }
        const beside = signTarget('<r><a Id="a"/></r>', { id: "a" }, transforms);
        assert.deepEqual(verify(beside, trusted.key), ["r/a"]);
    });
});

describe("order of transforms", () => {
    test("rejects transforms in an order that makes no sense when signing", () => {
        for (const [transforms, message] of [
            [[C14N, ENVELOPED_SIGNATURE], /enveloped-signature has to come before any canonicalization: /],
            [[BASE64, ENVELOPED_SIGNATURE, C14N], /enveloped-signature has to come before/],
            [["urn:x", ENVELOPED_SIGNATURE], /Unsupported transforms: urn:x, /]
        ] as [TransformUri[], RegExp][]) {
            const options = { ...hmacKey, references: [{ target: "root" as const, transforms }] };
            assert.throws(() => signXml("<r/>", options), { name: "XmlSignatureError", message });
        }
    });

    // some verifiers digest what was left out then
    test("only signs with one canonicalization after what leaves something out, but verifies any number", () => {
        const namespaces = { ds: DS };
        for (const omission of [
            ENVELOPED_SIGNATURE,
            { algorithm: XPATH, xpath: NO_SIGNATURES, namespaces },
            { algorithm: XPATH_FILTER, xpath: "//ds:Signature", namespaces }
        ]) {
            const signWith = (...steps: TransformUri[]) =>
                signXml("<r>aGVsbG8=</r>", { ...hmacKey, prefix: "ds", references: [{ target: "document", transforms: [omission, ...steps] }] });
            for (const steps of [[], [C14N], [EXCLUSIVE_C14N_WITH_COMMENTS]]) {
                assert.deepEqual(verifyHmac(signWith(...steps)), ["(document)"]);
            }
            for (const steps of [[C14N, C14N], [BASE64]]) {
                assert.throws(() => signWith(...steps), /Only one canonicalization can follow/, steps.join(" "));
            }
            // the digest is the same
            const signed = signWith(EXCLUSIVE_C14N);
            const twice = replace(signed, "</ds:Transforms>", `<ds:Transform Algorithm="${C14N}"/></ds:Transforms>`);
            assert.deepEqual(verifyHmac(resign(twice, ["ds"])), ["(document)"]);
        }
    });

    test("rejects what has no clear meaning after a canonicalization when verifying", async () => {
        const tooLate = /enveloped-signature has to come before any canonicalization/;
        const noMeaning = /here\(\) has no meaning after a canonicalization/;
        const noSignatures = xpathElement(NO_SIGNATURES);
        for (const [transforms, message] of [
            [[C14N, ENVELOPED_SIGNATURE], tooLate],
            [[C14N, ENVELOPED_SIGNATURE, xpathElement("not(ancestor-or-self::b)")], tooLate],
            [[C14N, ENVELOPED_SIGNATURE, xpathElement("not(ancestor-or-self::ds:Signature[@Id='s'])")], tooLate],
            [[noSignatures, C14N, ENVELOPED_SIGNATURE], tooLate],
            [[C14N, noSignatures, BASE64, ENVELOPED_SIGNATURE], tooLate],
            [[C14N, xpathElement(NOT_THIS_SIGNATURE)], noMeaning],
            [[C14N, xpathElement(NOT_THIS_SIGNATURE.replaceAll("ds:Signature", "r"))], noMeaning],
            [[C14N, filterElement(THIS_SIGNATURE)], noMeaning],
            [[C14N, filterElement("//b", THIS_SIGNATURE)], noMeaning],
            [[C14N, xpathElement("not(ancestor-or-self::a[@xml:lang='en'])")], /XPath can't test xml:\* attributes after a canonicalization/],
            [[BASE64, noSignatures], /Unsupported transforms/],
            [[C14N, BASE64, noSignatures], /Unsupported transforms/]
        ] as const) {
            const xml = `<r>${signatureWith({ uri: "", transforms: [...transforms], signed: "<r></r>" })}</r>`;
            assert.match((await verifyEverywhere(xml, { allowXPath: true })) as string, message, transforms.join(" "));
        }
    });
});

describe("XPath after a canonicalization", () => {
    test("accepts XPath after a canonicalization", async () => {
        const noSignatures = xpathElement(NO_SIGNATURES);
        const document = (signature: string) => `<r xmlns:p="urn:p"><b/><!-- c -->${signature}</r>`;
        const inclusive = '<r xmlns:p="urn:p"><b></b></r>';
        const exclusive = "<r><b></b></r>";
        for (const [uri, transforms, signed] of [
            // as in invoices of TicketBAI
            ["", [C14N, ENVELOPED_SIGNATURE, noSignatures], inclusive],
            // as in trusted lists of the EU
            ["", [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N, noSignatures], exclusive],
            ["", [C14N, noSignatures], inclusive],
            ["", [C14N, filterElement("//ds:Signature")], inclusive],
            ["", [C14N, noSignatures, EXCLUSIVE_C14N], exclusive],
            // what XPath gives is canonicalized without comments, if nothing follows
            ["#xpointer(/)", [C14N_WITH_COMMENTS, noSignatures], inclusive],
            ["#xpointer(/)", [C14N_WITH_COMMENTS, noSignatures, C14N_WITH_COMMENTS], '<r xmlns:p="urn:p"><b></b><!-- c --></r>']
        ] as [string, string[], string][]) {
            const xml = document(signatureWith({ uri, transforms, signed }));
            assert.deepEqual(await verifyEverywhere(xml), [{ uri, names: ["r"], content: signed }], `${uri} ${transforms.join(" ")}`);
        }
        // it still needs allowXPath for anything but the signature
        const transforms = [C14N, xpathElement(`${NO_SIGNATURES} and not(ancestor-or-self::b)`)];
        const partial = document(signatureWith({ uri: "", transforms, signed: '<r xmlns:p="urn:p"></r>' }));
        assert.match((await verifyEverywhere(partial)) as string, /leaves out an element b, which is not accepted unless allowXPath is set/);
        assert.ok(Array.isArray(await verifyEverywhere(partial, { allowXPath: true })));
    });

    test("doesn't see what is around the signed element", async () => {
        const withoutB = xpathElement("not(ancestor-or-self::b)");
        const signed = '<a Id="x"><c></c></a>';
        const document = (...transforms: string[]) => `<b><a Id="x"><b/><c/></a>${signatureWith({ uri: "#x", transforms, signed })}</b>`;
        const late = document(EXCLUSIVE_C14N, withoutB);
        assert.deepEqual(await verifyEverywhere(late, { allowXPath: true }), [{ uri: "#x", names: ["b", "a"], content: signed }]);
        const early = document(withoutB, EXCLUSIVE_C14N);
        assert.match((await verifyEverywhere(early, { allowXPath: true })) as string, /leaves out all of what the reference "#x" is to/);
    });

    // as in signatures of @firma, which have the same transforms for it as for the document
    test("leaves out nothing of an Object in the signature", async () => {
        const signed = `<Object xmlns="${DS}" Id="o">1</Object>`;
        for (const transform of [xpathElement(NO_SIGNATURES), filterElement("//ds:Signature")]) {
            const signature = signatureWith({ uri: "#o", transforms: [C14N, ENVELOPED_SIGNATURE, transform], signed });
            const xml = replace(signature, "</Signature>", '<Object Id="o">1</Object></Signature>');
            assert.deepEqual(await verifyEverywhere(xml), [{ uri: "#o", names: ["Signature", "Object"], content: signed }]);
        }
    });
});
