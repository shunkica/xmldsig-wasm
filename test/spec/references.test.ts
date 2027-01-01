// XMLDSig 1.1, section 4.4.3: what a Reference refers to, and section 5.1: the Manifest.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { DIGEST, NAMESPACES, signXml, TRANSFORM } from "../../src/index.ts";
import { resigned, signatureWith, SIGNED, verifyHmac, xpathElement } from "../support/by-hand.ts";
import { signTarget, variant } from "../support/documents.ts";
import { verifyEverywhere } from "../support/everywhere.ts";
import { enveloped, ENVELOPED_SIGNATURE, EXCLUSIVE_C14N, replace, trusted, verify } from "../support/helpers.ts";

const { BASE64, C14N, C14N_WITH_COMMENTS, EXCLUSIVE_C14N_WITH_COMMENTS } = TRANSFORM;

/** Verifies a signature of the element that refers to it with this URI, with something else before it. */
const verifyReference = (element: string, uri: string, before = "") =>
    verifyHmac(`<r>${before}${element}${signatureWith({ uri, signed: element })}</r>`);

describe("URI attribute (4.4.3.1)", () => {
    test("only accepts references into the document, and XPointers to all of it or to an ID", () => {
        for (const [message, uris] of [
            [
                /Unsupported Reference URI/,
                [
                    "#",
                    // something outside of the document, with a fragment
                    " #a",
                    "a#",
                    "0#a",
                    "?#a",
                    "//0#a",
                    "0:#a",
                    "a.xml#a",
                    "a#xpointer(/)",
                    "a.xml#xpointer(id('a'))",
                    // not one ID
                    "#xpointer(id(''))",
                    "#xpointer(id('a b'))",
                    "#xpointer(id('a%20b'))",
                    "#xpointer(id(' a'))",
                    "#xpointer(id('a')|id('b'))",
                    // not the syntax for an ID
                    "#xpointer(id(a))",
                    "#xpointer(id('a&quot;))",
                    "#xpointer(id('^a'))",
                    "#xpointer( id('a'))",
                    // other parts of the document
                    "#xpointer()",
                    "#xpointer(//a)",
                    "#xpointer(/r)",
                    "#xpointer(id('a')/b)",
                    "#xpointer(id('a'))/b",
                    // other ways to write an XPointer
                    "#xpointer(/)xpointer(/)",
                    "#xmlns(p=urn:p)xpointer(/)",
                    "#xpointer%28/%29",
                    "#element(a)",
                    "#element(/1)"
                ]
            ],
            [/something outside of the document, which has to be given/, ["a", "?x=1", " ", "http://localhost/"]],
            [/doesn't contain the signed element/, ["#A", "# a", "#a ", "#a#a", "#a%00", "#%ff"]]
        ] as const) {
            for (const uri of uris) {
                assert.match(resigned('URI="#a"', `URI="${uri}"`) as string, message, uri);
            }
        }
    });

    test("only accepts a Reference without a URI if the application says what it is to, and only one", () => {
        const references = [{ uri: null, target: "root" }] as const;
        const { signed, publicKey } = variant("missing-uri");
        assert.equal(
            verify(signed, { publicKey }),
            "A Reference without a URI is not accepted, unless the option references says what it stands for"
        );
        const twice = signed.replace(/<ds:Reference>.*<\/ds:Reference>/, "$&$&");
        assert.equal(verify(twice, { publicKey }, { references }), "SignedInfo has more than one Reference without a URI");
        assert.deepEqual(verify(replace(signed, "<?before pi?>", "<?other?>"), { publicKey }, { references }), ["root"]);
        for (const changed of [
            replace(signed, "World", "world"),
            replace(signed, "<root>", '<root a="">'),
            `${replace(signed, "<root>", "<x><root>")}</x>`
        ]) {
            assert.match(verify(changed, { publicKey }, { references }) as string, /was changed after it was signed/);
        }
    });
});

describe("the whole document (4.4.3.3)", () => {
    test("protects everything but comments if the whole document is signed", () => {
        const signed = signXml("<?pi before?>\n<r/>\n<?pi after?>", {
            ...enveloped,
            references: [{ target: "document", transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N] }]
        });
        for (const xml of [signed, `<!-- -->${signed}<!-- -->`, `<?xml version="1.0"?>\n${signed}\n`]) {
            assert.deepEqual(verify(xml, trusted.key), ["(document)"]);
        }
        for (const xml of [
            `<?xml-stylesheet href="x"?>${signed}`,
            `${signed}<?pi?>`,
            replace(signed, "after", "changed"),
            replace(signed, "<?pi before?>", ""),
            `<x>${signed}</x>`
        ]) {
            assert.match(verify(xml, trusted.key) as string, /reference "" was changed/, xml);
        }
    });
});

describe("IDs (4.4.3.3)", () => {
    test("finds an ID in each of the attributes that hold them, as it is written", () => {
        for (const [element, uri] of [
            ['<a xml:id="a"></a>', "#a"],
            ['<a ID="b" Id="a"></a>', "#a"],
            [`<a Id="a'&quot;b"></a>`, "#a'&quot;b"]
        ]) {
            assert.deepEqual(verifyReference(element, uri), ["r/a"], element);
        }
        assert.match(verifyReference('<a iD="a"></a>', "#a") as string, /doesn't contain the signed element/);
    });

    test("understands percent-encoded IDs, and those with a percent sign", () => {
        const element = '<a Id="šifra"></a>';
        assert.deepEqual(verifyReference(element, "#%C5%A1ifra"), ["r/a"]);
        for (const other of ["šifra", "%C5%A1ifra"]) {
            assert.match(
                verifyReference(element, "#%C5%A1ifra", `<a Id="${other}"/>`) as string,
                /more than one element with the signed ID "%C5%A1ifra" or "šifra"/
            );
        }
        // it is only decoded once
        assert.match(verifyReference(element, "#%25C5%25A1ifra") as string, /doesn't contain the signed element/);

        // an ID is also found as it is written in the URI, and that is how it is signed
        for (const id of ["šifra", "50%", "a%20b", "%61", "%C5"]) {
            const signed = signTarget(`<r><a Id="${id}">1</a></r>`, { id }, [EXCLUSIVE_C14N]);
            assert.ok(signed.includes(`<Reference URI="#${id}">`), signed);
            assert.deepEqual(verify(signed, trusted.key), ["r/a"], id);
        }
    });
});

describe("XPointers (4.4.3.3)", () => {
    const element = '<a xmlns:p="urn:p" Id="x"><!-- 1 -->2</a>';
    const withoutComments = element.replace("<!-- 1 -->", "");
    const document = (signature: string) => `<!-- 0 --><r xmlns:p="urn:p"><a Id="x"><!-- 1 -->2</a>${signature}</r><!-- 3 -->`;

    test("an XPointer with an ID finds one element, like other references", async () => {
        const xml = (uri: string, before = "") => `<r>${before}${SIGNED}${signatureWith({ uri, signed: SIGNED })}</r>`;
        const uri = "#xpointer(id('a'))";
        assert.deepEqual(await verifyEverywhere(xml(uri)), [{ uri, names: ["r", "a"], content: SIGNED }]);
        assert.match((await verifyEverywhere(xml(uri, '<b Id="a"/>'))) as string, /more than one element with the signed ID "a"/);
        assert.match((await verifyEverywhere(xml("#xpointer(id('b'))"))) as string, /doesn't contain the signed element "#xpointer\(id\('b'\)\)"/);
    });

    test("XPointers select the same as other references, but keep the comments", async () => {
        const withoutNamespace = (xml: string) => xml.replace(' xmlns:p="urn:p"', "");
        const whole = document("").replace("--><r", "-->\n<r").replace("r><!--", "r>\n<!--");
        const wholeWithoutComments = document("").replace(/<!--.*?-->/g, "");
        for (const [uri, transforms, names, signed] of [
            ["#xpointer(id('x'))", [C14N_WITH_COMMENTS], ["r", "a"], element],
            ["#xpointer(id(&quot;x&quot;))", [C14N_WITH_COMMENTS], ["r", "a"], element],
            ["#xpointer(id('x'))", [EXCLUSIVE_C14N_WITH_COMMENTS], ["r", "a"], withoutNamespace(element)],
            ["#xpointer(id('x'))", [C14N], ["r", "a"], withoutComments],
            ["#xpointer(id('x'))", [], ["r", "a"], withoutComments],
            ["#xpointer(id('x'))", [C14N_WITH_COMMENTS, EXCLUSIVE_C14N], ["r", "a"], withoutNamespace(withoutComments)],
            ["#x", [C14N_WITH_COMMENTS], ["r", "a"], withoutComments],
            ["#xpointer(/)", [ENVELOPED_SIGNATURE, C14N_WITH_COMMENTS], ["r"], whole],
            ["#xpointer(/)", [ENVELOPED_SIGNATURE], ["r"], wholeWithoutComments],
            ["", [ENVELOPED_SIGNATURE, C14N_WITH_COMMENTS], ["r"], wholeWithoutComments]
        ] as [string, string[], string[], string][]) {
            assert.deepEqual(
                await verifyEverywhere(document(signatureWith({ uri, transforms, signed }))),
                [{ uri: uri.replaceAll("&quot;", '"'), names, content: signed }],
                `${uri} ${transforms.join(" ")}`
            );
        }
        // the text of an element goes on after a comment
        const encoded = `<r><a Id="x">aG<!-- 1 -->Vs</a>${signatureWith({ uri: "#xpointer(id('x'))", transforms: [BASE64], signed: "hel" })}</r>`;
        assert.deepEqual(await verifyEverywhere(encoded), [{ uri: "#xpointer(id('x'))", names: [], content: "hel" }]);
    });

    test("verifies references to the same element with and without its comments", async () => {
        const references = [
            { uri: "#x", signed: withoutComments },
            { uri: "#xpointer(id('x'))", signed: element },
            { uri: "#x", signed: withoutComments }
        ];
        const signature = signatureWith(...references.map(reference => ({ ...reference, transforms: [C14N_WITH_COMMENTS] })));
        assert.deepEqual(
            await verifyEverywhere(document(signature)),
            references.map(({ uri, signed }) => ({ uri, names: ["r", "a"], content: signed }))
        );
    });

    test("notices changes of comments that are signed, and only of those", async () => {
        const xml = document(signatureWith({ uri: "#xpointer(id('x'))", transforms: [C14N_WITH_COMMENTS], signed: element }));
        for (const comment of ["<!-- 2 -->", ""]) {
            assert.match((await verifyEverywhere(replace(xml, "<!-- 1 -->", comment))) as string, /was changed/);
        }
        assert.ok(Array.isArray(await verifyEverywhere(replace(xml, "<!-- 0 -->", ""))));
    });

    test("leaves out the comments in what XPath and enveloped-signature leave out", async () => {
        const signed = "<r><!-- 1 --><!-- 4 --></r>";
        const signature = signatureWith({
            uri: "#xpointer(/)",
            transforms: [ENVELOPED_SIGNATURE, xpathElement("not(ancestor-or-self::a)"), EXCLUSIVE_C14N_WITH_COMMENTS],
            signed
        });
        const xml = `<r><!-- 1 --><a><!-- 2 --><b/><!-- 3 --></a><!-- 4 -->${replace(signature, "<SignatureValue", "<!-- 5 --><SignatureValue")}</r>`;
        assert.deepEqual(await verifyEverywhere(xml, { allowXPath: true }), [{ uri: "#xpointer(/)", names: ["r"], content: signed }]);
    });
});

describe("Manifest (5.1)", () => {
    test("leaves the references of a Manifest to the application", () => {
        const manifest =
            `<Manifest xmlns="${NAMESPACES.ds}" Id="m"><Reference URI="#a"><DigestMethod Algorithm="${DIGEST.SHA256}"></DigestMethod>` +
            "<DigestValue>AAAA</DigestValue></Reference></Manifest>";
        const signature = signatureWith({ uri: "#m", signed: manifest });
        const xml = `<r>${SIGNED}${replace(signature, "</Signature>", `<Object>${manifest}</Object></Signature>`)}</r>`;
        assert.deepEqual(verifyHmac(xml), ["r/Signature/Object/Manifest"]);
        assert.match(verifyHmac(replace(xml, "AAAA", "AAAB")) as string, /was changed/);
    });
});
