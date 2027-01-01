// Limits for transforms.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { signXml, TRANSFORM, verifyXml, verifyXmlStream } from "../../src/index.ts";
import { hmacKey, signatureWith, verifyHmac, xpathElement } from "../support/by-hand.ts";
import type { Reference } from "../support/by-hand.ts";
import { refusesToSign } from "../support/documents.ts";
import { external } from "../support/everywhere.ts";
import { ENVELOPED_SIGNATURE, EXCLUSIVE_C14N, MB, outcome, secret, signStream, streamOf, verify, idAttributes } from "../support/helpers.ts";
import { many, manyNamespaces, referencesTo } from "../support/limits.ts";
import { details, optionsFor, permissive, publicKeyOnly, xpathTransform } from "../support/xpath.ts";

const { BASE64, C14N } = TRANSFORM;

describe("number of transforms", () => {
    test("limits the number of transforms of a reference", () => {
        const sign = (count: number) =>
            signXml('<r><a Id="i0"/></r>', { secret, references: referencesTo(1, Array(count).fill(C14N)), idAttributes });
        assert.deepEqual(verifyHmac(sign(100)), ["r/a"]);
        assert.throws(() => sign(101), /can't have more than 100 transforms/);

        const xpath = xpathElement("not(ancestor-or-self::ds:Signature)");
        const inDocument = (count: number) =>
            verifyHmac(`<r>${signatureWith({ uri: "", transforms: [C14N, ...Array<string>(count - 1).fill(xpath)], signed: "<r></r>" })}</r>`);
        const outside = (count: number) =>
            verifyHmac(signatureWith({ uri: "x", transforms: Array<string>(count).fill(C14N), signed: "<a></a>" }), external({ x: "<a/>" }));
        assert.deepEqual(inDocument(100), ["(document)"]);
        assert.deepEqual(outside(100), [""]);
        for (const verifyWith of [inDocument, outside]) {
            assert.match(verifyWith(101) as string, /A Reference has more than 100 transforms/);
        }
    });

    test("canonicalizes several times however long a text is", async () => {
        const options = { secret, references: [{ target: { id: "1" }, transforms: [EXCLUSIVE_C14N, C14N] }], idAttributes };
        // libxml2 has a limit of 10 MB for a text in one piece, which would apply if what is canonicalized was parsed again
        const xml = `<r><a Id="1">${"y".repeat(11 * MB)}</a></r>`;
        const signed = await signStream(streamOf(xml), options);
        assert.equal(signed, signXml(xml, options));
        assert.ok((await verifyXmlStream(streamOf(signed), { key: hmacKey, idAttributes })).valid);
    });
});

describe("XPath", () => {
    test("limits what is compared for many expressions", () => {
        const conditions = `not(${Array(80).fill("ancestor-or-self::a").join("|")})`;
        const xml = `<r>${'<b xml:a=""/>'.repeat(100_000)}</r>`;
        assert.throws(() => signXml(xml, optionsFor([...Array(20).fill(xpathTransform(conditions)), ENVELOPED_SIGNATURE])), /too complex/);
    });

    test("limits the paths of elements that are left out", async () => {
        const depth = 200;
        const nest = (content: string) => `${"<n>".repeat(depth)}${content}${"</n>".repeat(depth)}`;
        const documentWith = (count: number) => `<r>${nest(`<s Id="s0">${"<a/>".repeat(count)}</s>`)}</r>`;
        const options = optionsFor([], { references: [{ target: { id: "s0" }, transforms: [xpathTransform("not(ancestor-or-self::a)")] }] });
        const signed = signXml(documentWith(1000), options);
        assert.equal(details(signed, permissive).omitted.length, 1000);
        await refusesToSign(documentWith(10_000), options, /too complex/, "accepted 10,000 paths");
        // what is left out can be changed afterwards
        const more = signed.replaceAll("<a/></s>", `${"<a/>".repeat(9001)}</s>`);
        assert.match(verify(more, publicKeyOnly, { allowXPath: true }) as string, /too complex/);
    });
});

describe("base64", () => {
    const transforms = [BASE64, EXCLUSIVE_C14N];

    test("limits the memory of all parsers that are open at the same time", () => {
        const namespaces = manyNamespaces(40_000, () => "u:");
        // libxml2 only parses the tag once more follows it
        const text = Buffer.from(`<d><e${namespaces}>${"x".repeat(20_000)}</e></d>`).toString("base64");
        const xml = `<r><!--${" ".repeat(9_000_000)}--><a Id="a">${text}</a></r>`;
        const signWith = (references: number) =>
            signXml(xml, { secret, references: Array(references).fill({ target: { id: "a" }, transforms }), idAttributes });
        assert.match(signWith(5), /<Signature /);
        assert.throws(() => signWith(25), /too much memory/);
    });

    test("releases the memory of parsers that follow one another", () => {
        const longNames = manyNamespaces(260, i => `u:${i}${"x".repeat(2000)}`);
        for (const content of [`<d>${"x".repeat(300_000)}</d>`, `<d${longNames}/>`]) {
            const text = Buffer.from(content).toString("base64");
            const xml = `<r>${many(100, i => `<a Id="i${i}">${text}</a>`)}</r>`;
            const signed = signXml(xml, { secret, references: referencesTo(100, transforms), idAttributes });
            assert.equal((verifyHmac(signed) as string[]).length, 100);
        }
    });
});

describe("content outside of the document", () => {
    test("verifies and gives content of any size", async () => {
        // more than is kept in memory of a document
        const large = Buffer.alloc(120 * 1024 * 1024, "a");
        const signature = signatureWith({ uri: "small", signed: "1" }, { uri: "large", signed: large });
        const options = {
            key: hmacKey,
            externalContent: new Map([
                ["small", Buffer.from("1")],
                ["large", large]
            ])
        };
        assert.ok((await web.verifyXml(signature, options)).valid);
        const streamed = await verifyXmlStream(streamOf(signature), options);
        assert.ok(streamed.valid);
        let size = 0;
        for await (const chunk of streamed.references[1].getSignedContent()) {
            size += chunk.length;
        }
        assert.equal(size, large.length);
    });

    test("limits the work for content that many references have", () => {
        /** Refers to the same content several times. */
        const repeated = (count: number, content: string | Buffer, transforms: string[], signed: string | Buffer) =>
            outcome(
                verifyXml(signatureWith(...Array<Reference>(count).fill({ uri: "x", transforms, signed })), {
                    key: hmacKey,
                    ...external({ x: content })
                })
            );
        const document = `<a>${"<b/>".repeat(1_000_000)}</a>`;
        const canonical = document.replaceAll("<b/>", "<b></b>");
        assert.deepEqual(repeated(1, document, [EXCLUSIVE_C14N], canonical), [""]);
        assert.match(repeated(20, document, [EXCLUSIVE_C14N], canonical) as string, /too complex/);

        const octets = Buffer.alloc(3_000_000, "a");
        assert.match(repeated(100, octets, [], octets) as string, /too complex/);

        // as much as for text in the document
        const spaced = Buffer.alloc(2_000_000, "A A A A ");
        const decoded = Buffer.from(spaced.toString(), "base64");
        assert.equal((repeated(10, spaced, [BASE64], decoded) as string[]).length, 10);
        assert.match(repeated(15, spaced, [BASE64], decoded) as string, /too complex/);
    });

    test("gives the content of a reference that needs the budget of all the others", async () => {
        // on its own, the first file would take too much work to verify
        const uri = `urn:${"x".repeat(2000)}`;
        const count = 65_000;
        const content = `<a xmlns:p="${uri}">${"<p:b/>".repeat(count)}</a>`;
        const signed = `<a>${`<p:b xmlns:p="${uri}"></p:b>`.repeat(count)}</a>`;
        const octets = Buffer.alloc(8_000_000);
        const expanding: Reference = { uri: "expanding", transforms: [EXCLUSIVE_C14N], signed };
        const raw: Reference = { uri: "raw", signed: octets };
        assert.match(
            outcome(verifyXml(signatureWith(expanding), { key: hmacKey, ...external({ expanding: content }) })) as string,
            /"expanding", outside of the document: .* too complex/
        );
        const result = await verifyXmlStream(streamOf(signatureWith(expanding, raw)), {
            key: hmacKey,
            ...external({ expanding: content, raw: octets })
        });
        assert.ok(result.valid);
        let size = 0;
        for await (const chunk of result.references[0].getSignedContent()) {
            size += chunk.length;
        }
        assert.equal(size, signed.length);
    });
});
