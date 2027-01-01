// Limits of what canonicalization takes.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { CANONICALIZATION, canonicalizeXml, canonicalizeXmlStream, NAMESPACES, signXml, TRANSFORM } from "../../src/index.ts";
import type { CanonicalizationUri } from "../../src/index.ts";
import { hmacKey, resigned, verifyHmac } from "../support/by-hand.ts";
import { signatureIn } from "../support/documents.ts";
import { outcomes } from "../support/everywhere.ts";
import { canonicalize, MB, readAll, secret, streamOf, idAttributes } from "../support/helpers.ts";
import { inMemoryAndStreamed, many, manyNamespaces, referencesTo, tooComplex } from "../support/limits.ts";

const { C14N, C14N_11, EXCLUSIVE_C14N } = CANONICALIZATION;

describe("long input", () => {
    test("canonicalizes with a long PrefixList", () => {
        const n = 20_000;
        const prefixes = Array.from({ length: n }, (_, i) => `p${i}`);
        assert.equal(canonicalize(`<a>${"<b/>".repeat(n)}</a>`, EXCLUSIVE_C14N, prefixes), `<a>${"<b></b>".repeat(n)}</a>`);
        const list = `<ec:InclusiveNamespaces xmlns:ec="${NAMESPACES.ec}" PrefixList="${prefixes.join(" ")}"></ec:InclusiveNamespaces>`;
        assert.deepEqual(resigned("</CanonicalizationMethod>", `${list}</CanonicalizationMethod>`), ["r/a"]);
    });
});

describe("limit of work", () => {
    test("limits the start tags of what many references sign, and what those inherit", async () => {
        const references = 100;
        const count = 10_000;
        const elements = many(references, i => `<a Id="i${i}"/>`);
        const unchanged = `<b>${elements}</b>`;
        const namespaces = manyNamespaces(count);
        const attributes = many(count, i => ` xml:n${i}="${i}"`);
        const signWith = (...algorithms: CanonicalizationUri[]) =>
            signXml(`<r>${unchanged}<s/></r>`, {
                secret,
                references: referencesTo(references, algorithms),
                location: { element: { localName: "s", namespaceUri: null }, position: "append" },
                idAttributes
            });
        // needs no key: the signature only covers the elements
        const added = `<b${namespaces}>${elements}</b>`;
        const signed = signWith(C14N);
        const exclusive = signWith(EXCLUSIVE_C14N);
        // 6 times as long in canonical form
        const quotes = '"'.repeat(250_000);
        for (const xml of [
            signWith(C14N_11).replace(unchanged, added),
            signed.replace(unchanged, `<b${attributes}>${elements}</b>`),
            // each signed element has other elements around it
            signed.replace(unchanged, `<b${namespaces}>${many(references, i => `<w xmlns:w="u:${i}"><a Id="i${i}"/></w>`)}</b>`),
            // the namespaces of a signed element count for those in it
            signed.replace(unchanged, `<b>${many(references, i => `<a Id="i${i}"${i === 0 ? namespaces : ""}>`)}${"</a>".repeat(references)}</b>`),
            signed.replace(unchanged, `<b xml:n='${quotes}'>${elements}</b>`),
            // one element has all of the IDs
            exclusive.replace(unchanged, `<a${many(references, i => ` xmlns:n${i}="u:${i}" n${i}:Id="i${i}"`)} q='${quotes}'/>`)
        ]) {
            const ofOne = Array.from({ length: references }, (_, i) => ({ localName: "Id", namespaceUri: `u:${i}` }));
            assert.match(verifyHmac(xml, { idAttributes: ["Id", ...ofOne] }) as string, tooComplex);
        }
        for (const actual of await outcomes(signed.replace(unchanged, added), hmacKey, {}, 64 * 1024)) {
            assert.match(actual as string, tooComplex);
        }
        assert.throws(
            () => signXml(signed.replace(unchanged, added), { secret, references: referencesTo(references, [C14N]), idAttributes }),
            tooComplex
        );
        const fewer = `<b${manyNamespaces(2000)}>${elements}</b>`;
        assert.match(verifyHmac(signed.replace(unchanged, fewer)) as string, /was changed/);
        // inherits nothing
        const paths = Array(references).fill("r/b/a");
        assert.deepEqual(await outcomes(exclusive.replace(unchanged, added), hmacKey, {}, 64 * 1024), Array(3).fill(paths));
    });

    test("limits what canonicalization writes for a document", async () => {
        const elements = (count: number) => many(count, i => `<a Id="i${i}"/>`);
        // 6 bytes become 2 KB for each reference
        const content = `<b xmlns:p="u:${"x".repeat(2000)}">${"<p:c/>".repeat(100_000)}</b>`;
        const nest = (count: number) => elements(count).replaceAll("/>", ">") + content + "</a>".repeat(count);
        const optionsFor = (count: number, transforms: CanonicalizationUri[]) => ({
            secret,
            references: referencesTo(count, transforms),
            idAttributes
        });
        for (const options of [optionsFor(100, [EXCLUSIVE_C14N]), optionsFor(1, [EXCLUSIVE_C14N]), optionsFor(1, [C14N, EXCLUSIVE_C14N])]) {
            const { length } = options.references;
            // needs no key: nothing says where the signed elements have to be
            const xml = signXml(`<r>${elements(length)}</r>`, options).replace(elements(length), nest(length));
            for (const result of await inMemoryAndStreamed(xml, hmacKey)) {
                assert.match(result as string, tooComplex);
            }
            assert.throws(() => signXml(`<r>${nest(length)}</r>`, options), tooComplex);
        }
    });

    // what a document costs that isn't in its canonical form
    test("counts the work of comparing, resolving and looking up what is long", async () => {
        const x = "x".repeat(2000);
        const signed = (xml: string, ...transforms: (CanonicalizationUri | typeof TRANSFORM.BASE64)[]) =>
            signXml(xml, { secret, references: Array.from({ length: 100 }, () => ({ target: { id: "a" }, transforms })), idAttributes });

        // 100 parsers for the content of the same element
        const inner = Buffer.from(`<r xmlns:p="u:${x}">${"<p:x/>".repeat(2500)}</r>`).toString("base64");
        const nested = signed('<r><a Id="a">PHIvPg==</a></r>', TRANSFORM.BASE64, EXCLUSIVE_C14N).replace("PHIvPg==", inner);
        const bases = signed('<r xml:base="_"><b xml:base="x"><a Id="a"/></b></r>', C14N_11).replace("_", "../a/".repeat(60_000));
        // here() is looked up in all of the ancestors
        const deep = signed('<r><a Id="a"/>_</r>', EXCLUSIVE_C14N).replace(/(<CanonicalizationMethod Algorithm=)"[^"]*"/, `$1"${C14N}"`);
        const signature = signatureIn(deep);
        const steps = Array(85).fill("ancestor-or-self::p:a").join("|");
        const xpath = `<Transform Algorithm="${TRANSFORM.XPATH}"><XPath>not(${steps})</XPath></Transform>`;
        const around = `<n xmlns:p="u:p">${"<n>".repeat(245)}${signature.replaceAll("<Transforms>", `<Transforms>${xpath}`)}${"</n>".repeat(246)}`;
        const expressions = deep.replace(signature, "").replace("_", around);
        for (const xml of [nested, bases, expressions]) {
            for (const result of await inMemoryAndStreamed(xml, hmacKey)) {
                assert.match(result as string, tooComplex);
            }
        }

        // namespaces that only differ at the end
        const namespaces = many(250, i => ` xmlns:p${i}="u:${x}${i}"`);
        const attributes = many(100_000, i => ` p${i % 250}:n${i}=""`);
        assert.throws(() => canonicalizeXml(`<r${namespaces}>${`<e${attributes}/>`.repeat(2)}</r>`, { algorithm: C14N }), tooComplex);
    });
});

describe("limit of memory", () => {
    test("counts the memory for xml:base values only while they are joined", () => {
        const count = 20;
        const xml = `<r xml:base="${"a/".repeat(150_000)}">${" ".repeat(1_000_000)}${many(count, i => `<a Id="i${i}"/>`)}</r>`;
        const signed = signXml(xml, { secret, references: referencesTo(count, [C14N_11]), idAttributes });
        assert.deepEqual(verifyHmac(signed), Array(count).fill("r/a"));
    });

    test("limits the canonical form of a single entity", async () => {
        const elements = "<p:x/>".repeat(10_000);
        const documentWith = (count: number) =>
            `<!DOCTYPE r [<!ENTITY e "${elements}"><!ENTITY f "${"&e;".repeat(count)}">]>` +
            `<r xmlns:p="u:${"x".repeat(2000)}"><!--${" ".repeat(5 * MB)}-->&f;</r>`;
        const canonicalizeStream = (xml: string) => readAll(canonicalizeXmlStream(streamOf(xml), { algorithm: EXCLUSIVE_C14N, allowDtd: true }));
        assert.ok((await canonicalizeStream(documentWith(4))).length > 80_000_000);
        await assert.rejects(canonicalizeStream(documentWith(6)), /too much memory/);
    });
});
