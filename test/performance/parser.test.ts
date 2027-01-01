// Limits for parsing a document.

// has to be the first import, like in memory.test.ts
import { usedMemory } from "../support/memory.ts";
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { signXml, verifyXmlStream } from "../../src/index.ts";
import type { XmlStream } from "../../src/index.ts";
import type { ElementNode } from "../../src/parse.ts";
import { withReference } from "../support/documents.ts";
import { outcomes } from "../support/everywhere.ts";
import { readXml, valueOf } from "../support/events.ts";
import {
    enveloped,
    MB,
    outcome,
    publicPem,
    replace,
    signerCertificate,
    signStream,
    streamOf,
    trusted,
    verify,
    withoutKeyInfo
} from "../support/helpers.ts";
import { inMemoryAndStreamed, many, nested, tooComplex } from "../support/limits.ts";

const key = { publicKey: signerCertificate };

describe("names", () => {
    test("limits the length of names, which make a DTD slow", async () => {
        const [longest, longestWithDtd] = ["é".repeat(500), "é".repeat(100)];
        const withDtd = (name: string) => [
            `<!DOCTYPE r [<!ATTLIST ${name} a CDATA "">]><r/>`,
            `<!DOCTYPE r [<!ATTLIST r ${name} CDATA "">]><r/>`,
            `<!DOCTYPE r []><r><${name}/></r>`,
            `<!DOCTYPE r []><r xmlns:p="u:"><p:${name}/></r>`
        ];
        const withoutDtd = (name: string) => [`<r ${name}=""/>`, `<r xmlns:p="u:"><p:${name}/></r>`];
        for (const [documents, message] of [
            [[...withDtd(longestWithDtd), ...withoutDtd(longest)], /doesn't contain the signature/],
            [[...withDtd(`${longestWithDtd}e`), ...withoutDtd(`${longest}e`)], /Name too long/]
        ] as const) {
            for (const xml of documents) {
                for (const actual of await outcomes(xml, { publicKey: publicPem }, { allowDtd: true }, 1000)) {
                    assert.match(actual as string, message, xml.replaceAll("é", "").slice(0, 60));
                }
            }
        }
    });

    test("limits the memory for names", async () => {
        let read = 0;
        /** Elements that all have different names. */
        const documentOf = (count: number): XmlStream =>
            function* () {
                yield Buffer.from("<r>");
                for (read = 0; read < count; read += 1000) {
                    yield Buffer.from(many(1000, i => `<${"n".repeat(20)}${read + i}/>`));
                }
                yield Buffer.from("</r>");
            };
        const count = 4_000_000;
        assert.match(outcome(await verifyXmlStream(documentOf(count), { key })) as string, /too much memory$/);
        assert.ok(read > 200_000 && read < count, String(read));

        assert.ok((await signStream(documentOf(200_000), withoutKeyInfo)).length > 4_000_000);
    });
});

describe("namespace names", () => {
    const longUri = `urn:${"x".repeat(2000)}`;

    /** Reads a document, and keeps its elements. */
    const readAndMeasure = (xml: string) => {
        const elements: ElementNode[] = [];
        const before = usedMemory();
        readXml(xml, { startElement: element => elements.push(element) });
        return { elements, used: usedMemory() - before };
    };

    test("limits the length of namespace URIs, also from a DTD", () => {
        for (const length of [2048, 2049]) {
            const uri = `urn:${"č".repeat((length - 4) >> 1)}${"x".repeat(length % 2)}`;
            for (const xml of [
                `<a><b xmlns:p="urn:p" xmlns:q="${uri}" xmlns=""/></a>`,
                `<!DOCTYPE a [<!ATTLIST b xmlns:p CDATA "${uri}">]><a><b/></a>`,
                `<!DOCTYPE a [<!ENTITY e "${uri}">]><a xmlns="&e;"/>`
            ]) {
                const run = () => readXml(xml, {}, { allowDtd: true });
                if (length === 2048) {
                    run();
                } else {
                    assert.throws(run, /A namespace URI is longer than 2048 bytes/, xml.slice(0, 30));
                }
            }
        }
    });

    test("keeps one copy of a long namespace URI, however many names there are", () => {
        const uri = `${longUri}č`;
        // the first element fills the cache of names
        const xml = `<r${many(5000, i => ` n${i}=""`)}><e xmlns:p="${uri}"${many(20_000, i => ` p:n${i}=""`)}/></r>`;
        const { elements, used } = readAndMeasure(xml);
        assert.ok(elements[1].attributes.every(({ namespaceUri }) => namespaceUri === uri));
        assert.ok(used < 40_000_000, `used ${used} bytes`);
    });

    test("keeps one copy of a long namespace URI even if there are more names than the cache has", () => {
        const count = 4200;
        const declarations = many(count, i => ` xmlns:p${i}="${longUri}${i}"`);
        const attributes = many(count, i => ` p${i}:a=""`);
        const { elements, used } = readAndMeasure(
            `<r${declarations}>${`<e${attributes}/>`.repeat(20)}${many(20_000, i => `<p${i % count}:e/>`)}</r>`
        );
        assert.equal(elements.length, 20_021);
        assert.ok(used < 70_000_000, `used ${used} bytes`);
    });

    test("counts the memory of long namespace URIs", () => {
        // open elements that take most of what a document may keep, which is reached before the memory of libxml2 is
        const open = `<a${many(1300, i => ` b${i}=""`)}>`.repeat(250);
        const documentOf = (count: number, uriOf: (i: number) => string) =>
            `${open}${many(count, i => `<e xmlns="${uriOf(i)}"/>`)}${"</a>".repeat(250)}`;
        readXml(documentOf(8000, () => longUri));
        readXml(documentOf(4000, i => longUri + i));
        assert.throws(() => readXml(documentOf(8000, i => longUri + i)), /too much memory$/);
    });

    test("counts the messages about namespace names that aren't URIs", async () => {
        const signed = signXml("<r><b/></r>", { ...enveloped, ...withReference({ localName: "b", namespaceUri: null }) });
        for (const [name, expected] of [
            ["u:u", ["r/b"]],
            ["é", tooComplex]
        ] as const) {
            const entity = `<a xmlns='${name}'/>`.repeat(500);
            const xml = `<!DOCTYPE r [<!ENTITY e "${entity}">]>${replace(signed, "<r>", `<r>${" ".repeat(2_200_000)}${"&e;".repeat(1200)}`)}`;
            for (const result of await inMemoryAndStreamed(xml, key, { allowDtd: true })) {
                if (expected instanceof RegExp) {
                    assert.match(result as string, expected);
                } else {
                    assert.deepEqual(result, expected);
                }
            }
        }
    });
});

describe("nested elements", () => {
    test("limits how deep elements are nested, also in entities", () => {
        readXml(nested(256));
        readXml(nested(255, "<b/><b/>"));
        assert.throws(() => readXml(nested(257)), /nested more than 256 levels/);
        const filter = { elements: [], subtrees: [], attributes: [] };
        assert.throws(() => readXml("<a>".repeat(100_000), { filter }), /nested more than 256 levels/);
        const withEntity = (depth: number) => `<!DOCTYPE a [<!ENTITY e "${nested(56)}">]>${nested(depth, "&e;")}`;
        readXml(withEntity(200), {}, { allowDtd: true });
        // libxml2 has the same limit there
        assert.throws(() => readXml(withEntity(201), {}, { allowDtd: true }), /Excessive depth/);
    });

    test("accepts as many levels in a signature", () => {
        const signed = signXml('<r><a Id="a"/></r>', { ...enveloped, ...withReference({ id: "a" }) });
        // in r, Signature and KeyInfo
        const verifyWith = (depth: number) => verify(replace(signed, "<KeyInfo>", `<KeyInfo>${nested(depth)}`), trusted.key);
        assert.deepEqual(verifyWith(253), ["r/a"]);
        assert.match(verifyWith(254) as string, /nested more than 256 levels/);
    });
});

describe("attribute values", () => {
    test("limits the length of an attribute value", () => {
        const long = "x".repeat(9_900_000);
        assert.equal(valueOf(long), long);
        assert.throws(() => valueOf("x".repeat(11_000_000)), /Buffer size limit exceeded/);
    });
});

describe("DTDs", () => {
    test("rejects entities and content models that are made to exhaust the parser", () => {
        const entities = (count: number, use: (previous: string) => string) =>
            many(count, i => `<!ENTITY e${i} "${i === 0 ? "x".repeat(100) : use(`&e${i - 1};`)}">`);
        const growing = entities(12, previous => previous.repeat(10));
        const model = `${"(".repeat(5000)}a${")".repeat(5000)}`;
        const amplification = /^Maximum entity amplification factor exceeded/;
        for (const [xml, message] of [
            [`<!DOCTYPE r [${growing}]><r>&e11;</r>`, amplification],
            [`<!DOCTYPE r [${growing}]><r a="&e11;"/>`, amplification],
            // deep, but not large
            [`<!DOCTYPE r [${entities(1000, previous => `<a>${previous}</a>`)}]><r>&e999;</r>`, /^Maximum entity nesting depth exceeded$/],
            [`<!DOCTYPE r [${entities(1000, previous => previous)}]><r a="&e999;"/>`, /^Maximum entity nesting depth exceeded$/],
            ['<!DOCTYPE r [<!ENTITY a "&b;"><!ENTITY b "&a;">]><r>&a;</r>', /^Detected an entity reference loop$/],
            [`<!DOCTYPE r [<!ELEMENT r ${model}>]><r/>`, /depth 257 too deep/]
        ] as const) {
            assert.throws(() => readXml(xml, {}, { allowDtd: true }), { name: "XmlParseError", message });
        }
        assert.equal(valueOf("still works"), "still works");
    });

    test("limits what is kept before the document element, whatever the chunks are", async () => {
        const documentOf = (size: number) => `<!DOCTYPE r [${" ".repeat(size)}]><r/>`;
        const withDtd = { ...withoutKeyInfo, allowDtd: true };
        for (const size of [5000, 64 * 1024, 10 * MB]) {
            assert.match(await signStream(streamOf(documentOf(MB), size), withDtd), /<Signature /, `chunks of ${size} bytes`);
            await assert.rejects(signStream(streamOf(documentOf(60 * MB), size), withDtd), /too complex/, `chunks of ${size} bytes`);
        }
        const comments = `<!--${"x".repeat(9 * MB)}-->`.repeat(13);
        await assert.rejects(signStream(streamOf(`${comments}<r/>`), withDtd), /too much memory/);
        // only a DTD is needed again
        assert.match(await signStream(streamOf(`${" ".repeat(120 * MB)}<r/>`), withoutKeyInfo), /<Signature /);
    });
});
