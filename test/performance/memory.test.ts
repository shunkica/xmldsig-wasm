// Memory that doesn't grow with the document, and what results and errors keep. No test may run at the same time as another one.

// has to be the first import, to know the parser that src/index.ts makes when it is loaded
import { collectGarbage, usedMemory, usedMemoryWithStrings, wasmMemory } from "../support/memory.ts";
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { canonicalizeXmlStream, listSignaturesStream, NAMESPACES, signXml, signXmlStream, TRANSFORM, verifyXmlStream } from "../../src/index.ts";
import type { ReferenceOptions, SignOptions, XmlStream } from "../../src/index.ts";
import { PIECE_SIZE } from "../../src/xml-parser.ts";
import {
    EXCLUSIVE_C14N,
    MB,
    privateKey,
    readAll,
    referencesOf,
    rootReferences,
    signerCertificate,
    signStream,
    withoutKeyInfo,
    idAttributes
} from "../support/helpers.ts";
import { many, manyNamespaces, referencesTo } from "../support/limits.ts";
import { observed, observedAndSigned } from "../support/observed.ts";

const { C14N } = TRANSFORM;

const key = { publicKey: signerCertificate };

assert.ok(wasmMemory() > 0, "test/support/memory.ts was imported too late");

describe("streams", () => {
    test("takes the same memory however large the document is", async () => {
        const block = Buffer.from(`<b n="1">${"text ".repeat(20)}</b>${"A".repeat(60_000)}`);
        let peak = 0;
        const documentOf = (blocks: number, signature = ""): XmlStream =>
            function* () {
                yield Buffer.from(`<r Id="1"><s>${signature}</s>`);
                for (let i = 0; i < blocks; i++) {
                    if (i % 100 === 0) {
                        peak = Math.max(peak, usedMemory());
                    }
                    yield block;
                }
                yield Buffer.from("</r>");
            };
        const measure = async (blocks: number): Promise<number> => {
            peak = 0;
            let signature = "";
            let size = 0;
            const options: SignOptions = { ...withoutKeyInfo, location: { element: { localName: "s", namespaceUri: null }, position: "append" } };
            for await (const chunk of signXmlStream(documentOf(blocks), options)) {
                signature ||= /<Signature .*<\/Signature>/.exec(chunk.toString("latin1"))?.[0] ?? "";
                size += chunk.length;
            }
            assert.ok(size > blocks * block.length);
            assert.ok((await verifyXmlStream(documentOf(blocks, signature), { key, idAttributes })).valid);
            return peak;
        };
        await measure(200);
        const small = await measure(200);
        const large = await measure(2000);
        assert.ok(large - small < 2 * MB, `${small} bytes for 12 MB, ${large} for 120 MB`);
    });

    test("takes the same memory however large the content is", async () => {
        // exclusive canonicalization repeats the namespace for each element
        const block = Buffer.from(`<b xmlns:p="urn:${"n".repeat(100)}">${"<p:x/>".repeat(30_000)}</b>`);
        const measure = async (read: AsyncIterable<Uint8Array>) => {
            let size = 0;
            let peak = 0;
            let next = 0;
            for await (const chunk of read) {
                size += chunk.length;
                if (size >= next) {
                    next += 5 * MB;
                    peak = Math.max(peak, usedMemory());
                }
            }
            return { size, peak };
        };
        const compare = async (name: string, read: (blocks: number) => Promise<AsyncIterable<Uint8Array>>) => {
            const small = await measure(await read(2));
            const large = await measure(await read(30));
            // more than may be pending
            assert.ok(large.size > 105 * MB && large.size > 14 * small.size, `${name}: ${large.size}`);
            assert.ok(large.peak - small.peak < 10 * MB, `${name}: ${small.peak} bytes for ${small.size}, ${large.peak} for ${large.size}`);
        };
        const chained: ReferenceOptions[] = [{ target: { id: "2" }, transforms: [EXCLUSIVE_C14N, C14N] }];
        for (const references of [rootReferences, chained]) {
            await compare(`${references[0].transforms!.length} transforms`, async blocks => {
                const { stream } = await observedAndSigned(blocks, block, references);
                return referencesOf(await verifyXmlStream(stream, { key, idAttributes }))[0].getSignedContent();
            });
        }
        await compare("canonicalizeXmlStream", async blocks =>
            canonicalizeXmlStream(observed(blocks, block, "").stream, { algorithm: EXCLUSIVE_C14N })
        );
    });

    test("doesn't keep the start tags of what is signed", async () => {
        const count = 50;
        let used = 0;
        const documentOf = (length: number, signature = ""): XmlStream =>
            function* () {
                yield Buffer.from("<r>");
                for (let i = 0; i < count; i++) {
                    // of the attributes that don't matter, only those named xml:* are reported
                    yield Buffer.from(`<a Id="i${i}" xml:long="${"x".repeat(length)}"/>`);
                }
                used = usedMemory();
                yield Buffer.from(`<s>${signature}</s></r>`);
            };
        const options: SignOptions = {
            privateKey,
            references: referencesTo(count, [EXCLUSIVE_C14N]),
            location: { element: { localName: "s", namespaceUri: null }, position: "append" },
            idAttributes
        };
        const measure = async (length: number) => {
            let tail = "";
            for await (const chunk of signXmlStream(documentOf(length), options)) {
                tail = (tail + chunk.toString("latin1", Math.max(0, chunk.length - 50_000))).slice(-50_000);
            }
            const signature = /<Signature .*<\/Signature>/.exec(tail)![0];
            const signing = used;
            assert.ok((await verifyXmlStream(documentOf(length, signature), { key, idAttributes })).valid);
            return [signing, used];
        };
        await measure(1000);
        const small = await measure(1000);
        // longer strings are not in the heap, and not counted
        const large = await measure(1_000_000);
        for (const [i, name] of ["signing", "verifying"].entries()) {
            assert.ok(large[i] - small[i] < 10 * MB, `${name}: ${small[i]} bytes with small attributes, ${large[i]} with large ones`);
        }
    });

    test("releases what a reference needed at the end of what it signs", async () => {
        // more would be too complex with so many references
        const namespaces = manyNamespaces(1500);
        const measure = async (count: number): Promise<number> => {
            let grown = 0;
            const xml: XmlStream = function* () {
                const before = wasmMemory();
                const elements = many(100, i => (i < count ? `<a Id="i${i}"/>` : "<a/>"));
                yield Buffer.from(`<r><b${namespaces}>${elements}`);
                // the parser waits for a whole piece, so that it only gets to the last element with this
                yield Buffer.alloc(PIECE_SIZE, " ");
                // only the first pass digests the references
                grown = Math.max(grown, wasmMemory() - before);
                yield Buffer.from("</b></r>");
            };
            await signStream(xml, {
                privateKey,
                references: referencesTo(count, [C14N]),
                location: { element: "root", position: "append" },
                idAttributes
            });
            return grown;
        };
        const [one, all] = [await measure(1), await measure(100)];
        assert.ok(one > 0, "nothing was measured");
        assert.ok(all - one < MB, `${one} bytes for 1 reference, ${all} for 100`);
    });

    test("takes the same memory however many namespaces are declared", async () => {
        const count = 400_000;
        for (const declare of [() => "p", (i: number) => `p${i % 100}`]) {
            let before = 0;
            let after = 0;
            const block = Buffer.from(many(1000, i => `<${declare(i)}:a xmlns:${declare(i)}="urn:a"/>`));
            const xml: XmlStream = function* () {
                yield Buffer.from("<r>");
                for (let i = 0; i < count; i += 1000) {
                    if (i === 10_000) {
                        before = wasmMemory();
                    }
                    yield block;
                }
                after = wasmMemory();
                yield Buffer.from("</r>");
            };
            assert.deepEqual(await listSignaturesStream(xml), []);
            assert.ok(after - before < MB, `${after - before} bytes for ${count} namespaces`);
        }
    });

    test("doesn't remember all names that it has read", async () => {
        const before = usedMemory();
        let used = 0;
        const result = await verifyXmlStream(
            function* () {
                yield Buffer.from(`<r><Signature xmlns="${NAMESPACES.ds}"><KeyInfo>`);
                for (let i = 0; i < 100; i++) {
                    yield Buffer.from(many(5000, j => `<n${i * 5000 + j}/>`));
                }
                used = usedMemory() - before;
                yield Buffer.from("</KeyInfo></Signature></r>");
            },
            { key }
        );
        assert.match(String(!result.valid && result.error), /no SignedInfo/);
        assert.ok(used < 10 * MB, `used ${used} bytes`);
    });
});

describe("documents in memory", () => {
    test("examines a large DTD without taking many times its size", () => {
        const size = 4 * MB;
        const unit = "<!-- c --><!ELEMENT r (a, b)*>\n ";
        const xml = Buffer.from(`<!DOCTYPE r [${unit.repeat(size / unit.length)}]><r/>`);
        collectGarbage();
        const before = process.memoryUsage().heapUsed;
        assert.match(signXml(xml.toString(), { ...withoutKeyInfo, allowDtd: true }), /<Signature /);
        assert.ok(process.memoryUsage().heapUsed - before < 10 * size);
    });

    test("lets go of a document as soon as it has been signed", () => {
        const before = usedMemoryWithStrings();
        for (let i = 0; i < 20; i++) {
            signXml(`<r Id="_${i}">${"x".repeat(2 * MB)}</r>`, { ...withoutKeyInfo, location: { element: "root", position: "prepend" } });
        }
        assert.ok(usedMemoryWithStrings() - before < 10 * MB);
    });
});

describe("results and errors", () => {
    const signed = signXml('<r><a Id="a">1</a><b/></r>', {
        privateKey,
        references: [{ target: { id: "a" }, transforms: [EXCLUSIVE_C14N] }],
        location: { element: { localName: "b", namespaceUri: null }, position: "append" },
        idAttributes
    });
    const [beforeSignature, signature] = signed.split(/(?=<Signature )/);

    const text = Buffer.alloc(MB, "x");
    /** Each `_` in the document stands for so many MB of text. */
    const large = (xml: string, size: number): XmlStream =>
        function* () {
            for (const [i, part] of xml.split("_").entries()) {
                yield* Array<Buffer>(i === 0 ? 0 : size).fill(text);
                yield Buffer.from(part);
            }
        };

    const used = async (): Promise<number> => {
        collectGarbage();
        // node:test keeps something for each promise until then
        await new Promise(resolve => setImmediate(resolve));
        return usedMemoryWithStrings();
    };

    /** What a result takes. The first one shows what is only kept once. */
    const measure = async <Result>(run: () => Promise<Result>) => {
        // without then(), this function would still have the result while it measures
        await run().then(() => {});
        const before = await used();
        const result = await run();
        return { result, kept: (await used()) - before };
    };

    test("doesn't keep what precedes the document element, or what is in and around the signature, in a result", async () => {
        const withKeyName = signXml('<r Id="1"/>', { ...withoutKeyInfo, keyInfo: { xml: "<KeyName>_</KeyName>" } });
        for (const [name, document, content] of [
            // more than may be kept
            ["comments", large(`${"<!--_-->".repeat(22)}${withKeyName.replace("_", "")}`, 5), '<r Id="1"></r>'],
            ["a KeyName", large(withKeyName, 40), '<r Id="1"></r>'],
            [
                "an element around the signature",
                large(`${beforeSignature}<c xml:a="_">${signature.replace("</Signature>", "$&</c>")}`, 9),
                '<a Id="a">1</a>'
            ],
            ["the signature", large(signed.replace("<Signature ", '$&xml:a="_" '), 9), '<a Id="a">1</a>']
        ] as const) {
            const { result, kept } = await measure(() => verifyXmlStream(document, { key, allowDtd: true, idAttributes }));
            assert.ok(kept < MB, `${kept} bytes of ${name}`);
            assert.equal(await readAll(referencesOf(result)[0].getSignedContent()), content);
        }
    });

    test("doesn't keep the element that the path of a reference starts with, in a result", async () => {
        const target = { path: [{ id: "b" }, { localName: "a", namespaceUri: null }] } as const;
        const byPath = signXml('<r><b Id="b" xml:a="_"><a>1</a></b></r>', { privateKey, idAttributes, references: [{ uri: null, target }] });
        const document = large(byPath, 9);
        const { result, kept } = await measure(() => verifyXmlStream(document, { key, idAttributes, references: [{ uri: null, target }] }));
        assert.ok(kept < MB, `${kept} bytes`);
        assert.equal(await readAll(referencesOf(result)[0].getSignedContent()), "<a>1</a>");
    });

    test("doesn't keep what was read in an error", async () => {
        const failing = async (run: () => Promise<unknown>) => {
            try {
                await run();
            } catch (error) {
                return { error };
            }
            return { error: undefined };
        };
        const malformed = large(signed.replace("</Signature>", "<KeyInfo><KeyName>_</KeyName><"), 20);
        const withoutReference = large(
            signed.replace(/<Reference .*<\/Signature>/s, "</SignedInfo><KeyInfo><KeyName>_</KeyName></KeyInfo></Signature>"),
            20
        );
        const withoutLocation: SignOptions = {
            ...withoutKeyInfo,
            location: { element: { localName: "b", namespaceUri: null }, position: "append" },
            allowDtd: true
        };
        for (const [name, run, message] of [
            ["verifying", () => verifyXmlStream(malformed, { key, idAttributes }), /XmlParseError/],
            ["listing", () => failing(() => listSignaturesStream(malformed)), /XmlParseError/],
            ["listing a malformed signature", async () => (await listSignaturesStream(withoutReference))[0], /SignedInfo has no Reference/],
            ["signing", () => failing(() => signStream(large(`${"<!--_-->".repeat(3)}<r/>`, 5), withoutLocation)), /doesn't contain the location/]
        ] as [string, () => Promise<{ error?: unknown }>, RegExp][]) {
            const { result, kept } = await measure(run);
            assert.ok(kept < MB, `${kept} bytes after ${name}`);
            assert.match(String(result.error), message, name);
        }
    });
});
