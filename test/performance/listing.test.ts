// Limits for listing signatures, and for the elements around them.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { listSignatures, listSignaturesStream, NAMESPACES, signXmlStream, verifyXmlStream } from "../../src/index.ts";
import type { XmlStream } from "../../src/index.ts";
import { MB, outcome, signerCertificate, streamOf, withoutKeyInfo } from "../support/helpers.ts";
import { manyNamespaces, nested, tooComplex } from "../support/limits.ts";

const { ds } = NAMESPACES;

const key = { publicKey: signerCertificate };

const signature = (attributes = "") =>
    `<Signature xmlns="${ds}"${attributes}><SignedInfo><SignatureMethod Algorithm="a"/><Reference/></SignedInfo></Signature>`;

describe("signatures", () => {
    test("limits the malformed signatures that are listed, and what each of them takes", async () => {
        const malformed = (count: number) => `<r>${`<Signature xmlns="${ds}" Id="${"x".repeat(100)}"/>`.repeat(count)}</r>`;
        assert.equal(listSignatures(malformed(10_000)).filter(({ error }) => error).length, 10_000);
        assert.throws(() => listSignatures(malformed(30_000)), tooComplex);
        await assert.rejects(listSignaturesStream(streamOf(malformed(30_000))), tooComplex);
    });

    test("counts the attributes and the path of each signature that it lists", async () => {
        const long = "x".repeat(MB);
        for (const xml of [
            nested(1, signature(` Id="${long}"`).repeat(110)),
            // also if there is nothing in it
            nested(1, `<Signature xmlns="${ds}" a="${long}"/>`.repeat(110)),
            nested(250, signature().repeat(5000))
        ]) {
            assert.throws(() => listSignatures(xml), tooComplex);
            await assert.rejects(listSignaturesStream(streamOf(xml)), tooComplex);
        }
        assert.equal((await listSignaturesStream(streamOf(nested(1, signature().repeat(1000))))).length, 1000);
    });
});

describe("open elements", () => {
    const opened = (count: number, startTag: string, content = ""): XmlStream =>
        function* () {
            yield Buffer.from("<r>");
            for (let i = 0; i < count; i++) {
                yield Buffer.from(startTag);
            }
            yield Buffer.from(`${content}${"</a>".repeat(count)}</r>`);
        };
    const attribute = `a="${"x".repeat(9 * MB)}"`;

    test("limits the start tags of the elements that are open at the same time", async () => {
        // xml:* attributes are kept until the end of the element
        const startTag = `<a xml:${attribute}>`;
        await assert.rejects(listSignaturesStream(opened(12, startTag)), tooComplex);
        await assert.rejects(signXmlStream(opened(12, startTag), withoutKeyInfo).next(), tooComplex);
        assert.match(outcome(await verifyXmlStream(opened(12, startTag), { key })) as string, tooComplex);
        assert.deepEqual(await listSignaturesStream(opened(4, startTag)), []);
    });

    test("only counts the namespaces of the others, and only once something in them is reported", async () => {
        const declarations = manyNamespaces(40_000, () => "u");
        assert.equal((await listSignaturesStream(opened(12, `<a ${attribute}>`, signature()))).length, 1);
        assert.deepEqual(await listSignaturesStream(opened(12, `<a${declarations}>`)), []);
        await assert.rejects(listSignaturesStream(opened(12, `<a${declarations}>`, signature())), tooComplex);
    });
});
