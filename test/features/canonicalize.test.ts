// canonicalizeXml() and canonicalizeXmlStream().
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { CANONICALIZATION, canonicalizeXml, canonicalizeXmlStream, TRANSFORM } from "../../src/index.ts";
import type { CanonicalizeOptions, XmlStream } from "../../src/index.ts";
import { canonicalForms, readAll, streamOf } from "../support/helpers.ts";
import { observed } from "../support/observed.ts";

const { BASE64, C14N } = TRANSFORM;

describe("canonical forms", () => {
    test("canonicalizes documents and elements", async () => {
        const sizes = [1, 7, 64 * 1024];
        let count = 0;
        for (const { xml, allowDtd, prefixes: inclusiveNamespaces, element: n, forms } of canonicalForms) {
            for (const [name, { document, element }] of Object.entries(forms)) {
                const algorithm = CANONICALIZATION[name as keyof typeof forms];
                for (const [selector, expected] of [[undefined, document] as const, ...(n === undefined ? [] : [[{ id: n }, element] as const])]) {
                    const options: CanonicalizeOptions = { algorithm, allowDtd, inclusiveNamespaces, element: selector, idAttributes: ["n"] };
                    const message = `${name} of ${selector ? `${n} in ` : ""}${xml}`;
                    assert.equal(canonicalizeXml(xml, options).toString(), expected, message);
                    assert.equal(new TextDecoder().decode(await web.canonicalizeXml(new TextEncoder().encode(xml), options)), expected, message);
                    const stream = canonicalizeXmlStream(streamOf(xml, sizes[count++ % sizes.length]), options);
                    assert.equal(await readAll(stream), expected, message);
                }
            }
        }
    });
});

describe("canonicalizeXml", () => {
    const xml = '<r><a Id="a"/><b/><b/></r>';

    test("finds an element that is there once", async () => {
        assert.equal(canonicalizeXml(xml, { algorithm: C14N, element: "root" }).toString(), '<r><a Id="a"></a><b></b><b></b></r>');
        assert.equal(canonicalizeXml(xml, { algorithm: C14N, element: { localName: "a", namespaceUri: null } }).toString(), '<a Id="a"></a>');
        const twice: CanonicalizeOptions = { algorithm: C14N, element: { localName: "b", namespaceUri: null } };
        const message = /exactly once, not 2 times: an element b without a namespace$/;
        assert.throws(() => canonicalizeXml(xml, twice), message);
        await assert.rejects(web.canonicalizeXml(xml, twice), message);
        const byId = (id: string, idAttributes?: string[]) => canonicalizeXml(xml, { algorithm: C14N, element: { id }, idAttributes }).toString();
        assert.equal(byId("a", ["Id"]), '<a Id="a"></a>');
        assert.throws(
            () => byId("b", ["Id"]),
            /exactly once, not 0 times: an element with the ID "b"\. If the ID is in an attribute that is missing /
        );
        assert.throws(() => byId("a"), /not 0 times: an element with the ID "a"\. Set idAttributes to the attribute that holds /);
    });

    test("rejects other algorithms, and a DTD that isn't allowed", () => {
        assert.throws(() => canonicalizeXml(xml, { algorithm: BASE64 as never }), /Unsupported canonicalization/);
        assert.throws(() => canonicalizeXml("<!DOCTYPE r><r/>", { algorithm: C14N }), /allowDtd/);
    });
});

describe("canonicalizeXmlStream", () => {
    test("reads the options at once and throws while it is read", async () => {
        const xml = streamOf('<r><a Id="1"/><a Id="2"/></r>');
        const options: CanonicalizeOptions = { algorithm: C14N, element: { id: "2" }, idAttributes: ["Id"] };
        const canonical = canonicalizeXmlStream(xml, options);
        options.element = { id: "1" };
        assert.equal(await readAll(canonical), '<a Id="2"></a>');
        for (const [stream, wrong, message] of [
            [xml, { algorithm: C14N, element: { localName: "a", namespaceUri: null } }, /exactly once, not 2 times/],
            [xml, { algorithm: C14N, element: { id: "3" } }, /exactly once, not 0 times/],
            [xml, { algorithm: BASE64 }, /base64/],
            [xml, undefined, TypeError],
            ["<r/>", { algorithm: C14N }, TypeError],
            [streamOf("<r>"), { algorithm: C14N }, { name: "XmlParseError" }],
            [streamOf("<!DOCTYPE r><r/>"), { algorithm: C14N }, /DTD are not accepted/]
        ] as [XmlStream, CanonicalizeOptions, RegExp][]) {
            const failing = canonicalizeXmlStream(stream, wrong);
            await assert.rejects(readAll(failing), message);
        }
    });

    test("only reads the stream while the result is being read", async () => {
        const { state, stream } = observed(1000, Buffer.from(`<b>${"x".repeat(10_000)}</b>`), "");
        const canonical = canonicalizeXmlStream(stream, { algorithm: C14N });
        assert.equal(state.opened, 0);
        await canonical.next();
        assert.equal(state.opened, 1);
        assert.ok(state.read <= 3, `read ${state.read} blocks for the first chunk`);
        await canonical.return(undefined);
        assert.equal(state.closed, 1);
    });

    test("passes on an error that the reader throws into the result", async () => {
        const canonical = canonicalizeXmlStream(streamOf("<r>text</r>"), { algorithm: C14N });
        await canonical.next();
        const error = new Error("mine");
        await assert.rejects(canonical.throw(error), error);
    });
});
