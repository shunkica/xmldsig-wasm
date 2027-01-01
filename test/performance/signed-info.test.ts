// Limits to read a SignedInfo, and to make one.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { CANONICALIZATION, NAMESPACES, signXml, TRANSFORM, verifyXml, verifyXmlStream } from "../../src/index.ts";
import type { XmlStream } from "../../src/index.ts";
import { ElementFinder } from "../../src/select.ts";
import { signatureWith, verifyHmac } from "../support/by-hand.ts";
import type { Reference } from "../support/by-hand.ts";
import { assertInvalid } from "../support/documents.ts";
import { enveloped, EXCLUSIVE_C14N, outcome, replace, signerCertificate, trusted } from "../support/helpers.ts";
import { many, messagesOf, tooComplex, tooMuchMemory } from "../support/limits.ts";

const { ds, xpathFilter } = NAMESPACES;

const signed = signXml("<r/>", enveloped);

describe("work", () => {
    test("counts that SignedInfo is hashed for each certificate", async () => {
        const prefixes = Array.from({ length: 16 }, (_, i) => `p${i}`);
        const declarations = prefixes.map(prefix => ` xmlns:${prefix}="urn:${prefix}${"x".repeat(2000)}"`).join("");
        const transform = `<Transform Algorithm="${CANONICALIZATION.C14N}"${prefixes.map(prefix => ` ${prefix}:a=""`).join("")}/>`;
        // the canonical form has 32 KB for each
        const withTransforms = (count: number) =>
            signed.replace("<r ", `<r${declarations} `).replace("</Transforms>", `${transform.repeat(count)}$&`);
        for (const [count, expected] of [
            [50, /signature value doesn't match/],
            [1000, tooComplex]
        ] as const) {
            for (const message of await messagesOf(withTransforms(count))) {
                assert.match(message, expected);
            }
        }
    });
});

describe("memory", () => {
    test("limits the comments in SignedInfo", async () => {
        const comment = Buffer.from(`<!--${"x".repeat(1_000_000)}-->`);
        const xml: XmlStream = () => [Buffer.from(`<Signature xmlns="${ds}"><SignedInfo>`), ...Array<Buffer>(110).fill(comment)];
        assert.match(outcome(await verifyXmlStream(xml, { key: { publicKey: signerCertificate } })) as string, tooComplex);
    });

    test("counts what becomes much larger when a signature is read", async () => {
        const [transform] = /<Transform Algorithm="[^"]*exc-c14n#"\/>/.exec(signed)!;
        const withTransforms = (transforms: string) => signed.replace(transform, transforms);
        // each test becomes an object
        const filter = `<XPath xmlns="${xpathFilter}" Filter="subtract">${Array(500).fill("//a").join("|")}</XPath>`;
        const expressions = withTransforms(`<Transform Algorithm="${TRANSFORM.XPATH_FILTER}">${filter.repeat(900)}</Transform>${transform}`);
        const list = `<InclusiveNamespaces xmlns="${CANONICALIZATION.EXCLUSIVE_C14N}" PrefixList="${"a ".repeat(500_000)}"/>`;
        const prefixes = withTransforms(transform.replace("/>", `>${list}</Transform>`));
        // the canonical form of SignedInfo has a namespace URI for each of the elements
        const uris = withTransforms(`<Transform Algorithm="${CANONICALIZATION.C14N}" p:a=""/>`.repeat(54_000))
            .replace("<r ", `<r xmlns:p="urn:${"x".repeat(2000)}" `)
            .replace("<SignedInfo>", `<SignedInfo><!--${"x".repeat(1_000_000)}-->`);
        for (const xml of [expressions, prefixes, uris]) {
            assert.ok(xml.length < 6_000_000);
            for (const message of await messagesOf(xml)) {
                assert.match(message, tooMuchMemory);
            }
        }
    });

    test("counts the memory to join the xml:base values around SignedInfo", async () => {
        const nested = signXml("<r><b/></r>", {
            ...enveloped,
            references: [{ target: "document", transforms: [TRANSFORM.ENVELOPED_SIGNATURE, CANONICALIZATION.C14N_11] }],
            signedInfo: { canonicalizationAlgorithm: CANONICALIZATION.C14N_11 },
            location: { element: { localName: "b", namespaceUri: null }, position: "append" }
        });
        // the attribute allows for more work
        const documentWith = (size: number) => {
            const base = ` xml:base="${"a/".repeat(size / 2)}"`;
            return nested
                .replace("<r>", `<r${base}>`)
                .replace("<b>", `<b${base}>`)
                .replace("<SignedInfo>", `<SignedInfo Id="${" ".repeat(1_000_000)}">`);
        };
        for (const [size, expected] of [
            [100_000, /signature value doesn't match/],
            [2_800_000, tooMuchMemory]
        ] as const) {
            for (const message of await messagesOf(documentWith(size))) {
                assert.match(message, expected);
            }
        }
    });
});

describe("a new signature", () => {
    test("limits the canonical form of SignedInfo", () => {
        const references = [1, 2].map(() => ({ ...enveloped.references[0], type: `urn:${"x".repeat(60_000_000)}` }));
        assert.throws(() => signXml("<r/>", { ...enveloped, references }), tooComplex);
    });

    test("counts the xml:* attributes around it, whose quotes become longer", () => {
        // they are written into what is parsed to sign the signature itself
        const xml = `<r><a xml:x='${'"'.repeat(5_000_000)}'/></r>`;
        assert.throws(
            () => signXml(xml, { ...enveloped, location: { element: { localName: "a", namespaceUri: null }, position: "append" } }),
            tooMuchMemory
        );
    });
});

describe("references", () => {
    test("doesn't compare each one of a new signature with each of the others", context => {
        const methods = (["isAt", "isWithin", "checkStart", "checkOtherIds"] as const).map(name =>
            context.mock.method(ElementFinder.prototype, name)
        );
        const callsFor = (count: number) => {
            const references = Array.from({ length: count }, (_, i) => ({ id: `r${i}`, target: { id: `a${i}` } }));
            methods.forEach(({ mock }) => mock.resetCalls());
            signXml(`<r>${many(count, i => `<a Id="a${i}"/>`)}</r>`, { ...enveloped, references });
            return methods.reduce((sum, { mock }) => sum + mock.callCount(), 0);
        };
        const calls = callsFor(10);
        assert.ok(calls >= 10, String(calls));
        assert.ok(callsFor(100) <= 10 * calls, `${callsFor(100)}, and ${calls} for 10`);
    });

    test("limits the number of references", () => {
        const sign = (count: number) => signXml('<r Id="1"/>', { ...enveloped, references: Array(count).fill(enveloped.references[0]) });
        assert.ok(verifyXml(sign(100), trusted).valid);
        assert.throws(() => sign(101), /can't have more than 100 references/);
        assertInvalid(replace(sign(100), "<Reference ", '<Reference URI="#1"></Reference><Reference '), /more than 100 references/);
    });

    test("looks only once for what many of them stand for", context => {
        const isAt = context.mock.method(ElementFinder.prototype, "isAt");
        const a = { localName: "a", namespaceUri: null };
        const callsFor = (count: number) => {
            const signature = signatureWith(...Array<Reference>(count).fill({ uri: "", transforms: [EXCLUSIVE_C14N], signed: "<a></a>" }));
            const xml = `<r><a/><b>${"<a/>".repeat(1000)}</b>${signature}</r>`;
            const target = { path: ["document", { localName: "r", namespaceUri: null }, a] } as const;
            isAt.mock.resetCalls();
            assert.equal(verifyHmac(xml, { references: [{ uri: "", target }] }).length, count);
            return isAt.mock.callCount();
        };
        const calls = callsFor(1);
        assert.ok(calls > 1000, String(calls));
        assert.equal(callsFor(100), calls);
    });
});
