// Limits when signing, so that what is signed can be verified.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { CANONICALIZATION, signXml, TRANSFORM, verifyXml } from "../../src/index.ts";
import type { SignOptions } from "../../src/index.ts";
import { refusesToSign, withReference } from "../support/documents.ts";
import { enveloped, ENVELOPED_SIGNATURE, EXCLUSIVE_C14N, secret, signStream, streamOf, trusted, verify, idAttributes } from "../support/helpers.ts";
import { manyNamespaces, nested } from "../support/limits.ts";

describe("limits", () => {
    test("rejects names of ID attributes that are too long to be parsed", () => {
        for (const [limit, allowDtd] of [
            [200, true],
            [1000, false]
        ] as const) {
            const xml = `${allowDtd ? "<!DOCTYPE r []>" : ""}<r><a/></r>`;
            for (const idAttribute of [(name: string) => name, (prefix: string) => ({ localName: "Id", namespaceUri: "urn:x", prefix })]) {
                const optionsFor = (length: number) => ({ allowDtd, idAttributes: [idAttribute("x".repeat(length))] });
                const sign = (length: number) =>
                    signXml(xml, { ...enveloped, ...withReference({ localName: "a", namespaceUri: null }), ...optionsFor(length) });
                assert.deepEqual(verify(sign(limit), trusted.key, optionsFor(limit)), ["r/a"]);
                assert.throws(() => sign(limit + 1), /can't be added to an element: Name too long/);
            }
        }
    });

    test("doesn't make a signature that is too complex to verify", async () => {
        const xpath = `not(${Array.from({ length: 60 }, (_, i) => `ancestor-or-self::name${i}`).join(" or ")})`;
        // each part of the document alone would do
        const inBoth = (count: number): [string, SignOptions] => [
            `<a${manyNamespaces(count)}><b Id="b"/></a>`,
            {
                secret,
                objects: [`<z${manyNamespaces(count)}><c Id="c"/></z>`],
                references: Array.from({ length: 100 }, (_, i) => ({ target: { id: "bc"[i % 2] }, transforms: [CANONICALIZATION.C14N] })),
                idAttributes
            }
        ];
        const withXPath = (count: number): [string, SignOptions] => [
            nested(199, '<a Id="a"/>'),
            {
                secret,
                location: { element: { id: "a" }, position: "append" },
                references: Array(count).fill({
                    target: "document",
                    transforms: [ENVELOPED_SIGNATURE, { algorithm: TRANSFORM.XPATH, xpath }, EXCLUSIVE_C14N]
                }),
                idAttributes
            }
        ];
        const withPrefixes = (count: number): [string, SignOptions] => [
            "<a/>",
            {
                secret,
                references: [
                    {
                        target: "root",
                        transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N],
                        inclusiveNamespaces: Array.from({ length: count }, (_, i) => `p${i}`)
                    }
                ],
                idAttributes
            }
        ];
        for (const [xml, options] of [inBoth(3500), withXPath(28), withPrefixes(110_000)]) {
            const outcome = verify(signXml(xml, options), { secret });
            assert.ok(Array.isArray(outcome), String(outcome));
        }
        for (const [xml, options] of [inBoth(5000), withXPath(40), withPrefixes(125_000)]) {
            await refusesToSign(xml, options, /too complex/, "accepted what is too complex to verify");
        }
    });

    test("doesn't put a signature so deep that it can't be verified", async () => {
        const xpath = { algorithm: TRANSFORM.XPATH, xpath: "not(ancestor-or-self::c)" };
        for (const [levels, options] of [
            // Signature, SignedInfo, Reference, Transforms and Transform
            [5, {}],
            [6, { references: [{ target: "root", transforms: [ENVELOPED_SIGNATURE, xpath, EXCLUSIVE_C14N] }] }],
            [12, { objects: [nested(10)] }],
            [12, { objects: [{ id: "o", xml: nested(10) }], references: [{ target: { id: "o" }, transforms: [CANONICALIZATION.C14N] }] }]
        ] as [number, Partial<SignOptions>][]) {
            const all: SignOptions = { ...enveloped, ...options, location: { element: { localName: "b", namespaceUri: null }, position: "append" } };
            const both = (depth: number) => {
                const xml = nested(depth - 1, "<b/>");
                return [async () => signXml(xml, all), () => signStream(streamOf(xml), all)];
            };
            for (const sign of both(256 - levels)) {
                assert.equal(verifyXml(await sign(), trusted).valid, true, `${levels} levels`);
            }
            for (const sign of [...both(256 - levels + 1), ...both(256)]) {
                await assert.rejects(sign, /nested more than 256 levels deep/);
            }
        }
    });
});
