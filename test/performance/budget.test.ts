// The limit of the work for a document is the same however it is read, and each time.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { Budget } from "../../src/budget.ts";
import { CANONICALIZATION, signXml, verifyXml, verifyXmlStream } from "../../src/index.ts";
import { hmacKey } from "../support/by-hand.ts";
import { outcome, secret, streamOf, idAttributes } from "../support/helpers.ts";
import { many, manyNamespaces, referencesTo, tooComplex } from "../support/limits.ts";

const elements = many(100, i => `<a Id="i${i}"/>`);
const inherited = referencesTo(100, [CANONICALIZATION.C14N]);

describe("limit of the work for a document", () => {
    test("decides the same about a document whatever its chunks are", async () => {
        const nest = (content: string) => `<r>${many(100, i => `<a Id="i${i}">`)}${content}${"</a>".repeat(100)}</r>`;
        const references = referencesTo(100, [CANONICALIZATION.EXCLUSIVE_C14N]);
        const signed = signXml(nest("_"), { secret, references, idAttributes });
        const isAccepted = (count: number) => {
            try {
                return signXml(nest("x".repeat(count)), { secret, references, idAttributes }).length > 0;
            } catch (error) {
                assert.match(String(error), tooComplex);
                return false;
            }
        };
        // find the largest document that is accepted, about
        let [accepted, rejected] = [100_000, 10_000_000];
        while (rejected - accepted > 1000) {
            const middle = (accepted + rejected) >> 1;
            [accepted, rejected] = isAccepted(middle) ? [middle, rejected] : [accepted, middle];
        }
        // the start is expensive, and what follows doesn't pay for it
        const start = signXml(`<r>${elements}</r>`, { secret, references: inherited, idAttributes })
            .replace("<r>", `<r${manyNamespaces(5000)}>`)
            .replace("<Signature", `${"x".repeat(9_000_000)}<Signature`);
        for (const [xml, message] of [
            [signed.replace("_", "x".repeat(accepted)), /was changed after it was signed/],
            [signed.replace("_", "x".repeat(rejected + 50_000)), tooComplex],
            [start, tooComplex]
        ] as const) {
            assert.match(outcome(verifyXml(xml, { key: hmacKey, idAttributes })) as string, message);
            assert.match(outcome(verifyXml(Buffer.from(xml), { key: hmacKey, idAttributes })) as string, message);
            for (const size of [1000, 16_384, 100_000, 10_000_000]) {
                assert.match(outcome(await verifyXmlStream(streamOf(xml, size), { key: hmacKey, idAttributes })) as string, message, String(size));
            }
        }
    });

    test("counts the same work for the same document each time", t => {
        const signed = signXml(`<r>${elements}</r>`, { secret, references: inherited, idAttributes });
        // enough that the WebAssembly module reports it more than once
        const xml = signed.replace("<r>", `<r${manyNamespaces(2500)}>`);
        let work = 0;
        const { spend } = Budget.prototype;
        t.mock.method(Budget.prototype, "spend", function (this: Budget, amount: number) {
            work += amount;
            spend.call(this, amount);
        });
        const counted = Array.from({ length: 3 }, () => {
            work = 0;
            verifyXml(xml, { key: hmacKey, idAttributes });
            return work;
        });
        assert.equal(new Set(counted).size, 1, String(counted));
    });
});
