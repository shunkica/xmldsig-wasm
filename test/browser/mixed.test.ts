// The Node entry and the browser entry in one package, and in one process. The browser entry must not have been used in it before.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import * as node from "../../src/index.ts";

describe("both entries", () => {
    test("the root export always pairs the synchronous Node implementation with its types", () => {
        const { exports } = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
        assert.deepEqual(exports["."], { types: "./dist/index.d.ts", default: "./dist/index.js" });
        assert.deepEqual(exports["./browser"], { types: "./dist/browser.d.ts", default: "./dist/browser.js" });
    });

    test("the browser entry reuses the parser loaded by Node without fetching a file URL", async context => {
        const fetch = context.mock.method(globalThis, "fetch", () => assert.fail("unexpected fetch"));
        const secret = new Uint8Array([1, 2, 3]);
        const options = { secret, references: [{ target: "document" as const, transforms: [node.TRANSFORM.ENVELOPED_SIGNATURE] }] };
        const signed = node.signXml("<r/>", options);
        assert.ok((await web.verifyXml(signed, { key: { secret } })).valid);
        assert.ok(node.verifyXml(await web.signXml("<r/>", options), { key: { secret } }).valid);
        assert.equal(fetch.mock.callCount(), 0);
    });
});
