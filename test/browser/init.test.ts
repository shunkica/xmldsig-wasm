// init() of the browser entry, which loads libxml2.wasm. Needs a process where nothing has loaded that yet, so this file must not import
// src/index.ts, nor what imports it, such as test/support/helpers.ts.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";
import { init, signXml, TRANSFORM, verifyXml } from "../../src/browser.ts";
import { parse, readSource } from "../../src/parse.ts";
import { MODULE_VERSION, parserModule } from "../../src/xml-parser.ts";

const wasm = new URL("../../src/libxml2.wasm", import.meta.url);
const secret = new Uint8Array([1, 2, 3]);

assert.equal(parserModule, undefined, "libxml2.wasm is loaded already");

describe("init", () => {
    test("says so if there is no Web Crypto, or nothing has loaded the module", async context => {
        const crypto = context.mock.getter(globalThis, "crypto", () => undefined as never);
        await assert.rejects(init(), /^Error: XML signatures need Web Crypto in a secure context \(HTTPS or localhost\)$/);
        crypto.mock.restore();
        const visitor = { filter: { elements: [], subtrees: [], attributes: [] }, startElement() {} };
        assert.throws(() => parse(readSource("<r/>"), visitor), /^Error: libxml2\.wasm isn't loaded$/);
    });

    // before the next test, because the first module that fits is used from then on
    test("rejects a Wasm file of another version, instead of calling every signature invalid", async context => {
        /** The module with other bytes wherever it has these. That can also be in functions that aren't called before it is rejected. */
        const changedModule = (from: Buffer, to: Buffer): Uint8Array<ArrayBuffer> => {
            const module = readFileSync(wasm);
            assert.ok(module.includes(from) && from.length === to.length);
            for (let position = module.indexOf(from); position !== -1; position = module.indexOf(from, position + 1)) {
                module.set(to, position);
            }
            return new Uint8Array(module);
        };
        /** The body of the function getInputSize: returns this many KB. */
        const inputSize = (size: number) => Buffer.of(6, 0, 0x41, 0x80, 0x80, size / 16, 0x0b);
        /** That of getVersion. */
        const version = (number: number) => Buffer.of(4, 0, 0x41, number, 0x0b);
        const message = /^Error: libxml2\.wasm was built for another version of this package$/;
        for (const module of [
            changedModule(Buffer.from("getVersion"), Buffer.from("getNothing")),
            changedModule(version(MODULE_VERSION), version(MODULE_VERSION + 1)),
            changedModule(inputSize(16), inputSize(32))
        ]) {
            const fetch = context.mock.method(globalThis, "fetch", async () => new Response(module));
            await assert.rejects(init(), message);
            await assert.rejects(init(module), message);
            await assert.rejects(init(new WebAssembly.Module(module)), message);
            await assert.rejects(verifyXml("<r/>", { key: { secret } }), message);
            await assert.rejects(signXml("<r/>", { secret, references: [] }), message);
            fetch.mock.restore();
        }
    });

    test("loads the adjacent Wasm file once for concurrent calls and retries after a failed load", async context => {
        const bytes = new Uint8Array(readFileSync(wasm));
        const requests: string[] = [];
        const compile = context.mock.method(WebAssembly, "compile");
        context.mock.method(globalThis, "fetch", async (url: URL) => {
            requests.push(url.href);
            // some static servers don't send application/wasm
            return url.href === wasm.href ? new Response(bytes) : new Response(null, { status: 404 });
        });
        const missing = new URL("./missing.wasm", wasm);
        await assert.rejects(init(missing), /404/);
        const options = { secret, references: [{ target: "document" as const, transforms: [TRANSFORM.ENVELOPED_SIGNATURE] }] };
        const documents = await Promise.all(["<one/>", "<two/>"].map(xml => signXml(xml, options)));
        for (const xml of documents) {
            assert.ok((await verifyXml(xml, { key: { secret } })).valid);
        }
        assert.deepEqual(requests, [missing.href, wasm.href]);
        // on Node.js 22, making a Response also compiles WebAssembly
        assert.equal(compile.mock.calls.filter(call => call.arguments[0].byteLength === bytes.length).length, 1);
    });
});
