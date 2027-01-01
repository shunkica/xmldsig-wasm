// Which objects a result keeps alive. A file of its own, because it counts those of the whole process.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { queryObjects } from "node:v8";
import * as web from "../../src/browser.ts";
import { signXml, verifyXml, verifyXmlAsync, verifyXmlStream } from "../../src/index.ts";
import { SignatureFinder } from "../../src/signature.ts";
import { publicPem, signerCertificate, streamOf, withoutKeyInfo, idAttributes } from "../support/helpers.ts";

const key = { publicKey: signerCertificate };

describe("results", () => {
    test("doesn't keep what was read of the signature in a result", async () => {
        const xml = signXml("<r/>", withoutKeyInfo);
        for (const [name, verify] of Object.entries({
            "verifyXml": () => verifyXml(xml, { key, idAttributes }),
            "verifyXmlAsync": () => verifyXmlAsync(xml, { key, idAttributes }),
            "verifyXmlStream": () => verifyXmlStream(streamOf(xml), { key, idAttributes }),
            "verifyXml in browsers": () => web.verifyXml(xml, { key: { publicKey: publicPem }, idAttributes })
        })) {
            const results = [await verify(), await verify()];
            assert.ok(results.every(({ valid }) => valid));
            // it has the KeyInfo and all security tokens
            assert.equal(queryObjects(SignatureFinder, { format: "count" }), 0, name);
            assert.ok(results.every(result => result.valid && result.references[0].getSignedContent() !== undefined));
        }
    });
});
