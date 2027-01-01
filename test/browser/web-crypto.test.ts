// What the browser entry does differently, because of Web Crypto: it has only asynchronous functions that take all of the data at once.
import assert from "node:assert/strict";
import { createHmac, createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { DIGEST, SIGNATURE, TRANSFORM } from "../../src/browser.ts";
import { parserModule } from "../../src/xml-parser.ts";

// The Node entry loads libxml2.wasm when it is imported, and then init() does nothing. So it is imported afterwards, and
// test/support/helpers.ts too, which imports it.
const loaded = () => parserModule;
assert.equal(loaded(), undefined, "something has loaded libxml2.wasm before init()");
await web.init(new Uint8Array(readFileSync(new URL("../../src/libxml2.wasm", import.meta.url))));
const ownModule = loaded();
const node = await import("../../src/index.ts");
const { handMade } = await import("../support/by-hand.ts");
const { fixture, idAttributes, pemOf, rootReferences: references, secret } = await import("../support/helpers.ts");

describe("init with the bytes of the Wasm file", () => {
    test("loads the module that the Node entry then uses too", () => {
        assert.ok(ownModule);
        assert.equal(loaded(), ownModule);
        assert.ok(node.verifyXml(node.signXml("<r/>", { secret, references, idAttributes }), { key: { secret }, idAttributes }).valid);
    });
});

describe("signing and verifying", () => {
    test("Web Crypto and Node verify each other's signatures", async () => {
        for (const [name, signatureAlgorithm] of [
            ["signer", SIGNATURE.RSA_SHA256],
            ["signer", SIGNATURE.RSA_SHA384],
            ["signer", SIGNATURE.RSA_SHA512],
            ["signer", SIGNATURE.RSA_PSS_SHA256],
            ["signer", SIGNATURE.RSA_PSS_SHA384],
            ["signer", SIGNATURE.RSA_PSS_SHA512],
            ["ec", SIGNATURE.ECDSA_SHA256],
            ["ec", SIGNATURE.ECDSA_SHA512],
            ["ec-p384", undefined],
            ["ec-p384", SIGNATURE.ECDSA_SHA256],
            ["ec-p521", undefined]
        ] as const) {
            const privateKey = fixture(`${name}.key.pem`);
            const publicKey = pemOf(createPublicKey(privateKey));
            const options = { privateKey, signatureAlgorithm, references, keyInfo: { keyValue: true }, idAttributes };
            const key = { trustedKeys: [publicKey] };
            const xml = "<r>Pošiljka 🚀</r>";
            const signed = await web.signXml(new TextEncoder().encode(xml), options);
            assert.ok(node.verifyXml(signed, { key, idAttributes }).valid);
            const result = await web.verifyXml(node.signXml(xml, options), { key, idAttributes });
            assert.ok(result.valid);
            const content = await result.references[0].getSignedContent();
            assert.equal(content.constructor, Uint8Array);
            assert.match(new TextDecoder().decode(content), /Pošiljka 🚀/);
            assert.ok(!(await web.verifyXml(signed.replace("Pošiljka", "changed"), { key, idAttributes })).valid);
        }
    });

    test("one Signer and one Verifier process several documents at the same time, and copy them when they are called", async () => {
        const signer = new web.Signer({ secret, idAttributes });
        const verifier = new web.Verifier({ key: { secret }, idAttributes });
        const documents = ["one", "two", "three"].map(text => `<r><a Id="a">PHgvPg==</a>${text}</r>`);
        const options: web.SignatureOptions = {
            references: [...references, { target: { id: "a" }, transforms: [TRANSFORM.BASE64, TRANSFORM.C14N], digestAlgorithm: DIGEST.SHA512 }]
        };
        await Promise.all(
            documents.map(async xml => {
                const bytes = new TextEncoder().encode(xml);
                const signing = signer.signXml(bytes, options);
                bytes.fill(0);
                const signed = await signing;
                assert.ok(node.verifyXml(signed, { key: { secret }, idAttributes }).valid);
                const input = new TextEncoder().encode(signed);
                const verifying = verifier.verifyXml(input);
                input.fill(0);
                const result = await verifying;
                assert.ok(result.valid);
                assert.equal(new TextDecoder().decode(await result.references[1].getSignedContent()), "<x></x>");
            })
        );
    });

    test("only accepts an HMACOutputLength of the whole hash", async () => {
        for (const [algorithm, bits] of [
            [SIGNATURE.HMAC_SHA256, 256],
            [SIGNATURE.HMAC_SHA384, 384],
            [SIGNATURE.HMAC_SHA512, 512]
        ] as const) {
            const signed = (length: number) =>
                handMade({
                    algorithm,
                    parameters: `<HMACOutputLength>${length}</HMACOutputLength>`,
                    makeValue: data => createHmac(`sha${bits}`, secret).update(data).digest()
                });
            assert.ok((await web.verifyXml(signed(bits), { key: { secret }, idAttributes })).valid, algorithm);
            const truncated = await web.verifyXml(signed(bits / 2), { key: { secret }, idAttributes });
            assert.match(String(!truncated.valid && truncated.error), /Web Crypto does not support truncated HMACs/);
        }
    });
});

// Web Crypto can't hash in parts, so all that is signed is in memory
describe("what is buffered", () => {
    const key = { secret };
    const signedElement = { target: { id: "a" }, transforms: [TRANSFORM.EXCLUSIVE_C14N] };
    const text = "x".repeat(30_000_000);

    test("limits what is buffered for Web Crypto, by the size of the document", async () => {
        const options = { ...key, references: [signedElement], idAttributes };
        const namespaceUri = `urn:${"x".repeat(2000)}`;
        const large = (count: number) => `<r xmlns:p="${namespaceUri}">${" ".repeat(2_000_000)}<a Id="a">${"<p:b/>".repeat(count)}</a></r>`;
        const signed = await web.signXml(large(100), options);
        assert.ok((await web.verifyXml(signed, { key, idAttributes })).valid);
        // 120 MB, which anyone can put into a signed document
        const result = await web.verifyXml(signed.replace("<p:b/>", "<p:b/>".repeat(60_000)), { key, idAttributes });
        assert.match(String(!result.valid && result.error), /^XmlSignatureError: The document is too complex: it would take too much memory/);
        await assert.rejects(web.signXml(large(60_000), options), /too much memory/);
    });

    test("releases what each call of getSignedContent() buffered", async () => {
        const signed = await web.signXml(`<r Id="1"><a Id="a">${text}</a></r>`, {
            ...key,
            references: [...references, ...references, signedElement],
            idAttributes
        });
        const result = await web.verifyXml(signed, { key, idAttributes });
        assert.ok(result.valid);
        for (let call = 0; call < 10; call++) {
            assert.equal((await result.references[2].getSignedContent()).length, text.length + '<a Id="a"></a>'.length);
        }
    });

    test("allows as much for a large Object or KeyInfo as for a large document", async () => {
        // 120 MB, but of a signature that is as large itself
        const ofAdded = Array.from({ length: 4 }, () => ({ target: { id: "o" }, transforms: [TRANSFORM.EXCLUSIVE_C14N] }));
        for (const added of [{ objects: [{ id: "o", xml: text }] }, { keyInfo: { xml: `<k Id="o">${text}</k>` } }]) {
            const signed = await web.signXml("<r/>", { ...key, references: ofAdded, idAttributes, ...added });
            assert.ok((await web.verifyXml(signed, { key, idAttributes })).valid);
        }
    });
});
