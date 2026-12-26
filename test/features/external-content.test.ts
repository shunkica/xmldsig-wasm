// References to something outside of the document, whose content the application gives in the option externalContent.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { TRANSFORM, Verifier, verifyXml, verifyXmlAsync, verifyXmlStream, XmlSignatureError } from "../../src/index.ts";
import type { VerifyOptions } from "../../src/index.ts";
import { hmacKey, signatureWith, xpathElement } from "../support/by-hand.ts";
import { external, pool, readContent, verifyEverywhere } from "../support/everywhere.ts";
import type { AnyResult } from "../support/everywhere.ts";
import { ENVELOPED_SIGNATURE, EXCLUSIVE_C14N, streamOf } from "../support/helpers.ts";

const { BASE64, C14N, C14N_WITH_COMMENTS } = TRANSFORM;

const codeOf = (xml: string, settings?: Partial<VerifyOptions>) => {
    const result = verifyXml(xml, { key: hmacKey, ...settings });
    assert.ok(!result.valid && result.error instanceof XmlSignatureError);
    return result.error.code;
};

describe("what is given", () => {
    test("verifies what is outside of the document, if it is given", async () => {
        const bytes = Uint8Array.from({ length: 100_000 }, (_, i) => (i * 7) % 251);
        const xml = `<r><a Id="a">1</a>${signatureWith(
            { uri: "my%20file.bin", signed: bytes },
            { uri: "#a", signed: '<a Id="a">1</a>' },
            { uri: "https://example.org/?a=1", signed: "" }
        )}</r>`;
        const given = { "my%20file.bin": bytes, "https://example.org/?a=1": "" };
        assert.deepEqual(await verifyEverywhere(xml, external(given)), [
            { uri: "my%20file.bin", names: [], content: Buffer.from(bytes).toString() },
            { uri: "#a", names: ["r", "a"], content: '<a Id="a">1</a>' },
            { uri: "https://example.org/?a=1", names: [], content: "" }
        ]);
        for (const [uri, changed] of [
            ["my%20file.bin", bytes.with(99_999, 0)],
            ["https://example.org/?a=1", "\0"]
        ] as const) {
            assert.equal(
                await verifyEverywhere(xml, external({ ...given, [uri]: changed })),
                `The content of the reference "${uri}" was changed after it was signed`
            );
        }
    });

    test("takes the URI as it is written, and looks nothing up", async () => {
        const xml = signatureWith({ uri: "dir/my%20file", signed: "1" });
        assert.ok(Array.isArray(await verifyEverywhere(xml, external({ "dir/my%20file": "1" }))));
        const message = '"dir/my%20file" is to something outside of the document, which has to be given in externalContent';
        assert.equal(await verifyEverywhere(xml), `The reference ${message}`);
        assert.equal(codeOf(xml), "NOT_ALLOWED");
        for (const other of ["dir/my file", "./dir/my%20file", "/dir/my%20file", "dir/my%20file/", "DIR/my%20file", "my%20file"]) {
            assert.equal(await verifyEverywhere(xml, external({ [other]: "1" })), `The reference ${message}`, other);
        }
        // what every object has
        for (const uri of ["constructor", "__proto__", "toString"]) {
            assert.match((await verifyEverywhere(signatureWith({ uri, signed: "1" }))) as string, /has to be given in externalContent/, uri);
        }
    });

    test("rejects a signature that doesn't cover all of what is given", async () => {
        const xml = signatureWith({ uri: "a.txt", signed: "1" });
        const given = external({ "a.txt": "1", "b.txt": "2" });
        assert.equal(await verifyEverywhere(xml, given), `The signature doesn't cover "b.txt", which is in externalContent`);
        assert.equal(codeOf(xml, given), "NOT_SIGNED");
    });

    test("copies what is given, so that it can be changed after the call", async () => {
        const xml = signatureWith({ uri: "a", signed: "1" });
        const bytes = Buffer.from("1");
        const externalContent = new Map([["a", bytes]]);
        const options = { key: hmacKey, externalContent };
        const results = [
            verifyXml(xml, options),
            verifyXmlAsync(xml, options),
            verifyXmlStream(streamOf(xml), options),
            pool.verifyXml(xml, options),
            web.verifyXml(xml, options),
            new Verifier({ key: hmacKey }).verifyXml(xml, { externalContent })
        ];
        bytes.fill("2");
        externalContent.clear();
        for (const promise of results) {
            const result: AnyResult = await promise;
            assert.ok(result.valid);
            assert.equal(await readContent(result.references[0]), "1");
        }
    });
});

describe("transforms", () => {
    test("applies transforms to what is outside of the document", async () => {
        const xml = '<?xml version="1.0"?>\n<!-- c --><b xmlns:p="urn:p" z="1" a="2"><!-- c --></b>';
        for (const [transforms, content, expected] of [
            [[C14N], xml, '<b xmlns:p="urn:p" a="2" z="1"></b>'],
            [[EXCLUSIVE_C14N], xml, '<b a="2" z="1"></b>'],
            [[C14N_WITH_COMMENTS], xml, '<!-- c -->\n<b xmlns:p="urn:p" a="2" z="1"><!-- c --></b>'],
            [[C14N_WITH_COMMENTS, EXCLUSIVE_C14N], xml, '<b a="2" z="1"></b>'],
            [[BASE64], "aGVs\nbG8=", "hello"],
            [[BASE64, EXCLUSIVE_C14N], Buffer.from(xml).toString("base64"), '<b a="2" z="1"></b>']
        ] as const) {
            const signature = signatureWith({ uri: "b", transforms: [...transforms], signed: expected });
            assert.deepEqual(
                await verifyEverywhere(signature, external({ b: content })),
                [{ uri: "b", names: [], content: expected }],
                transforms.join(" ")
            );
        }
    });

    test("says that XML outside of the document is malformed, or has a DTD", async () => {
        const signature = signatureWith({ uri: "b", transforms: [C14N], signed: "<b></b>" });
        for (const [content, message] of [
            ["", /"b", outside of the document: Document is empty/],
            ["<b>", /"b", outside of the document: Premature end of data in tag b/],
            ["<!DOCTYPE b []><b/>", /"b", outside of the document: .*DTD/]
        ] as const) {
            assert.match((await verifyEverywhere(signature, external({ b: content }))) as string, message, content);
        }
        assert.ok(Array.isArray(await verifyEverywhere(signature, { ...external({ b: "<!DOCTYPE b []><b/>" }), allowDtd: true })));
    });

    test("says that what is outside of the document isn't base64", async () => {
        const signature = signatureWith({ uri: "b", transforms: [BASE64], signed: "hello" });
        // XML can't have a form feed
        for (const content of ["aGVs\fbG8=", "aGVsbG8"]) {
            const message = /"b", outside of the document: .* is not valid base64/;
            assert.match((await verifyEverywhere(signature, external({ b: content }))) as string, message, content);
        }
    });

    test("rejects transforms that only have a meaning in the document, or none", async () => {
        for (const transform of [
            ENVELOPED_SIGNATURE,
            xpathElement("not(ancestor-or-self::ds:Signature)"),
            "http://www.w3.org/TR/1999/REC-xslt-19991116"
        ]) {
            const signature = signatureWith({ uri: "b", transforms: [transform, C14N], signed: "<b></b>" });
            assert.match(
                (await verifyEverywhere(signature, external({ b: "<b/>" }))) as string,
                /Unsupported transforms of something outside of the document/
            );
        }
    });
});
