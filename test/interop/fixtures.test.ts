// Signatures that this library didn't make: documents with made-up content in test/fixtures.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { NAMESPACES, verifyXml, verifyXmlStream } from "../../src/index.ts";
import { signedContent, variants } from "../support/documents.ts";
import { outcomes } from "../support/everywhere.ts";
import { caCertificate, fixture, outcome, pemOf, replace, signerPem, streamOf, wsuId } from "../support/helpers.ts";

const trusted = { trustedCertificates: [caCertificate.toString()] };

describe("signatures by others", () => {
    test("verifies WS-Security, XAdES and enveloped signatures", async () => {
        const efisId = { localName: "id", namespaceUri: "http://www.porezna-uprava.gov.hr/fin/2024/types/eFiskalizacija" };
        const xmlId = { localName: "id", namespaceUri: NAMESPACES.xml };
        for (const [name, idAttributes, expected, key = trusted] of [
            ["soap", [wsuId], ["Envelope/Body", "Envelope/Header/Security/Timestamp"]],
            ["service-metadata", [], ["(document)"]],
            ["enveloped", ["Id"], ["RacunZahtjev"]],
            [
                "xades",
                [efisId, "Id"],
                ["EvidentirajERacunZahtjev", "EvidentirajERacunZahtjev/Signature/Object/QualifyingProperties/SignedProperties"]
            ],
            ["xades-empty-x509data", [xmlId, "Id"], "KeyInfo has no certificate or KeyValue"],
            [
                "xades-empty-x509data",
                [xmlId, "Id"],
                ["Invoice", "Invoice/UBLExtensions/SignatureInformation/Signature/Object/QualifyingProperties/SignedProperties"],
                { publicKey: signerPem }
            ]
        ] as const) {
            assert.deepEqual(await outcomes(fixture(`interop-${name}.xml`), key, { idAttributes }), Array(3).fill(expected), name);
        }
    });

    test("verifies less common forms, such as an ECDSAKeyValue, parameters of RSA-PSS or no URI in the Reference", async () => {
        for (const { name, signed, publicKey } of variants) {
            const references = name === "empty-uri" ? [] : [{ uri: null, target: "root" } as const];
            const options = { key: { trustedKeys: [pemOf(publicKey)] }, references, idAttributes: ["Id"] };
            const expected = name === "empty-uri" ? ["(document)"] : ["root"];
            if (name.startsWith("xades")) {
                expected.push("root/Signature/Object/QualifyingProperties/SignedProperties");
            }
            const result = verifyXml(signed, options);
            assert.deepEqual(outcome(result), expected, name);
            assert.equal(result.valid && result.references[0].uri, name === "empty-uri" ? "" : undefined);
            assert.deepEqual(await verifyXmlStream(streamOf(signed, 11), options), result);
            const inBrowser = await web.verifyXml(signed, options);
            assert.deepEqual(inBrowser.valid && inBrowser.references, result.valid && result.references, name);
        }
    });

    // random documents with an enveloped signature
    test("verifies signatures with C14N 1.0 and exclusive C14N, with and without comments", async () => {
        const options = { idAttributes: ["n"] };
        for (const [name, root] of [
            ["c14n", "e"],
            ["c14n-with-comments", "e"],
            ["exc-c14n", "f"],
            ["exc-c14n-with-comments", "e"]
        ]) {
            const xml = fixture(`interop-${name}.xml`);
            assert.deepEqual(await outcomes(xml, trusted, options), Array(3).fill([root]), name);
            const changed = await outcomes(xml.replace(' n="0"', ' n="0" added=""'), trusted, options);
            assert.deepEqual(changed, Array(3).fill('The content of the reference "#0" was changed after it was signed'), name);
        }
    });

    test("verifies the base64 transform and two canonicalizations", async () => {
        for (const [name, content, search, replacement] of [
            ["base64", "hello world", "aGVs", "aGVt"],
            ["two-c14n", '<a xmlns="urn:r" Id="a">Pošiljka <x:b xmlns:x="urn:x" a="2" z="1"></x:b></a>', "Pošiljka", "Posiljka"]
        ]) {
            const signed = fixture(`interop-${name}.xml`);
            assert.equal(signedContent(signed), content);
            for (const outcome of await outcomes(replace(signed, search, replacement), trusted)) {
                assert.match(outcome as string, /was changed/);
            }
        }
    });
});
