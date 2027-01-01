// The classes Signer and Verifier: one instance for many documents.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { SIGNATURE, Signer, signXml, Verifier, verifyXml, XmlSignatureError } from "../../src/index.ts";
import type { SignOptions, VerifyResult } from "../../src/index.ts";
import { documents, split } from "../support/documents.ts";
import {
    enveloped,
    fixture,
    outcome,
    readAll,
    rootReferences as references,
    signerCertificate,
    signerKey as privateKey,
    SOAP,
    soapOptions,
    streamOf,
    trusted,
    UBL,
    xadesOptions
} from "../support/helpers.ts";

describe("Signer", () => {
    test("gives the same results as signXml", () => {
        const withAllKeyInfo: SignOptions = {
            ...enveloped,
            prefix: "ds",
            keyInfo: { certificates: [signerCertificate], keyValue: true, id: "KI", xml: "<x/>" }
        };
        for (const [options, xmls] of [
            [enveloped, documents],
            [withAllKeyInfo, documents],
            [soapOptions, [SOAP, SOAP.replace("Pošiljka", "Pismo"), SOAP]],
            [xadesOptions, documents.map((_, i) => UBL.replace("<Invoice ", `<Invoice xml:id="_${i}" `))]
        ] as [SignOptions, string[]][]) {
            const [ofSigner, ofSignature] = split(options);
            const signer = new Signer(ofSigner);
            for (const xml of xmls) {
                const expected = signXml(xml, options);
                assert.equal(signer.signXml(xml, ofSignature), expected);
                assert.equal(signer.signXml(Buffer.from(xml), ofSignature), expected);
            }
        }
    });

    test("makes different signatures", () => {
        const [ofSigner, ofSignature] = split({ ...xadesOptions, idAttributes: ["Id"] });
        const signer = new Signer(ofSigner);
        const signed = ["2026-01-01", "2026-01-02"].map((date, i) =>
            signer.signXml(UBL, { ...ofSignature, id: `SIG_${i}`, objects: [`<p Id="SP_1" xmlns="urn:p">${date}</p>`] })
        );
        assert.match(signed[0], /<ds:Signature [^>]*Id="SIG_0">.*>2026-01-01<\/p>/s);
        assert.match(signed[1], /<ds:Signature [^>]*Id="SIG_1">.*>2026-01-02<\/p>/s);
        const plain = signer.signXml(documents[1], { references });
        assert.doesNotMatch(plain, /SIG_|<ds:Object/);
        for (const xml of [...signed, plain]) {
            assert.ok(verifyXml(xml, trusted).valid);
        }
    });

    test("keeps nothing of a document", () => {
        const [ofSigner] = split(enveloped);
        const signer = new Signer(ofSigner);
        const idOf = (xml: string) => /<r Id="([^"]+)"/.exec(xml)![1];
        const [first, second] = [1, 2].map(() => idOf(signer.signXml("<r/>", { references })));
        assert.match(first, /^_[0-9a-f-]{36}$/);
        assert.match(second, /^_[0-9a-f-]{36}$/);
        assert.notEqual(first, second);

        assert.throws(() => signer.signXml(`<r Id="broken"><a>`, { references }));
        assert.equal(signer.signXml(documents[1], { references }), signXml(documents[1], enveloped));
    });

    test("rejects unusable options as soon as it gets them", () => {
        assert.throws(() => new Signer({} as never), /either a privateKey, a secret or a sign function/);
        assert.throws(() => new Signer({ privateKey: "not a key" }));
        assert.throws(() => new Signer({ privateKey, keyInfo: { certificates: ["not a certificate"] } }));
        assert.throws(() => new Signer({ secret: Buffer.from("secret"), keyInfo: { keyValue: true } }), /A secret can't be put into a KeyValue/);
        // also a key that can't sign, or not with the algorithm
        assert.throws(() => new Signer({ privateKey, signatureAlgorithm: SIGNATURE.ECDSA_SHA256 }), /needs an EC key, not rsa/);
        assert.throws(() => new Signer({ privateKey, signatureAlgorithm: "urn:unknown" as never }), /Unsupported signature algorithm: urn:unknown/);
        assert.throws(() => new Signer({ secret: Buffer.from("secret"), signatureAlgorithm: SIGNATURE.RSA_SHA256 }), /needs an RSA key, not secret/);
        assert.throws(() => new Signer({ privateKey: fixture("rsa-1024.key.pem") }), /an RSA key of at least 2048 bits, not 1024/);

        // before it reads the document, which is malformed
        const signer = new Signer({ privateKey });
        assert.throws(() => signer.signXml("<r>", { references: [] }), new XmlSignatureError("At least one reference is required"));
        assert.throws(() => signer.signXml("<r>", { references, keyInfo: {} }), /can't be empty/);
        assert.throws(() => signer.signXml("<r>", { references, objects: [{ xml: "", id: "a:b" }] }), /can't be the Id of Object/);
    });
});

describe("Verifier", () => {
    test("gives the same results as verifyXml", () => {
        const signed = documents.map(xml => signXml(xml, enveloped));
        const inputs = [...signed, signed[1].replace("<a>", "<a>x"), "<r/>", "<r>", signXml(SOAP, soapOptions), signed[0]];
        const comparable = (result: VerifyResult<Buffer>) => (result.valid ? result.references : String(result.error));
        const contents = (result: VerifyResult<Buffer>) =>
            result.valid && result.references.map(reference => reference.getSignedContent().toString());
        const verifier = new Verifier(trusted);
        for (const xml of inputs) {
            const [result, expected] = [verifier.verifyXml(xml), verifyXml(xml, trusted)];
            assert.deepEqual(comparable(result), comparable(expected));
            assert.deepEqual(contents(result), contents(expected));
        }
    });

    test("takes another signature for each document", async () => {
        const verifier = new Verifier(trusted);
        const { transforms } = references[0];
        const sign = (xml: string, name: string) =>
            signXml(xml, { ...enveloped, id: name, references: [{ target: { localName: name, namespaceUri: null }, transforms }] });
        const signed = sign(sign("<r><a>1</a><b>2</b></r>", "a"), "b").replace("<b ", "<b x='' ");

        assert.match(String(outcome(verifier.verifyXml(signed))), /more than one signature/);
        assert.deepEqual(outcome(verifier.verifyXml(signed, { signature: { id: "a" } })), ["r/a"]);
        assert.match(String(outcome(verifier.verifyXml(signed, { signature: { index: 1 } }))), /was changed/);
        assert.deepEqual(outcome(await verifier.verifyXmlStream(streamOf(signed), { signature: { index: 0 } })), ["r/a"]);

        const result = verifier.verifyXml(signed, { signature: { index: 0 } });
        assert.ok(result.valid);
        assert.match(result.references[0].getSignedContent().toString(), /^<a Id="[^"]+">1<\/a>$/);
    });

    test("notices that a certificate has expired since it was created", context => {
        const signed = signXml(documents[0], enveloped);
        const verifier = new Verifier(trusted);
        assert.deepEqual(outcome(verifier.verifyXml(signed)), ["r"]);
        context.mock.timers.enable({ apis: ["Date"], now: signerCertificate.validToDate.getTime() + 1000 });
        assert.match(String(outcome(verifier.verifyXml(signed))), /expired on/);
    });
});

describe("several documents at the same time", () => {
    test("a Signer and a Verifier can process several streams at the same time", async () => {
        const [ofSigner, ofSignature] = split(enveloped);
        const signer = new Signer(ofSigner);
        const verifier = new Verifier(trusted);
        const signed = await Promise.all(documents.map((xml, i) => readAll(signer.signXmlStream(streamOf(xml, 7 * 10 ** (i % 4)), ofSignature))));
        assert.deepEqual(
            signed,
            documents.map(xml => signXml(xml, enveloped))
        );
        const changed = signed.map((xml, i) => (i % 2 === 0 ? xml : xml.replace("<a>", "<a>x")));
        const results = await Promise.all(changed.map(xml => verifier.verifyXmlStream(streamOf(xml, 1000))));
        assert.deepEqual(
            results.map(({ valid }) => valid),
            documents.map((_, i) => i % 2 === 0)
        );
    });
});
