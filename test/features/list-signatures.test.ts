// Documents with several signatures: `listSignatures`, and the option `signature` that chooses one.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { listSignatures, listSignaturesStream, NAMESPACES, SIGNATURE, signXml, XmlParseError, XmlSignatureError } from "../../src/index.ts";
import type { VerifyOptions } from "../../src/index.ts";
import { SAMLP, samlResponse, signatureIn } from "../support/documents.ts";
import { enveloped, EXCLUSIVE_C14N, namesOf, replace, signerCertificate, streamOf, trusted, verify } from "../support/helpers.ts";
import { noDetails } from "../support/key-info.ts";

const { ds } = NAMESPACES;

describe("listing", () => {
    test("lists the signatures of a SAML response, and verifies each", async () => {
        const listed = listSignatures(samlResponse);
        assert.deepEqual(
            listed.map(({ index, id, path, signatureAlgorithm, references }) => ({ index, id, path: namesOf(path), signatureAlgorithm, references })),
            [
                { path: "Response/Signature", uri: "#_response" },
                { path: "Response/Assertion/Signature", uri: "#_assertion" }
            ].map(({ path, uri }, index) => ({
                index,
                id: undefined,
                path,
                signatureAlgorithm: SIGNATURE.RSA_SHA256,
                references: [{ uri, type: undefined }]
            }))
        );
        assert.deepEqual(listed[0].path[0], { localName: "Response", namespaceUri: SAMLP });
        assert.deepEqual(await listSignaturesStream(streamOf(samlResponse, 100)), listed);
        assert.deepEqual(await web.listSignatures(samlResponse), listed);

        assert.deepEqual(
            listed.map(({ index }) => verify(samlResponse, trusted.key, { signature: { index }, idAttributes: ["ID"] })),
            [["Response"], ["Response/Assertion"]]
        );
    });

    test("gives an empty list without signatures, and rejects malformed documents, and a DTD unless that is allowed", async () => {
        assert.deepEqual(listSignatures("<r/>"), []);
        assert.throws(() => listSignatures("<!DOCTYPE r><r/>"), /allowDtd/);
        assert.deepEqual(listSignatures("<!DOCTYPE r><r/>", { allowDtd: true }), []);
        await assert.rejects(listSignaturesStream(streamOf("<r>")), XmlParseError);
    });

    test("lists signatures that it wouldn't verify, and what is wrong with malformed ones", () => {
        const signed = signXml("<r/>", { ...enveloped, id: "s", keyInfo: undefined });
        const change = (from: string | RegExp, to: string) => listSignatures(replace(signed, from, to));
        assert.equal(change(/URI="[^"]*"/, 'URI="http://localhost/" Type="urn:t"')[0].references[0].uri, "http://localhost/");
        assert.equal(change(/ URI="[^"]*"/, "")[0].references[0].uri, undefined);
        assert.equal(change("#rsa-sha256", "#other")[0].signatureAlgorithm, "http://www.w3.org/2001/04/xmldsig-more#other");
        assert.equal(change("#rsa-sha256", "#other")[0].error, undefined);
        assert.equal(change(/<SignatureValue>.*<\/SignatureValue>/, "")[0].id, "s");
        for (const [from, message] of [
            [/<SignedInfo>.*<\/SignedInfo>/, "Signature has no SignedInfo"],
            [/<Reference.*<\/Reference>/, "SignedInfo has no Reference"],
            [/ Algorithm="[^"]*#rsa-sha256"/, "SignatureMethod has no Algorithm"]
        ] as const) {
            const error = new XmlSignatureError(message);
            const path = [
                { localName: "r", namespaceUri: null },
                { localName: "Signature", namespaceUri: ds }
            ];
            const malformed = { index: 0, id: "s", path, signatureAlgorithm: undefined, references: [], keyInfo: noDetails, error };
            assert.deepEqual(change(from, ""), [malformed]);
        }
    });

    test("lists the other signatures next to a malformed one", async () => {
        const stub = `<Signature xmlns="${ds}"/>`;
        const signed = signXml(`<r>${stub}<a Id="a"/>${stub}</r>`, { ...enveloped, references: [{ target: { id: "a" } }] });
        const listed = listSignatures(signed);
        assert.deepEqual(
            listed.map(({ index, error }) => [index, error?.message]),
            [
                [0, "Signature has no SignedInfo"],
                [1, "Signature has no SignedInfo"],
                [2, undefined]
            ]
        );
        assert.deepEqual(await listSignaturesStream(streamOf(signed)), listed);
        assert.deepEqual(await web.listSignatures(signed), listed);
        assert.deepEqual(
            listed.map(({ index }) => verify(signed, trusted.key, { signature: { index } })),
            ["Signature has no SignedInfo", "Signature has no SignedInfo", ["r/a"]]
        );
    });

    test("lists a signature that is in the SignedInfo of another one", () => {
        const inner = signatureIn(signXml("<a/>", { ...enveloped, id: "inner" }));
        const outer = replace(signXml("<r/>", { ...enveloped, id: "outer" }), "</SignedInfo>", `${inner}</SignedInfo>`);
        const listed = listSignatures(outer);
        assert.deepEqual(
            listed.map(({ id, signatureAlgorithm, references, error }) => ({ id, signatureAlgorithm, references: references.length, error })),
            ["outer", "inner"].map(id => ({ id, signatureAlgorithm: SIGNATURE.RSA_SHA256, references: 1, error: undefined }))
        );
        assert.equal(listed[1].keyInfo.certificates.length, 1);
    });

    test("counts nested signatures like verifying does", () => {
        // of other documents, so verifying each of them says something else
        const [first, inner] = ["first", "inner"].map(id => signatureIn(signXml(`<a Id="of-${id}"/>`, { ...enveloped, id })));
        const outer = signXml("<r/>", { ...enveloped, id: "outer", objects: [inner], keyInfo: { xml: first } });
        const all = signXml(outer, { ...enveloped, id: "last" });
        const listed = listSignatures(all);
        assert.deepEqual(
            listed.map(({ id }) => id),
            ["outer", "first", "inner", "last"]
        );
        const verifyEach = (signatures: VerifyOptions["signature"][]) =>
            signatures.map(signature => String(verify(all, { publicKey: signerCertificate }, { signature })));
        const byIndex = verifyEach(listed.map(({ index }) => ({ index })));
        assert.deepEqual(byIndex, verifyEach(listed.map(({ id }) => ({ id: id! }))));
        assert.equal(new Set(byIndex).size, 4);
    });
});

describe("choosing one", () => {
    /** Signs the element with that name. */
    const sign = (xml: string, localName: string, objects: string[] = [], namespaceUri: string | null = "urn:r") =>
        signXml(xml, {
            ...enveloped,
            id: `of-${localName}`,
            objects,
            references: [{ target: { localName, namespaceUri }, transforms: [EXCLUSIVE_C14N] }]
        });
    const choose = (xml: string, signature?: VerifyOptions["signature"]) => verify(xml, trusted.key, { signature });

    const XML = '<r xmlns="urn:r" Id="1"><a>x</a><b/></r>';

    test("verifies the signature with an ID or index", () => {
        const both = sign(sign(XML, "a"), "b");
        const none = "The document doesn't contain the signature to verify";
        for (const [signature, expected] of [
            [undefined, "The document contains more than one signature that could be the one to verify"],
            [{ id: "of-a" }, ["r/a"]],
            [{ id: "of-b" }, ["r/b"]],
            [{ id: "of-c" }, none],
            [{ index: 0 }, ["r/a"]],
            [{ index: 1 }, ["r/b"]],
            [{ index: 2 }, none]
        ] as const) {
            assert.deepEqual(choose(both, signature), expected);
        }
        // the others don't matter
        const changed = replace(both, "<a ", '<a x="" ');
        assert.match(choose(changed, { index: 0 }) as string, /was changed/);
        assert.deepEqual(choose(changed, { index: 1 }), ["r/b"]);
    });

    test("verifies a signature in an Object of another one", () => {
        const inner = signatureIn(sign("<r><c/></r>", "c", [], null));
        const nested = sign(XML, "a", [`<c xmlns="" Id="${/URI="#(.*?)"/.exec(inner)![1]}"/>${inner}`]);
        assert.deepEqual(choose(nested, { index: 0 }), ["r/a"]);
        assert.deepEqual(choose(nested, { index: 1 }), ["r/Signature/Object/c"]);
    });

    test("verifies a signature inside of what another one signs", () => {
        const inner = signXml('<r Id="r"><c Id="c"><n>1</n></c></r>', {
            ...enveloped,
            id: "S1",
            references: [{ ...enveloped.references[0], target: { id: "c" } }],
            location: { element: { id: "c" }, position: "append" }
        });
        const both = signXml(inner, { ...enveloped, id: "S2" });
        const verifyEach = (xml: string) => ["S1", "S2"].map(id => choose(xml, { id }));
        assert.deepEqual(verifyEach(both), [["r/c"], ["r"]]);
        assert.deepEqual(verifyEach(replace(both, "<n>1", "<n>2")), [
            'The content of the reference "#c" was changed after it was signed',
            'The content of the reference "#r" was changed after it was signed'
        ]);
        assert.deepEqual(verifyEach(replace(both, /<SignatureValue>..../, "<SignatureValue>AAAA")), [
            "The signature value doesn't match SignedInfo and the key",
            'The content of the reference "#r" was changed after it was signed'
        ]);
    });
});
