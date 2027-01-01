// References whose URI is empty or missing, and the application says what they stand for. ISO 20022 messages are signed that way.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import {
    ANY_NAMESPACE,
    CANONICALIZATION,
    listSignatures,
    NAMESPACES,
    requireSigned,
    TRANSFORM,
    Verifier,
    verifyXml,
    XmlSignatureError
} from "../../src/index.ts";
import type { ReferenceOptions, ReferenceTarget, SignOptions, VerifyOptions } from "../../src/index.ts";
import { hmacKey, signatureWith } from "../support/by-hand.ts";
import { iso20022, refusesToSign, signBoth } from "../support/documents.ts";
import { pool, readContent, resultsOf, signEverywhere, verifyEverywhere } from "../support/everywhere.ts";
import {
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    namesOf,
    referencesOf,
    replace,
    signerCertificate,
    signerKey,
    signerPem,
    withoutSignature
} from "../support/helpers.ts";

const { appHdr, business, messages, references, targets } = iso20022;
const { namespaceUri: HEAD } = appHdr;
const { namespaceUri: PACS } = business;
const keyInfo = { localName: "KeyInfo", namespaceUri: NAMESPACES.ds };

const isoOptions = {
    privateKey: signerKey,
    references,
    keyInfo: { id: "key", certificates: [signerCertificate], x509Data: ["issuerSerial"] },
    location: { element: { localName: "Sgntr", namespaceUri: HEAD }, position: "append" }
} satisfies SignOptions;

const trust = { key: { trustedCertificates: [signerPem] } };

/** The error, which has to be the same in every way. */
async function errorOf(xml: string, options: Omit<VerifyOptions, "key"> & { key?: VerifyOptions["key"] }): Promise<[string | undefined, string]> {
    const errors = (await resultsOf(xml, { ...trust, ...options })).map(result => {
        assert.ok(!result.valid, "should be invalid");
        assert.ok(result.error instanceof XmlSignatureError, String(result.error));
        return [result.error.code, result.error.message] as [string | undefined, string];
    });
    errors.forEach(error => assert.deepEqual(error, errors[0]));
    return errors[0];
}

const A = '<a n="1"></a>';
const B = '<b Id="b"><a n="2"></a></b>';
const a = { localName: "a", namespaceUri: null };
const b = { localName: "b", namespaceUri: null };
const r = { localName: "r", namespaceUri: null };
const ds = (localName: string, index?: number) => ({ localName, namespaceUri: NAMESPACES.ds, ...(index !== undefined && { index }) });

describe("an ISO 20022 message", () => {
    test("is signed without changing anything else, and verified, in every way", async () => {
        for (const [root, xml] of Object.entries(messages)) {
            for (const signed of await signEverywhere(xml, isoOptions)) {
                assert.equal(withoutSignature(signed), xml);
                assert.deepEqual(listSignatures(signed)[0].references, [
                    { uri: "#key", type: undefined },
                    { uri: "", type: undefined },
                    { uri: undefined, type: undefined }
                ]);
                assert.match(signed, /<Reference URI=""><Transforms><Transform Algorithm="[^"]*#enveloped-signature"\/>/);
                assert.match(signed, /<Reference><Transforms>/);
                const verified = await verifyEverywhere(signed, { ...trust, idAttributes: undefined, references: targets });
                assert.ok(Array.isArray(verified), signed);
                assert.deepEqual(
                    verified.map(({ uri, names }) => [uri, names.join("/")]),
                    [
                        ["#key", `${root}/AppHdr/Sgntr/Signature/KeyInfo`],
                        ["", `${root}/AppHdr`],
                        [undefined, `${root}/Document`]
                    ]
                );
                const prefix = root === "Envelope" ? "" : "h:";
                assert.match(verified[1].content, new RegExp(`^<${prefix}AppHdr xmlns.*M1</${prefix}BizMsgIdr><${prefix}Sgntr></${prefix}Sgntr>`));
                assert.match(verified[2].content, /^<(d:)?Document xmlns.*1\.00<\/(d:)?Amt><\/(d:)?Document>$/);
            }
        }
    });

    test("has the signed elements for requireSigned", async () => {
        for (const xml of await signBoth(messages.Envelope, isoOptions)) {
            for (const result of await resultsOf(xml, { ...trust, references: targets })) {
                const [header, document] = requireSigned(result as Parameters<typeof requireSigned>[0], [appHdr, business]);
                assert.match(await readContent(header as never), /^<AppHdr/);
                assert.match(await readContent(document as never), /^<Document/);
            }
        }
    });

    test("is rejected after a change of either, and without saying what is signed", async () => {
        for (const signed of await signBoth(messages.Envelope, isoOptions)) {
            const changed = (from: string, to: string) => errorOf(replace(signed, from, to), { references: targets });
            const mismatch = (reference: string) => ["DIGEST_MISMATCH", `The content of the reference ${reference} was changed after it was signed`];
            assert.deepEqual(await changed("M1", "M2"), mismatch('""'));
            assert.deepEqual(await changed(">1.00<", ">9.00<"), mismatch("without a URI"));
            for (const given of [undefined, [], targets.slice(0, 1)]) {
                assert.deepEqual(await errorOf(signed, { references: given }), [
                    "NOT_ALLOWED",
                    "A Reference without a URI is not accepted, unless the option references says what it stands for"
                ]);
            }
            // an empty one is the whole document then
            assert.deepEqual(await errorOf(signed, { references: targets.slice(1) }), mismatch('""'));
        }
    });

    test("is rejected with another header or document, wherever that is", async () => {
        for (const signed of await signBoth(messages.Envelope, isoOptions)) {
            const forged = `<Document xmlns="${PACS}"><Amt Ccy="BRL">9.00</Amt></Document>`;
            const several = `is ambiguous, there is more than one: an element {${PACS}}Document`;
            for (const xml of [
                replace(signed, "<AppHdr ", `${forged}<AppHdr `),
                replace(signed, "</Envelope>", `${forged}</Envelope>`),
                replace(signed, "<Sgntr>", `<Sgntr>${forged}`)
            ]) {
                assert.deepEqual(await errorOf(xml, { references: targets }), [undefined, `What the reference without a URI stands for ${several}`]);
            }
            // with the path, the one in another place doesn't count, and isn't what the result has
            const envelope = { localName: "Envelope", namespaceUri: "urn:e" };
            const exact: ReferenceTarget[] = [targets[0], { uri: null, target: { path: ["document", envelope, business] } }];
            const wrapped = replace(signed, "</Envelope>", `<x>${forged}</x></Envelope>`);
            for (const result of await resultsOf(wrapped, { ...trust, references: exact })) {
                assert.ok(result.valid);
                assert.match(await readContent(result.references[2]), /1\.00/);
            }
            const original = /<Document.*<\/Document>/.exec(signed)![0];
            const moved = `${replace(signed, original, forged).replace("</Envelope>", `<x>${original}</x></Envelope>`)}`;
            assert.equal((await errorOf(moved, { references: exact }))[0], "DIGEST_MISMATCH");
        }
    });

    test("is rejected if the header is in the signature, which enveloped-signature leaves out", async () => {
        const [signed] = await signBoth(messages.Envelope, isoOptions);
        const header = `<AppHdr xmlns="${HEAD}"/>`;
        const moved = signed
            .replace(/<AppHdr[^>]*>(.*)<\/AppHdr>/, "<x>$1</x>")
            .replace("</Signature>", `<Object xmlns="${NAMESPACES.ds}">${header}</Object></Signature>`);
        const [, message] = await errorOf(moved, { references: targets });
        assert.match(message, /^A transform leaves out all of what the reference "" is to/);
    });
});

describe("what a reference stands for", () => {
    const signedAs = (uri: string | undefined, signed: string) => `<r>${A}${B}${signatureWith({ uri, transforms: [EXCLUSIVE_C14N], signed })}</r>`;

    test("can be any selector", async () => {
        const options = { key: hmacKey, idAttributes: ["Id"] };
        for (const uri of ["", undefined] as const) {
            for (const [target, signed, names] of [
                [b, B, ["r", "b"]],
                [{ ...b, namespaceUri: ANY_NAMESPACE }, B, ["r", "b"]],
                [{ id: "b" }, B, ["r", "b"]],
                [{ path: [b, a] }, '<a n="2"></a>', ["r", "b", "a"]],
                [{ path: [{ id: "b" }, a] }, '<a n="2"></a>', ["r", "b", "a"]],
                [{ path: ["document", { localName: "r", namespaceUri: null }, { ...a, index: 0 }] }, A, ["r", "a"]]
            ] as const) {
                const xml = signedAs(uri, signed);
                assert.deepEqual(await verifyEverywhere(xml, { ...options, references: [{ uri: uri ?? null, target }] }), [
                    { uri, names, content: signed }
                ]);
            }
            const root = signatureWith({ uri, transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N], signed: `<r>${A}</r>` });
            for (const target of ["root", "document"] as const) {
                const xml = `<?pi?><r>${A}${root}</r>`;
                const result = await verifyEverywhere(xml, { ...options, references: [{ uri: uri ?? null, target }] });
                // the processing instruction is only part of the document
                assert.deepEqual(
                    result,
                    target === "root"
                        ? [{ uri, names: ["r"], content: `<r>${A}</r>` }]
                        : `The content of the reference ${uri === "" ? '""' : "without a URI"} was changed after it was signed`
                );
            }
        }
    });

    test("has to be exactly one element", async () => {
        const options = { key: hmacKey, idAttributes: ["Id"] };
        const xml = signedAs(undefined, A);
        const errorFor = async (target: ReferenceTarget["target"], others = {}) =>
            (await errorOf(xml, { ...options, ...others, references: [{ uri: null, target }] }))[1];
        const missing = "The document doesn't contain what the reference without a URI stands for: an element";
        for (const idAttributes of [["Id"], []]) {
            assert.equal(await errorFor({ localName: "c", namespaceUri: null }, { idAttributes }), `${missing} c without a namespace`);
        }
        assert.equal(await errorFor({ ...a, namespaceUri: "urn:a" }), `${missing} {urn:a}a`);
        assert.equal(
            await errorFor({ id: "c" }),
            `${missing} with the ID "c". If the ID is in an attribute that is missing in idAttributes, add it there`
        );
        assert.match(await errorFor({ id: "b" }, { idAttributes: [] }), /with the ID "b"\. Set idAttributes to the attribute that holds the IDs/);
        assert.match(await errorFor({ path: [{ id: "b" }, a] }, { idAttributes: [] }), /the ID "b" > a without a namespace\. Set idAttributes/);
        assert.equal(
            await errorFor(a),
            "What the reference without a URI stands for is ambiguous, there is more than one: an element a without a namespace"
        );
        const twice = xml.replace("</r>", '<c Id="b"/></r>');
        const [, repeated] = await errorOf(twice, { ...options, references: [{ uri: null, target: { path: [{ id: "b" }, a] } }] });
        assert.match(repeated, /^A path starts with an ID that is not unique, "b"/);
    });

    test("replaces the usual meaning, which isn't tried as well", async () => {
        const xml = `<r>${A}${signatureWith({ uri: "", transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N], signed: `<r>${A}</r>` })}</r>`;
        assert.ok(Array.isArray(await verifyEverywhere(xml)));
        const [code] = await errorOf(xml, { key: hmacKey, references: [{ uri: "", target: a }] });
        assert.equal(code, "DIGEST_MISMATCH");
    });

    test("only applies to the references with that URI", async () => {
        const signature = signatureWith(
            { uri: "#b", transforms: [EXCLUSIVE_C14N], signed: B },
            { uri: "", transforms: [EXCLUSIVE_C14N], signed: B },
            { uri: "", transforms: [TRANSFORM.C14N], signed: B },
            { uri: "#xpointer(/)", transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N], signed: `<r>${B}</r>` }
        );
        const references = [{ uri: "" as const, target: b }];
        const result = await verifyEverywhere(`<r>${B}${signature}</r>`, { references });
        assert.ok(Array.isArray(result));
        assert.deepEqual(
            result.map(({ uri, names }) => [uri, names.join("/")]),
            [
                ["#b", "r/b"],
                ["", "r/b"],
                ["", "r/b"],
                ["#xpointer(/)", "r"]
            ]
        );
    });

    test("has to be in the signature", async () => {
        const option = "which is in the option references";
        const byId = `<r>${B}${signatureWith({ uri: "#b", transforms: [EXCLUSIVE_C14N], signed: B })}</r>`;
        for (const [uri, message] of [
            ["", `The signature has no Reference with an empty URI, ${option}`],
            [null, `The signature has no Reference without a URI, ${option}`]
        ] as const) {
            assert.deepEqual(await errorOf(byId, { key: hmacKey, references: [{ uri, target: b }] }), ["NOT_SIGNED", message]);
            const other = signedAs(uri === null ? "" : undefined, B);
            const both = [
                { uri: "", target: b },
                { uri: null, target: b }
            ] as const;
            assert.deepEqual(await errorOf(other, { key: hmacKey, references: both }), ["NOT_SIGNED", message]);
        }
    });

    test("is given for each document, and read when the function is called", async () => {
        const xml = signedAs(undefined, B);
        const verifier = new Verifier({ key: hmacKey });
        const target = { ...b };
        const references = [{ uri: null, target }];
        const results = [
            Promise.resolve(verifier.verifyXml(xml, { references })),
            verifier.verifyXmlAsync(xml, { references }),
            new web.Verifier({ key: hmacKey }).verifyXml(xml, { references }),
            pool.verifyXml(xml, { key: hmacKey, references })
        ];
        target.localName = "a";
        references.pop();
        for (const result of await Promise.all(results)) {
            assert.ok(result.valid);
            assert.equal(await readContent(result.references[0]), B);
        }
    });
});

describe("signing with another URI", () => {
    const sign = (xml: string, references: ReferenceOptions[], others: Partial<SignOptions> = {}) =>
        signBoth(xml, { privateKey: signerKey, keyInfo: { certificates: [signerCertificate] }, ...others, references }, 7);

    test("needs no ID, and adds none", async () => {
        const xml = `<r>${A}</r>`;
        for (const uri of ["", null] as const) {
            for (const idAttributes of [undefined, ["Id"]]) {
                for (const signed of await sign(xml, [{ uri, target: a }], { idAttributes })) {
                    assert.equal(withoutSignature(signed), xml);
                    assert.match(signed, uri === null ? /<Reference><T/ : /<Reference URI=""><T/);
                    assert.deepEqual(namesOf(referencesOf(verifyXml(signed, { ...trust, references: [{ uri, target: a }] }))[0].path), "r/a");
                }
            }
        }
    });

    test("has the same digest if the element gets an ID for another reference", async () => {
        // which replaces the inherited one in C14N 1.0
        const xml = '<r xml:id="r"><a/></r>';
        const idAttributes = [{ localName: "id", namespaceUri: NAMESPACES.xml }];
        for (const uri of ["", null] as const) {
            const without = { uri, target: a, transforms: [CANONICALIZATION.C14N] };
            for (const references of [
                [without, { target: a }],
                [{ target: a }, without]
            ]) {
                for (const signed of await sign(xml, references, { idAttributes })) {
                    assert.match(signed, /<a xml:id="_/);
                    const result = verifyXml(signed, { ...trust, idAttributes, references: [{ uri, target: a }] });
                    assert.deepEqual(
                        referencesOf(result).map(({ path }) => namesOf(path)),
                        ["r/a", "r/a"]
                    );
                }
            }
        }
    });

    test("doesn't care about an ID that another element has too", async () => {
        const xml = '<r><x Id="b"/><b Id="b"/><y Id="b"/></r>';
        for (const signed of await sign(xml, [{ uri: null, target: b }], { idAttributes: ["Id"] })) {
            assert.equal(withoutSignature(signed), xml);
            assert.ok(verifyXml(signed, { ...trust, idAttributes: ["Id"], references: [{ uri: null, target: b }] }).valid);
        }
        // but it does if it finds the element by that
        await refusesToSign(
            xml,
            { privateKey: signerKey, idAttributes: ["Id"], references: [{ uri: null, target: { id: "b" } }] },
            /What is to be signed is ambiguous, there is more than one: an element with the ID "b"/
        );
    });

    test("still keeps the IDs of the other references unique", async () => {
        const xml = '<r><x Id="b"/><a/><b Id="b"/></r>';
        const references: ReferenceOptions[] = [
            { uri: null, target: a },
            { uri: undefined, target: b }
        ];
        await refusesToSign(xml, { privateKey: signerKey, idAttributes: ["Id"], references }, /has an ID that is not unique, "b"/);
    });

    test("works for the whole document, the document element, and what is in the signature", async () => {
        const xml = `<?pi?><r>${A}</r>`;
        for (const [target, uri, names] of [
            ["document", null, "r"],
            ["document", "", "r"],
            ["root", null, "r"],
            ["root", "", "r"],
            [keyInfo, null, "r/Signature/KeyInfo"],
            [{ localName: "o", namespaceUri: null }, "", "r/Signature/Object/o"]
        ] as const) {
            for (const signed of await sign(xml, [{ uri, target }], { objects: ['<o xmlns=""/>'] })) {
                const references = referencesOf(verifyXml(signed, { ...trust, references: [{ uri, target }] }));
                assert.deepEqual(
                    references.map(reference => [reference.uri, namesOf(reference.path)]),
                    [[uri ?? undefined, names]]
                );
                assert.equal(references[0].getSignedContent().toString().startsWith("<?pi?>"), target === "document");
            }
        }
    });

    test("finds exactly one element", async () => {
        const error = (message: RegExp, target: ReferenceOptions["target"]) =>
            refusesToSign(`<r>${A}${A}</r>`, { privateKey: signerKey, references: [{ uri: null, target }] }, message);
        await error(/What is to be signed is ambiguous, there is more than one: an element a without a namespace/, a);
        await error(/The document doesn't contain what is to be signed: an element b without a namespace/, b);
    });

    test("rejects what the new signature has as well, by which no verifier could find it", async () => {
        const c = { localName: "c", namespaceUri: null };
        const any = (localName: string) => ({ localName, namespaceUri: ANY_NAMESPACE });
        const ambiguous = /^XmlSignatureError: What is to be signed is ambiguous, there is more than one: /;
        const itself = /^XmlSignatureError: The new signature would match what is to be signed, and can't sign itself: /;
        const repeated = /^XmlSignatureError: A path starts with an ID that is not unique, "b": /;
        // they depend on what is signed
        const missing = /^XmlSignatureError: The document doesn't contain what is to be signed: /;
        const withId = '<r><b Id="b"><c/></b></r>';
        const [signed] = await sign("<r/>", [{ target: "document" }], { objects: ["<x/>"] });
        for (const [xml, target, error, others = {}, id] of [
            [withId, { id: "b" }, itself, { id: "b" }],
            [withId, { id: "b" }, ambiguous, { signatureValueId: "b" }],
            [withId, { id: "b" }, ambiguous, {}, "b"],
            [withId, { path: [{ id: "b" }, c] }, repeated, { id: "b" }],
            [withId, { path: [{ id: "b" }, c] }, repeated, { signatureValueId: "b" }],
            [withId, { path: [{ id: "b" }, c] }, repeated, {}, "b"],
            ["<r/>", ds("SignedInfo"), missing],
            ["<r/>", ds("DigestValue"), missing],
            ["<r/>", { id: "b" }, missing, { signatureValueId: "b" }],
            ["<r><DigestValue/></r>", any("DigestValue"), ambiguous],
            ["<r><Signature/></r>", any("Signature"), itself],
            [signed, ds("Signature"), itself],
            [signed, { path: ["document", r, ds("Signature")] }, itself],
            [signed, ds("SignatureValue"), ambiguous],
            [signed, { path: [ds("Signature"), ds("SignedInfo")] }, ambiguous],
            [signed, { path: ["document", r, ds("Signature"), ds("SignatureValue")] }, ambiguous],
            [signed, { path: ["document", r, ds("Signature"), ds("KeyInfo")] }, ambiguous]
        ] as [string, ReferenceOptions["target"], RegExp, Partial<SignOptions>?, string?][]) {
            for (const uri of ["", null] as const) {
                const references = [{ uri, target, id, transforms: [EXCLUSIVE_C14N] }];
                const options = {
                    privateKey: signerKey,
                    keyInfo: { certificates: [signerCertificate] },
                    idAttributes: ["Id"],
                    ...others,
                    references
                };
                await refusesToSign(xml, options, error);
            }
        }
    });

    test("can be to the document element, whatever the signature has", async () => {
        const references = [{ uri: null, target: "root" }] as const;
        for (const others of [
            { signatureValueId: "v" },
            { keyInfo: { id: "k", xml: "<KeyName/>" } },
            { objects: [{ id: "o", xml: "<x/>" }] },
            { id: "s", idAttributes: ["Id"] }
        ]) {
            for (const signed of await sign("<r/>", [...references], others)) {
                const result = verifyXml(signed, { key: { publicKey: signerPem }, references });
                assert.equal(namesOf(referencesOf(result)[0].path), "r");
            }
        }
    });

    test("finds nothing around the signature that isn't there", async () => {
        // what src/context.ts reads the content of the signature in
        for (const namespaceUri of [null, ANY_NAMESPACE]) {
            const around = { localName: "context-of-xmldsig-wasm", namespaceUri };
            for (const path of [
                [around, ds("Signature"), ds("Object")],
                ["document", around, ds("Signature"), ds("Object")]
            ] as const) {
                for (const uri of ["", null, undefined] as const) {
                    const options = { privateKey: signerKey, idAttributes: ["Id"], objects: ["<x/>"], references: [{ uri, target: { path } }] };
                    await refusesToSign("<r/>", options, /The document doesn't contain what is to be signed: an element at the path /);
                }
            }
            // the same in what isn't there yet when the signature is made
            const target = { path: [around, ds("Signature"), ds("SignatureValue")] } as const;
            const xml = `<${around.localName}><Signature xmlns="${NAMESPACES.ds}"><SignatureValue/></Signature></${around.localName}>`;
            for (const signed of await sign(`<r>${xml}</r>`, [{ uri: null, target }])) {
                const result = verifyXml(signed, { ...trust, signature: { index: 1 }, references: [{ uri: null, target }] });
                assert.equal(namesOf(referencesOf(result)[0].path), `r/${around.localName}/Signature/SignatureValue`);
            }
        }
    });

    test("counts the new signature where it is placed", async () => {
        const [xml] = await sign("<r><x/></r>", [{ target: "document" }]);
        const error = /: The new signature would match what is to be signed|: The document doesn't contain what is to be signed/;
        for (const position of ["append", "prepend"] as const) {
            for (const index of [0, 1]) {
                for (const inside of [[], [ds("SignatureValue")], [ds("KeyInfo")]]) {
                    const target = { path: ["document", r, ds("Signature", index), ...inside] } as const;
                    const references = [{ uri: null, target }];
                    const location = { element: "root", position } as const;
                    // the signature that was there, with the index that it has afterwards
                    if (index === (position === "append" ? 0 : 1)) {
                        const signature = { index: 1 - index };
                        for (const signed of await sign(xml, references, { location })) {
                            const result = verifyXml(signed, { ...trust, signature, references });
                            assert.equal(
                                namesOf(referencesOf(result)[0].path),
                                ["r", "Signature", ...inside.map(({ localName }) => localName)].join("/")
                            );
                        }
                    } else {
                        await refusesToSign(xml, { privateKey: signerKey, references, location }, error);
                    }
                }
            }
        }
    });

    test("rejects URIs that don't say which reference is meant", async () => {
        const xml = `<r>${A}${B}</r>`;
        const inside = { path: [b, a] } as const;
        const refuses = (references: ReferenceOptions[], message: string) =>
            refusesToSign(xml, { privateKey: signerKey, references }, new XmlSignatureError(message));
        const twice = [
            { uri: null, target: b },
            { uri: null, target: inside }
        ];
        await refuses(twice, "Only one of the references can be without a URI");
        const message = "If one of the references to an element has an empty URI, no other one can have that";
        await refuses(
            [
                { uri: "", target: b },
                { uri: "", target: inside }
            ],
            message
        );
        await refuses([{ uri: "", target: b }, { target: "document" }], message);
        // these are the same
        for (const signed of await sign(xml, [{ uri: "", target: "document", transforms: [ENVELOPED_SIGNATURE] }, { target: "document" }])) {
            assert.ok(verifyXml(signed, trust).valid);
        }
    });
});
