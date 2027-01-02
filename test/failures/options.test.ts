// Options that can't be used: each function throws, and names the option.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { runInNewContext } from "node:vm";
import * as web from "../../src/browser.ts";
import {
    canonicalizeXml,
    canonicalizeXmlStream,
    DIGEST,
    listSignatures,
    listSignaturesStream,
    Signer,
    signXml,
    signXmlAsync,
    signXmlStream,
    TRANSFORM,
    Verifier,
    verifyXml,
    verifyXmlAsync,
    verifyXmlStream
} from "../../src/index.ts";
import type { VerifyOptions } from "../../src/index.ts";
import { WorkerPool } from "../../src/pool.ts";
import { pool } from "../support/everywhere.ts";
import {
    enveloped,
    fixture,
    rootReferences as references,
    signerCertificate,
    signerKey as privateKey,
    signerPem,
    streamOf,
    idAttributes
} from "../support/helpers.ts";

const key = { publicKey: signerPem };
const signed = signXml("<r/>", enveloped);

/** Calls each function that signs once, with options that the compiler would reject. */
async function failsToSign(options: object, message: RegExp | object): Promise<void> {
    assert.throws(() => signXml("<r/>", options as never), message);
    await assert.rejects(signXmlAsync("<r/>", options as never), message);
    await assert.rejects(signXmlStream(streamOf("<r/>"), options as never).next(), message);
    await assert.rejects(pool.signXml("<r/>", options as never), message);
    await assert.rejects(pool.signXmlStream(streamOf("<r/>"), options as never).next(), message);
    await assert.rejects(web.signXml("<r/>", options as never), message);
}

/** Calls each function that verifies once. */
async function failsToVerify(options: object, message: RegExp | object): Promise<void> {
    assert.throws(() => verifyXml(signed, options as never), message);
    await assert.rejects(verifyXmlAsync(signed, options as never), message);
    await assert.rejects(verifyXmlStream(streamOf(signed), options as never), message);
    await assert.rejects(pool.verifyXml(signed, options as never), message);
    await assert.rejects(pool.verifyXmlStream(streamOf(signed), options as never), message);
    await assert.rejects(web.verifyXml(signed, options as never), message);
}

/** Calls each function that lists signatures or canonicalizes once. */
async function failsToRead(options: object, message: RegExp | object): Promise<void> {
    const canonicalizing = { algorithm: TRANSFORM.EXCLUSIVE_C14N, ...options } as never;
    assert.throws(() => listSignatures(signed, options as never), message);
    await assert.rejects(listSignaturesStream(streamOf(signed), options as never), message);
    await assert.rejects(web.listSignatures(signed, options as never), message);
    assert.throws(() => canonicalizeXml(signed, canonicalizing), message);
    await assert.rejects(canonicalizeXmlStream(streamOf(signed), canonicalizing).next(), message);
    await assert.rejects(web.canonicalizeXml(signed, canonicalizing), message);
}

describe("unknown options", () => {
    test("rejects options that don't exist", async () => {
        const [reference] = references;
        for (const [options, name] of [
            [{ prefx: "ds" }, "prefx"],
            [{ references: [{ ...reference, digestAlgoritm: DIGEST.SHA512 }] }, "references[0].digestAlgoritm"],
            [{ references: [reference, { ...reference, target: { localName: "r", namespace: "urn:r" } }] }, "references[1].target.namespace"],
            [
                { references: [{ ...reference, transforms: [{ algorithm: TRANSFORM.XPATH, xpath: "x", namespace: {} }] }] },
                "references[0].transforms[0].namespace"
            ],
            [{ keyInfo: { certificate: signerPem } }, "keyInfo.certificate"],
            [{ objects: [{ xml: "", Id: "x" }] }, "objects[0].Id"],
            [{ signedInfo: { digestAlgorithm: DIGEST.SHA512 } }, "signedInfo.digestAlgorithm"],
            [{ location: { element: "root", position: "append", before: true } }, "location.before"],
            [{ externalContent: new Map() }, "externalContent"]
        ] as const) {
            const start = `Unknown option ${name}: there are only `;
            await failsToSign(
                { privateKey, references, ...options },
                (error: Error) => error instanceof TypeError && error.message.startsWith(start)
            );
        }
        await failsToVerify({ key, allowSHA1: true }, /^TypeError: Unknown option allowSHA1: there are only .*allowSha1/);
        await failsToVerify({ key: { trustedCertificates: [signerPem], checkValidty: false } }, /^TypeError: Unknown option key.checkValidty/);
        await failsToVerify({ key, signature: { ID: "x" } }, /^TypeError: Unknown option signature.ID/);
        const findKey = () => ({ ...key, chekValidity: true });
        assert.throws(() => verifyXml(signed, { key: { findKey } }), /^TypeError: Unknown option key.chekValidity/);
        await assert.rejects(web.verifyXml(signed, { key: { findKey } }), /^TypeError: Unknown option key.chekValidity/);

        await failsToRead({ allowDTD: true }, /Unknown option allowDTD/);
        assert.throws(() => new WorkerPool({ maxWorkers: 1, max: 1 } as never), new TypeError("Unknown option max: there are only maxWorkers"));
    });

    test("says where the options for SignedInfo belong", async () => {
        const inclusiveNamespaces = ["xsd"];
        for (const [options, place] of [
            [{ canonicalizationAlgorithm: TRANSFORM.C14N }, "canonicalizationAlgorithm belongs to "],
            [{ inclusiveNamespaces }, "inclusiveNamespaces belongs to one of the references, or to "],
            [{ inclusiveNamespaces, signedInfo: { inclusiveNamespaces } }, "inclusiveNamespaces belongs to one of the references, or to "]
        ] as const) {
            const error = new TypeError(`The option ${place}signedInfo`);
            await failsToSign({ privateKey, references, ...options }, error);
            for (const AnySigner of [Signer, web.Signer as unknown as typeof Signer]) {
                assert.throws(() => new AnySigner({ privateKey, ...options } as never), error);
            }
        }
        const ofSigner = new TypeError("The option inclusiveNamespaces belongs to one of the references, or to signedInfo of the Signer");
        assert.throws(() => new Signer({ privateKey }).signXml("<r/>", { references, inclusiveNamespaces } as never), ofSigner);
        await assert.rejects(new web.Signer({ privateKey }).signXml("<r/>", { references, inclusiveNamespaces } as never), ofSigner);
    });

    test("rejects options that belong to the constructor or to its methods", async () => {
        for (const { Signer: AnySigner, Verifier: AnyVerifier } of [
            { Signer, Verifier },
            web as unknown as { Signer: typeof Signer; Verifier: typeof Verifier }
        ]) {
            const ofSignature = { references, id: "x", signatureValueId: "x", objects: [], location: { element: "root", position: "append" } };
            for (const [name, value] of [...Object.entries(ofSignature), ["keyInfo", { xml: "<k/>" }], ["keyInfo", { id: "k" }]] as const) {
                assert.throws(
                    () => new AnySigner({ privateKey, [name]: value } as never),
                    /^TypeError: The option \S+ is for one signature, so it can't be/
                );
            }
            assert.throws(() => new AnyVerifier({ key, signature: { index: 0 } } as never), /^TypeError: The option signature is for one document/);
            const signer = new AnySigner({ privateKey, idAttributes });
            const verifier = new AnyVerifier({ key, idAttributes });
            const sign = async (options: object) => signer.signXml("<r/>", { references, ...options } as never);
            const verify = async (options: object) => verifier.verifyXml(signed, options as never);
            for (const [name, value] of Object.entries({
                privateKey,
                prefix: "ds",
                signedInfo: {},
                keyInfo: { certificates: [signerPem] },
                allowDtd: true,
                limits: {}
            })) {
                await assert.rejects(sign({ [name]: value }), /^TypeError: The option \S+ can only be given to the Signer/);
            }
            for (const [name, value] of Object.entries({
                key: { publicKey: fixture("other.crt.pem") },
                allowSha1: true,
                idAttributes: ["ID"],
                limits: {}
            })) {
                await assert.rejects(verify({ [name]: value }), /^TypeError: The option \S+ can only be given to the Verifier/);
            }
            // undefined is the same as not there
            await sign({ prefix: undefined, unknown: undefined });
            assert.ok((await verify({ key: undefined })).valid);
        }
    });

    test("takes objects that have more than options, if they aren't plain ones", async () => {
        class KeyStore {
            readonly name = "partners";
            readonly keys = new Map([["RSA", signerPem]]);
            findKey() {
                return { publicKey: this.keys.get("RSA")! };
            }
        }
        assert.ok(verifyXml(signed, { key: new KeyStore(), idAttributes }).valid);
        assert.ok((await web.verifyXml(signed, { key: new KeyStore(), idAttributes })).valid);
        const named = Object.assign(Object.create(new KeyStore()) as KeyStore, { alias: "RSA" });
        assert.ok(verifyXml(signed, { key: named, idAttributes }).valid);
        // of another realm, where Object.prototype is another one
        const foreign = runInNewContext("({ key, allowSHA1: true })", { key, idAttributes }) as VerifyOptions;
        assert.throws(() => verifyXml(signed, foreign), /Unknown option allowSHA1/);
        assert.throws(
            () => verifyXml(signed, Object.assign(Object.create(null) as VerifyOptions, { key, allowSHA1: true, idAttributes })),
            /Unknown option allowSHA1/
        );
    });
});

describe("options that inherit others", () => {
    const inheriting = (defaults: object, own: object) => Object.assign(Object.create(defaults) as object, own);

    test("can't have unknown options of their own", async () => {
        const signing = { privateKey, references, idAttributes };
        await failsToSign(inheriting(signing, { refrences: references }), /^TypeError: Unknown option refrences: /);
        await failsToSign(inheriting(inheriting(signing, {}), { refrences: references }), /^TypeError: Unknown option refrences: /);
        const reference = inheriting(references[0], { digestAlgoritm: DIGEST.SHA512 });
        await failsToSign({ ...signing, references: [reference] }, /^TypeError: Unknown option references\[0\]\.digestAlgoritm: /);
        await failsToVerify(inheriting({ key, idAttributes }, { externalContnt: new Map() }), /^TypeError: Unknown option externalContnt: /);
        assert.throws(
            () => new Signer(inheriting({ privateKey }, { references }) as never),
            /^TypeError: The option references is for one signature/
        );
    });

    test("ignore what they inherit that isn't an option", () => {
        const defaults = { privateKey, references, idAttributes, environment: "test" };
        const xml = '<r Id="r"/>';
        assert.equal(signXml(xml, inheriting(defaults, {}) as never), signXml(xml, { privateKey, references, idAttributes }));
    });
});

describe("values of the wrong type", () => {
    test("takes nothing but an object as the options", async () => {
        for (const options of [undefined, null, "", []] as unknown as object[]) {
            const error = new TypeError("The options have to be an object");
            await failsToSign(options, error);
            await failsToVerify(options, error);
            assert.throws(() => new WorkerPool(options as never), error);
        }
    });

    test("says which option for signing has the wrong type", async () => {
        const [reference] = references;
        const { transforms } = reference;
        const target = 'references[0].target has to be one of "document", "root", an object with id or localName or path';
        for (const [options, message] of [
            [{ references: reference }, "references has to be an array"],
            [{ references: [{ transforms }] }, "The option references[0].target is missing"],
            [{ references: [{ ...reference, target: "#abc" }] }, target],
            [{ references: [{ ...reference, target: {} }] }, target],
            [{ references: [{ ...reference, target: { id: "a", localName: "a" } }] }, target],
            [{ references: [{ ...reference, inclusiveNamespaces: "xsd" }] }, "references[0].inclusiveNamespaces has to be an array"],
            [
                { references: [{ ...reference, transforms: [{ algorithm: TRANSFORM.XPATH, xpath: "true()", namespaces: "ds" }] }] },
                "references[0].transforms[0].namespaces has to be an object with a namespace for each prefix"
            ],
            [{ signedInfo: { inclusiveNamespaces: "xsd" } }, "signedInfo.inclusiveNamespaces has to be an array"],
            [{ signedInfo: { canonicalizationAlgorithm: null } }, "signedInfo.canonicalizationAlgorithm has to be a string"],
            [{ signedInfo: TRANSFORM.C14N }, "signedInfo has to be an object with canonicalizationAlgorithm, inclusiveNamespaces"],
            [{ location: { element: "root", position: "inside" } }, 'location.position has to be "append", "prepend", "before" or "after"'],
            [{ location: { element: "root" } }, "The option location.position is missing"],
            [{ objects: "<o/>" }, "objects has to be an array"],
            [{ objects: [{ id: "o" }] }, "The option objects[0].xml is missing"],
            [{ keyInfo: { certificates: signerPem } }, "keyInfo.certificates has to be an array"],
            [{ keyInfo: { x509Data: "issuerSerial" } }, "keyInfo.x509Data has to be an array"],
            [
                { keyInfo: { certificates: [signerPem], x509Data: ["certificate", "issuerSerials"] } },
                'keyInfo.x509Data[1] has to be "certificate", "issuerSerial", "subjectKeyId" or "subjectName"'
            ],
            ...[null, "", "a:b", "xmldsig"].map(
                prefix => [{ prefix }, "prefix has to be a namespace prefix: an XML name without a colon that doesn't start with xml"] as const
            )
        ] as const) {
            await failsToSign({ privateKey, references, ...options }, new TypeError(message));
        }
    });

    test("says which option for verifying has the wrong type", async () => {
        const signature = 'signature has to be one of "only", an object with id or index';
        for (const [options, message] of [
            [{ key: { trustedCertificates: signerPem } }, "key.trustedCertificates has to be an array"],
            [{ idAttributes: "Id" }, "idAttributes has to be an array"],
            [{ signature: 0 }, signature],
            [{ signature: "last" }, signature],
            [{ signature: null }, signature],
            [{ signature: {} }, signature],
            ...["0", -1, 0.5, NaN].map(index => [{ signature: { index } }, "signature.index has to be a whole number, from 0"] as const),
            [{ references: {} }, "references has to be an array"],
            [{ references: [{ target: "root" }] }, "The option references[0].uri is missing"],
            [{ references: [{ uri: null }] }, "The option references[0].target is missing"],
            ...["#a", "a", 0, false].map(
                uri => [{ references: [{ uri, target: "root" }] }, 'references[0].uri has to be "" for an empty one, or null for none'] as const
            ),
            [{ references: [{ uri: "", target: "root", type: "a" }] }, "Unknown option references[0].type: there are only uri, target"],
            [
                { references: [{ uri: null, target: { localName: "a" } }] },
                "references[0].target.namespaceUri has to be the URI of a namespace, null for none, or ANY_NAMESPACE"
            ],
            [{ references: Array(2).fill({ uri: "", target: "root" }) }, "references can only have one for each uri"],
            [{ externalContent: { a: Buffer.from("a") } }, "externalContent has to be a Map with the content for each URI"],
            [{ externalContent: new Map([["a", "a"]]) }, 'externalContent.get("a") has to be a Uint8Array'],
            ...["", "#a", "a#b", 1].map(
                uri =>
                    [
                        { externalContent: new Map([[uri, Buffer.from("a")]]) },
                        `externalContent can only have URIs for something outside of the document, without a fragment, not ${JSON.stringify(uri)}`
                    ] as const
            )
        ] as const) {
            await failsToVerify({ key, ...options }, new TypeError(message));
        }
        await failsToVerify({ key, idAttributes: ["wsu:Id"] }, /"wsu:Id" has to be written as \{ localName, namespaceUri, prefix \}/);
    });

    test("doesn't take anything but true and false for what allows weak things", async () => {
        const trust = { trustedCertificates: [signerPem] };
        for (const value of ["false", "true", "", 0, 1, null, {}]) {
            const message = (name: string) => new TypeError(`${name} has to be true or false`);
            for (const name of ["allowSha1", "allowSha1Certificates", "allowRsa1024", "allowDtd", "allowXPath"]) {
                await failsToVerify({ key: trust, [name]: value, idAttributes }, message(name));
            }
            for (const [name, wrongKey] of [
                ["key.checkValidity", { ...trust, checkValidity: value }],
                ["key.acceptAnyCertificate", { acceptAnyCertificate: value }]
            ] as const) {
                await failsToVerify({ key: wrongKey, idAttributes }, message(name));
                assert.throws(() => verifyXml(signed, { key: { findKey: () => wrongKey as never }, idAttributes }), message(name));
            }
            await failsToSign({ privateKey, references, allowDtd: value, idAttributes }, message("allowDtd"));
            await failsToSign({ privateKey, references, keyInfo: { keyValue: value }, idAttributes }, message("keyInfo.keyValue"));
            await failsToRead({ allowDtd: value }, message("allowDtd"));
        }
        assert.ok(verifyXml(signed, { key: { ...trust, checkValidity: undefined }, allowSha1: undefined, allowDtd: false, idAttributes }).valid);
    });
});

describe("limits", () => {
    test("have to be numbers, and the budget true or false", async () => {
        const number = "a whole number from 1, or Infinity";
        const names = "maxSize, maxReferences, maxTransforms, maxCertificates, budget";
        const numbers = [0, -1, 1.5, NaN, -Infinity, "1000", null, true, 1000n];
        for (const [limits, message] of [
            ...numbers.map(maxSize => [{ maxSize }, `limits.maxSize has to be ${number}`] as const),
            ...["maxReferences", "maxTransforms", "maxCertificates"].map(name => [{ [name]: 0 }, `limits.${name} has to be ${number}`] as const),
            [{ budget: 0 }, "limits.budget has to be true or false"],
            [{ maxWork: 1 }, `Unknown option limits.maxWork: there are only ${names}`],
            [100, `limits has to be an object with ${names}`]
        ] as const) {
            const error = new TypeError(message);
            await failsToVerify({ key, limits }, error);
            await failsToSign({ privateKey, references, limits }, error);
            await failsToRead({ limits }, error);
        }
    });
});

describe("keys and certificates", () => {
    test("says so if there is no key", async () => {
        for (const options of [{}, { key: undefined }, { key: null }, { key: signerPem }]) {
            const message = /needs the option key, an object such as/;
            await failsToVerify(options, message);
            assert.throws(() => new Verifier(options as never), message);
            assert.throws(() => new web.Verifier(options as never), message);
        }
    });

    test("says which key or certificate is missing, as when an environment variable isn't set", async () => {
        for (const missing of [undefined, null]) {
            const certificates = [signerPem, missing];
            const isMissing = `has to be a certificate, but is ${missing}`;
            await failsToSign({ privateKey, references, keyInfo: { certificates } }, new TypeError(`keyInfo.certificates[1] ${isMissing}`));
            await failsToVerify({ key: { trustedCertificates: certificates } }, new TypeError(`key.trustedCertificates[1] ${isMissing}`));
            const trustedKeys = new TypeError(`key.trustedKeys[1] has to be a public key or a certificate, but is ${missing}`);
            await failsToVerify({ key: { trustedKeys: certificates } }, trustedKeys);
        }
        await failsToSign({ privateKey: null, references }, new TypeError("privateKey has to be a private key, but is null"));
        await failsToVerify({ key: { secret: 1234 } }, new TypeError("key.secret has to be a secret, but is number"));
    });

    test("names the key or certificate that can't be used", async () => {
        const text = "not PEM";
        const der = new Uint8Array([0x30, 0x00]);
        /** An error that starts with the option's name, only once, and has the one of node:crypto or Web Crypto as its cause. */
        const unusable = (name: string) => (error: Error) => {
            assert.ok(error instanceof TypeError && error.cause instanceof Error, String(error));
            assert.equal(error.message, `${name} can't be used: ${error.cause.message}`);
            // whoever sees it may not be meant to see a key
            assert.ok(!error.message.includes(text), error.message);
            return true;
        };
        for (const [options, name] of [
            [{ privateKey: text }, "privateKey"],
            [{ privateKey: der }, "privateKey"],
            [{ privateKey: {} }, "privateKey"],
            [{ secret: text }, "secret"],
            [{ secret: new Uint8Array() }, "secret"],
            [{ privateKey, keyInfo: { certificates: [signerPem, text] } }, "keyInfo.certificates[1]"],
            [{ privateKey, keyInfo: { certificates: [signerPem, der] } }, "keyInfo.certificates[1]"]
        ] as const) {
            await failsToSign({ references, ...options }, unusable(name));
        }
        for (const publicKey of [text, der, {}] as never[]) {
            const options = { references, publicKey, sign: () => new Uint8Array() };
            await assert.rejects(signXmlAsync("<r/>", options), unusable("publicKey"));
            await assert.rejects(signXmlStream(streamOf("<r/>"), options).next(), unusable("publicKey"));
            await assert.rejects(web.signXml("<r/>", options), unusable("publicKey"));
        }
        for (const [wrongKey, name] of [
            [{ publicKey: text }, "key.publicKey"],
            [{ publicKey: der }, "key.publicKey"],
            [{ secret: text }, "key.secret"],
            [{ secret: new Uint8Array() }, "key.secret"],
            [{ trustedCertificates: [""] }, "key.trustedCertificates[0]"],
            [{ trustedCertificates: [signerPem, der] }, "key.trustedCertificates[1]"],
            [{ trustedKeys: [signerPem, text] }, "key.trustedKeys[1]"],
            [{ trustedKeys: [signerPem, der], trustedCertificates: [signerPem] }, "key.trustedKeys[1]"]
        ] as [never, string][]) {
            await failsToVerify({ key: wrongKey }, unusable(name));
            assert.throws(() => verifyXml(signed, { key: { findKey: () => wrongKey } }), unusable(name));
            await assert.rejects(web.verifyXml(signed, { key: { findKey: () => wrongKey } }), unusable(name));
        }
        // DER always says how long something is
        const withoutLength = { trustedCertificates: [new Uint8Array([0x30, 0x80])] };
        await failsToVerify({ key: withoutLength }, unusable("key.trustedCertificates[0]"));
        await assert.rejects(
            web.verifyXml(signed, { key: withoutLength }),
            new TypeError("key.trustedCertificates[0] can't be used: Invalid DER length")
        );
        const withMore = { trustedCertificates: [new Uint8Array([...signerCertificate.raw, 0])] };
        await assert.rejects(
            web.verifyXml(signed, { key: withMore }),
            new TypeError("key.trustedCertificates[0] can't be used: Trailing data in X.509 certificate")
        );
        // only node:crypto has these
        const certificates = [signerCertificate] as never[];
        await assert.rejects(web.verifyXml(signed, { key: { trustedCertificates: certificates } }), unusable("key.trustedCertificates[0]"));
        await assert.rejects(web.signXml("<r/>", { privateKey, keyInfo: { certificates } }), unusable("keyInfo.certificates[0]"));
    });
});
