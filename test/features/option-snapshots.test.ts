// When options are read, and how: later changes of them have no effect, and they don't have to be plain objects.
import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import {
    DIGEST,
    listSignaturesStream,
    NAMESPACES,
    Signer,
    signXml,
    signXmlStream,
    TRANSFORM,
    Verifier,
    verifyXml,
    verifyXmlAsync,
    verifyXmlStream
} from "../../src/index.ts";
import type { KnownKey, ListOptions, SignatureOptions, SignerOptions, SignOptions, VerifyOptions, VerifyResult } from "../../src/index.ts";
import { readCertificateIds } from "../../src/x509.ts";
import { serialOf } from "../support/certificate.ts";
import { documents, split } from "../support/documents.ts";
import { pool } from "../support/everywhere.ts";
import {
    caCertificate,
    certificateOf,
    enveloped,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    outcome,
    readAll,
    rootReferences,
    secret,
    sha256,
    signerCertificate,
    signerKey,
    signStream,
    streamOf,
    idAttributes
} from "../support/helpers.ts";
import { signedWithCertificate, trusts } from "../support/issuing.ts";
import { digest, issuerSerial, signedWithKeyInfo, ski } from "../support/key-info.ts";

describe("options of a function", () => {
    test("signing a stream takes the options as they are when it is called, not when the result is read", async () => {
        const xml = '<r xmlns:p="urn:p"><a Id="a"/><b Id="b"/></r>';
        const reference = { target: { id: "a" }, transforms: [EXCLUSIVE_C14N], inclusiveNamespaces: ["p"] };
        const options: SignOptions = {
            privateKey: signerKey,
            id: "early",
            references: [reference],
            location: { element: { id: "b" }, position: "after" },
            keyInfo: { id: "info", xml: "<k/>" },
            objects: [{ xml: "<o/>" }],
            idAttributes
        };
        const expected = signXml(xml, options);
        const { privateKey, idAttributes: _, ...ofSignature } = options as SignOptions & { privateKey: string };
        const streams = [signXmlStream(streamOf(xml), options), new Signer({ privateKey, idAttributes }).signXmlStream(streamOf(xml), ofSignature)];
        options.id = "late";
        reference.target.id = "b";
        reference.transforms.pop();
        reference.inclusiveNamespaces.pop();
        Object.assign(options.location!.element, { id: "a" });
        options.keyInfo!.xml = "<other/>";
        Object.assign(options.objects![0], { xml: "<other/>" });
        for (const stream of streams) {
            assert.equal(await readAll(stream), expected);
        }
    });

    test("signing in the browser entry takes the options as they are when it is called, before its first await", async () => {
        const xml = '<r xmlns:p="urn:p"><a Id="a">one</a><b Id="b">two</b></r>';
        const bytes = new TextEncoder().encode(xml);
        const mutableSecret = secret.slice();
        const inclusiveNamespaces = ["p"];
        const transforms: web.TransformUri[] = [EXCLUSIVE_C14N];
        const reference: web.ReferenceOptions = { target: { id: "a" }, transforms, inclusiveNamespaces, type: "original" };
        const options: web.SignOptions = {
            secret: mutableSecret,
            id: "original",
            idAttributes: [{ localName: "Id", namespaceUri: null }],
            signedInfo: { inclusiveNamespaces },
            references: [reference],
            location: { element: { id: "b" }, position: "after" },
            keyInfo: { id: "info", xml: "<k/>" },
            objects: [{ id: "obj", xml: "<item/>" }]
        };
        const expected = signXml(xml, { ...options, secret });
        const { secret: ownSecret, idAttributes, signedInfo, ...ofSignature } = options as web.SignOptions & { secret: Uint8Array };
        const signer = new web.Signer({ secret: ownSecret, idAttributes, signedInfo });
        const pending = [web.signXml(bytes, options), signer.signXml(xml, ofSignature)];
        mutableSecret.fill(0);
        options.id = "changed";
        Object.assign(options.idAttributes![0], { localName: "Other" });
        inclusiveNamespaces.pop();
        options.signedInfo!.canonicalizationAlgorithm = TRANSFORM.C14N;
        options.keyInfo!.xml = "<other/>";
        Object.assign(options.objects![0], { xml: "<other/>" });
        Object.assign(options.location!.element, { id: "a" });
        Object.assign(reference.target, { id: "b" });
        transforms[0] = TRANSFORM.C14N;
        reference.type = "changed";
        for (const result of await Promise.all(pending)) {
            assert.equal(result, expected);
        }
    });

    test("verifying takes the options as they are when it is called, also for the second pass", async () => {
        const [ofSigner] = split(enveloped);
        const signer = new Signer(ofSigner);
        const signed = (id: string) => signer.signXml(`<x Id="${id}-x"/>`, { id, references: rootReferences });
        for (const [xml, expected] of [
            [`<r>${signed("a")}${signed("b")}</r>`, ["r/x"]],
            [
                `<r>${signed("a")}${signed("a").replaceAll("a-x", "b-x")}</r>`,
                "The document contains more than one signature that could be the one to verify"
            ]
        ] as const) {
            for (const verify of [
                (options: VerifyOptions) => verifyXmlAsync(xml, options),
                (options: VerifyOptions) => verifyXmlStream(streamOf(xml), options),
                ({ key, signature, idAttributes }: VerifyOptions) => new Verifier({ key, idAttributes }).verifyXmlAsync(xml, { signature }),
                ({ key, signature, idAttributes }: VerifyOptions) => new Verifier({ key, idAttributes }).verifyXmlStream(streamOf(xml), { signature })
            ]) {
                const signature = { id: "a" };
                const findKey = async () => {
                    signature.id = "changed while it waits";
                    return { publicKey: signerCertificate };
                };
                const pending = verify({ key: { findKey }, signature, idAttributes });
                signature.id = "b";
                const result = await pending;
                assert.deepEqual(outcome(result), expected);
                assert.ok(!result.valid || result.references[0].uri === "#a-x");
            }
        }
    });

    test("listing signatures takes the options as they are when it is called", async () => {
        const xml = "<!DOCTYPE r><r/>";
        for (const list of [
            (options: ListOptions) => web.listSignatures(xml, options),
            (options: ListOptions) => listSignaturesStream(streamOf(xml), options)
        ]) {
            const options = { allowDtd: false };
            const pending = list(options);
            options.allowDtd = true;
            await assert.rejects(pending, /DTD/);
            assert.deepEqual(await list(options), []);
        }
    });
});

describe("options of a Signer or a Verifier", () => {
    test("a Signer and a Verifier read the keys and certificates only when they are created", () => {
        const privateKey = Buffer.from(signerKey);
        const certificate = Buffer.from(signerCertificate.raw);
        const ca = Buffer.from(caCertificate.raw);
        const secret = Buffer.from("0123456789abcdef0123456789abcdef");
        const options: SignerOptions = { privateKey, keyInfo: { certificates: [certificate] }, idAttributes };
        const signer = new Signer(options);
        const verifier = new Verifier({ key: { trustedCertificates: [ca] }, idAttributes });
        const hmac = { signer: new Signer({ secret, idAttributes }), verifier: new Verifier({ key: { secret }, idAttributes }) };
        for (const input of [privateKey, certificate, ca, secret]) {
            input.fill(0);
        }
        options.prefix = "changed";

        const signed = signer.signXml(documents[2], { references: rootReferences });
        assert.equal(signed, signXml(documents[2], enveloped));
        assert.deepEqual(outcome(verifier.verifyXml(signed)), ["r"]);
        assert.deepEqual(outcome(hmac.verifier.verifyXml(hmac.signer.signXml(documents[2], { references: rootReferences }))), ["r"]);
    });

    // it is always the same Buffer, so whoever has the certificate can change it
    test("nothing depends on the raw of an X509Certificate", async () => {
        const { raw } = signerCertificate;
        const original = raw.toString("base64");
        const identified = [
            issuerSerial(serialOf(signerCertificate)),
            ski(readCertificateIds(raw).subjectKeyId!),
            digest(DIGEST.SHA256, sha256(raw))
        ].map(signedWithKeyInfo);
        for (const xml of [...identified, signedWithCertificate(signerCertificate)]) {
            const certificate = new X509Certificate(raw);
            const key = { trustedCertificates: [certificate] };
            const verifier = new Verifier({ key, idAttributes });
            certificate.raw.fill(0);
            const hasOriginal = (result: VerifyResult<unknown>) => result.valid && result.certificate!.raw.toString("base64") === original;
            for (const verify of [
                () => verifier.verifyXml(xml),
                () => verifier.verifyXmlAsync(xml),
                () => verifier.verifyXmlStream(streamOf(xml)),
                () => new Verifier({ key, idAttributes }).verifyXml(xml)
            ]) {
                const result = await verify();
                assert.deepEqual(outcome(result), ["r"]);
                assert.ok(hasOriginal(result));
            }
            assert.ok(hasOriginal(verifyXml(xml, { key: { publicKey: certificate }, idAttributes })));

            const ofPem = new Verifier({ key: trusts(signerCertificate), idAttributes });
            for (let i = 0; i < 2; i++) {
                const result = ofPem.verifyXml(xml);
                assert.ok(result.valid);
                // also if somebody has changed that of an earlier result
                assert.ok(hasOriginal(result));
                result.certificate!.raw.fill(0);
            }
        }

        const certificate = new X509Certificate(raw);
        const signer = new Signer({ privateKey: signerKey, keyInfo: { certificates: [certificate] }, idAttributes });
        certificate.raw.fill(0);
        assert.equal(signer.signXml(documents[2], { references: rootReferences }), signXml(documents[2], enveloped));
        // also if it was changed before that
        assert.equal(signXml(documents[2], { ...enveloped, keyInfo: { certificates: [certificate] } }), signXml(documents[2], enveloped));
    });

    test("an X509Certificate can have a toString of its own", () => {
        class Named extends X509Certificate {
            override toString(): string {
                return `Certificate of ${this.subject}`;
            }
        }
        const certificate = new Named(signerCertificate.raw);
        const xml = signXml("<r/>", { ...enveloped, keyInfo: { certificates: [certificate] } });
        assert.ok(xml.includes(signerCertificate.raw.toString("base64").slice(0, 60)));
        assert.deepEqual(outcome(verifyXml(xml, { key: { trustedCertificates: [certificate] }, idAttributes })), ["r"]);
    });

    test("a Signer and a Verifier read all of their other options only when they are created", async () => {
        const idAttributes = [{ localName: "Key", namespaceUri: null }];
        const signedInfo = { inclusiveNamespaces: ["p"] };
        const options = { privateKey: signerKey, signedInfo, keyInfo: undefined, idAttributes, allowDtd: true } satisfies SignerOptions;
        const verifying = { key: { publicKey: signerCertificate }, idAttributes, allowDtd: true };
        const [signer, verifier] = [new Signer(options), new Verifier(verifying)];
        const xml = '<!DOCTYPE r><r xmlns:p="urn:p"><a Key="a"/><b Id="a"/></r>';
        const signature: SignatureOptions = { references: [{ target: { id: "a" }, transforms: [EXCLUSIVE_C14N] }] };
        const expected = signXml(xml, { ...options, ...signature });
        idAttributes[0].localName = "Id";
        signedInfo.inclusiveNamespaces.push("other");
        Object.assign(signedInfo, { canonicalizationAlgorithm: TRANSFORM.C14N });
        Object.assign(options, { keyInfo: {}, prefix: "changed", allowDtd: false });
        verifying.allowDtd = false;

        assert.equal(signer.signXml(xml, signature), expected);
        assert.equal(await signer.signXmlAsync(xml, signature), expected);
        assert.equal(await readAll(signer.signXmlStream(streamOf(xml), signature)), expected);
        for (const result of [
            verifier.verifyXml(expected),
            await verifier.verifyXmlAsync(expected),
            await verifier.verifyXmlStream(streamOf(expected))
        ]) {
            assert.deepEqual(outcome(result), ["r/a"]);
        }
    });

    test("a Verifier reads checkValidity only when it is created", () => {
        const expired = certificateOf("expired");
        const signed = signedWithCertificate(expired);
        type CheckedKey = Exclude<KnownKey, { publicKey: unknown } | { secret: unknown }>;
        for (const key of [{ trustedCertificates: [expired] }, { trustedKeys: [expired] }, { acceptAnyCertificate: true }] as CheckedKey[]) {
            const options = { ...key, checkValidity: true };
            const verifier = new Verifier({ key: options, idAttributes });
            options.checkValidity = false;
            const result = verifier.verifyXml(signed);
            assert.match(String(!result.valid && result.error), /expired/);
            assert.ok(new Verifier({ key: options, idAttributes }).verifyXml(signed).valid);
        }
    });

    test("all functions read validAt when they are called, and a Verifier when it is created", async () => {
        const expired = certificateOf("expired");
        const signed = signedWithCertificate(expired);
        const validAt = new Date(expired.validTo);
        const key = { ...trusts(expired), validAt };
        const verifiers = [new Verifier({ key, idAttributes }), new web.Verifier({ key, idAttributes })];
        const pending = [
            pool.verifyXml(signed, { key, idAttributes }),
            pool.verifyXml(signed, { key, idAttributes }),
            web.verifyXml(signed, { key, idAttributes })
        ];
        validAt.setTime(Date.now());
        for (const result of [...(await Promise.all(pending)), ...verifiers.map(verifier => verifier.verifyXml(signed))]) {
            assert.ok((await result).valid);
        }
    });
});

describe("options that aren't plain objects", () => {
    /** Each plain object and array in it is a proxy, which structuredClone() doesn't take. */
    function proxied<Value extends object>(target: Value): Value {
        return new Proxy(target, {
            get(object, property, receiver) {
                const value: unknown = Reflect.get(object, property, receiver);
                const isPlain =
                    Array.isArray(value) || (typeof value === "object" && value !== null && Object.getPrototypeOf(value) === Object.prototype);
                return isPlain ? proxied(value as object) : value;
            }
        });
    }

    test("reads accessors and inherited properties of the options, and nothing that isn't an option", async () => {
        class IdOf {
            readonly #id: string;
            constructor(id: string) {
                this.#id = id;
            }
            get id(): string {
                return this.#id;
            }
        }
        class WsuId {
            get localName(): string {
                return "Id";
            }
            get namespaceUri(): string {
                return NAMESPACES.wsu;
            }
            get prefix(): string {
                return "wsu";
            }
        }
        const reference = Object.assign(Object.create({ digestAlgorithm: DIGEST.SHA512, type: "urn:t", id: "REF" }) as object, {
            target: new IdOf("x"),
            transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N]
        });
        // not enumerable, so they aren't taken for mistaken options
        for (const name of ["owner", "xml", "element", "references"]) {
            Object.defineProperty(reference, name, {
                get() {
                    throw new Error(`read ${name}`);
                }
            });
        }
        const idAttributes = [new WsuId()];
        const options = { privateKey: signerKey, idAttributes, references: [reference], id: "S", objects: [{ xml: "<o/>" }] };
        const xml = `<r xmlns:u="${NAMESPACES.wsu}" u:Id="x"/>`;
        const signed = signXml(xml, options);
        assert.match(signed, /<Reference Id="REF" Type="urn:t" URI="#x">.*xmlenc#sha512.*<Object><o\/><\/Object>/);
        assert.equal(await signStream(streamOf(xml), options), signed);
        const verifyOptions = { key: { publicKey: signerCertificate }, idAttributes, signature: new IdOf("S") };
        for (const result of [
            verifyXml(signed, verifyOptions),
            await verifyXmlAsync(signed, verifyOptions),
            await verifyXmlStream(streamOf(signed), verifyOptions)
        ]) {
            assert.deepEqual(outcome(result), ["r"]);
        }
    });

    test("takes proxies whose prototypes never end", () => {
        const options = { secret, references: rootReferences, idAttributes };
        const cyclic: typeof options = new Proxy(options, { getPrototypeOf: () => cyclic });
        const endless = (): typeof options => new Proxy(options, { getPrototypeOf: endless });
        for (const proxy of [cyclic, endless()]) {
            assert.equal(signXml('<r Id="r"/>', proxy), signXml('<r Id="r"/>', options));
        }
    });

    test("takes options that are proxies", async () => {
        const xml = '<r xmlns:p="urn:p"><a Key="a">one</a><b Key="b">two</b></r>';
        const bytes = new TextEncoder().encode(xml);
        const idAttributes = [{ localName: "Key", namespaceUri: null }];
        const ofSigner: web.SignerOptions = { secret, idAttributes, signedInfo: { inclusiveNamespaces: ["p"] } };
        const ofSignature: web.SignatureOptions = {
            id: "s",
            references: [{ target: { id: "a" }, transforms: [EXCLUSIVE_C14N], inclusiveNamespaces: ["p"] }],
            location: { element: { id: "b" }, position: "after" },
            keyInfo: { id: "info", xml: "<k/>" },
            objects: ["<o/>", { id: "obj", xml: "<item/>" }]
        };
        const expected = signXml(xml, { ...ofSigner, ...ofSignature, secret });
        const state = proxied({ ...ofSigner, ...ofSignature });
        assert.equal(await web.signXml(xml, state), expected);
        const signer = new web.Signer(proxied(ofSigner));
        assert.equal(await signer.signXml(bytes, proxied(ofSignature)), expected);
        const verification = proxied({ key: { secret }, idAttributes, signature: { id: "s" } });
        const ofDocument = proxied({ signature: { id: "s" } });
        const verifier = new web.Verifier(proxied({ key: { secret }, idAttributes }));
        for (const result of [await web.verifyXml(expected, verification), await verifier.verifyXml(expected, ofDocument)]) {
            assert.ok(result.valid);
            assert.equal(result.references[0].uri, "#a");
        }
    });
});
