// The option limits.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { Budget } from "../../src/budget.ts";
import {
    CANONICALIZATION,
    canonicalizeXml,
    canonicalizeXmlStream,
    listSignatures,
    listSignaturesStream,
    signXml,
    signXmlAsync,
    verifyXml
} from "../../src/index.ts";
import type { ListOptions, SignatureInfo, SignOptions } from "../../src/index.ts";
import { hmacKey, signatureWith, verifyHmac } from "../support/by-hand.ts";
import { external, pool, resultsOf, verifyEverywhere } from "../support/everywhere.ts";
import {
    caCertificate,
    enveloped,
    EXCLUSIVE_C14N as algorithm,
    MB,
    readAll,
    replace,
    secret,
    signerPem,
    signStream,
    streamOf,
    verify,
    idAttributes
} from "../support/helpers.ts";
import { problemIn, trusts } from "../support/issuing.ts";
import { many, manyNamespaces, referencesTo, tooComplex, tooMuchMemory } from "../support/limits.ts";
import { observed } from "../support/observed.ts";

const tooLarge = (maxSize: number) => ({
    name: "XmlSignatureError",
    code: "NOT_ALLOWED",
    message: `The document is larger than limits.maxSize, ${maxSize.toLocaleString("en")} bytes`
});

/** Signs in each way. */
const signers: ((xml: string, options: SignOptions & web.SignOptions) => Promise<string>)[] = [
    async (xml, options) => signXml(xml, options),
    async (xml, options) => signXmlAsync(xml, options),
    async (xml, options) => signStream(streamOf(xml), options),
    async (xml, options) => pool.signXml(xml, options),
    async (xml, options) => readAll(pool.signXmlStream(streamOf(xml), options)),
    async (xml, options) => web.signXml(xml, options)
];

/** Lists in each way. */
const listers: ((xml: string, options: ListOptions) => Promise<SignatureInfo[]>)[] = [
    async (xml, options) => listSignatures(xml, options),
    async (xml, options) => listSignaturesStream(streamOf(xml), options),
    async (xml, options) => web.listSignatures(xml, options)
];

/** Reads a document in each way that doesn't verify it. */
const readers: ((xml: string, options: ListOptions) => Promise<unknown>)[] = [
    ...signers.map(sign => (xml: string, options: ListOptions) => sign(xml, { secret, ...options })),
    ...listers,
    async (xml, options) => canonicalizeXml(xml, { algorithm, ...options }),
    async (xml, options) => readAll(canonicalizeXmlStream(streamOf(xml), { algorithm, ...options })),
    async (xml, options) => web.canonicalizeXml(xml, { algorithm, ...options })
];

/** Without reading the signed content, which takes another pass for each reference. */
async function assertValid(xml: string, options: Parameters<typeof resultsOf>[1]): Promise<void> {
    for (const result of await resultsOf(xml, options)) {
        assert.equal(problemIn(result), "valid");
    }
}

describe("size of a document", () => {
    // in one piece for the parser, and in several
    for (const length of [10, 20_000]) {
        const xml = `<r>${"š".repeat(length)}</r>`;

        test(`is limited in bytes by each function, for ${length} characters`, async () => {
            const size = Buffer.byteLength(xml);
            for (const read of readers) {
                for (const options of [{}, { limits: { maxSize: size } }, { limits: { maxSize: Infinity } }]) {
                    await read(xml, options);
                }
                await assert.rejects(read(xml, { limits: { maxSize: size - 1 } }), tooLarge(size - 1), String(read));
            }
        });

        test(`is limited when verifying, for ${length} characters`, async () => {
            const signed = signXml(xml, { secret });
            const size = Buffer.byteLength(signed);
            for (const maxSize of [size, Infinity]) {
                // also reads the content
                assert.ok(Array.isArray(await verifyEverywhere(signed, { limits: { maxSize } })));
            }
            for (const result of await resultsOf(signed, { key: hmacKey, limits: { maxSize: size - 1 } })) {
                assert.equal(problemIn(result), `NOT_ALLOWED: ${tooLarge(size - 1).message}`);
            }
        });
    }

    test("counts UTF-16 as UTF-8, and no byte order mark", () => {
        const xml = "<r>š</r>";
        for (const document of [`\ufeff${xml}`, Buffer.from(`\ufeff${xml}`), Buffer.from(`\ufeff${xml}`, "utf16le")]) {
            assert.deepEqual(listSignatures(document, { limits: { maxSize: 9 } }), []);
            assert.throws(() => listSignatures(document, { limits: { maxSize: 8 } }), tooLarge(8));
        }
    });

    test("doesn't include externalContent", async () => {
        const content = `<a>${"x".repeat(50_000)}</a>`;
        const signature = signatureWith({ uri: "x", transforms: [algorithm], signed: content });
        const options = { ...external({ x: content }), limits: { maxSize: signature.length } };
        assert.ok(Array.isArray(await verifyEverywhere(signature, options)));
    });

    test("is limited to 1 GB by default, where an endless stream ends", async () => {
        const { state, stream } = observed(Infinity, Buffer.alloc(MB, "x"), "");
        await assert.rejects(listSignaturesStream(stream), /^XmlSignatureError: The document is larger than limits\.maxSize, 1,000,000,000 bytes$/);
        assert.equal(state.read, Math.ceil(1_000_000_000 / MB));
        await assert.rejects(listSignaturesStream(stream, { limits: { maxSize: 5 * MB } }), tooLarge(5 * MB));
        assert.ok(state.read <= 6, String(state.read));
    });
});

describe("size of a start tag", () => {
    test("leaves room for an ID that signing adds, wherever the tag is", () => {
        const references = [{ target: { localName: "a", namespaceUri: null } }];
        const documentOf = (size: number, before: number) => `<r>${" ".repeat(before)}<a b="${"x".repeat(size - 7)}"/>${" ".repeat(20_000)}</r>`;
        // what is read at a time is 16 KB, so the parser has more or less of what follows the tag
        for (const before of [0, 5000, 10_000, 15_000]) {
            for (const [size, isSigned] of [
                [9_982_500, true],
                [9_982_600, false],
                [9_983_000, false]
            ] as const) {
                const xml = documentOf(size, before);
                if (isSigned) {
                    assert.equal(problemIn(verifyXml(signXml(xml, { secret, references, idAttributes }), { key: hmacKey, idAttributes })), "valid");
                } else {
                    const message = /^A start tag of almost 10 MB can't get an ID as well/;
                    assert.throws(() => signXml(xml, { secret, references, idAttributes }), { name: "XmlSignatureError", message });
                }
            }
        }
    });
});

describe("numbers of references, transforms and certificates", () => {
    const xml = '<r><a Id="i0"/></r>';
    const { privateKey } = enveloped;
    const key = trusts(caCertificate);
    const manyCertificates = {
        name: "maxCertificates",
        optionsFor: (count: number) => ({
            privateKey,
            references: referencesTo(1, [algorithm]),
            idAttributes,
            keyInfo: { certificates: Array<string>(count).fill(signerPem) }
        }),
        key,
        limit: 20,
        message: (limit: number) => `KeyInfo has more than ${limit} certificates`
    } as const;
    const cases = [
        {
            name: "maxReferences",
            optionsFor: (count: number) => ({ secret, references: Array(count).fill(referencesTo(1, [algorithm])[0]), idAttributes }),
            key: hmacKey,
            limit: 100,
            message: (limit: number) => `SignedInfo has more than ${limit} references`
        },
        {
            name: "maxTransforms",
            optionsFor: (count: number) => ({ secret, references: referencesTo(1, Array(count).fill(algorithm)), idAttributes }),
            key: hmacKey,
            limit: 100,
            message: (limit: number) => `A Reference has more than ${limit} transforms`
        },
        manyCertificates
    ] as const;

    for (const { name, optionsFor, key, limit, message } of cases) {
        test(`${name} can be raised and lowered in each function`, async () => {
            const options = optionsFor(limit + 1);
            for (const sign of signers) {
                await assert.rejects(sign(xml, options), new RegExp(`can't have more than ${limit} `));
                await assert.rejects(sign(xml, { ...optionsFor(3), limits: { [name]: 2 } }), /can't have more than 2 /);
                await sign(xml, { ...options, limits: { [name]: limit + 1 } });
            }
            const signed = signXml(xml, { ...options, limits: { [name]: Infinity } });
            assert.equal(await verifyEverywhere(signed, { key }), message(limit));
            assert.equal(await verifyEverywhere(signed, { key, limits: { [name]: limit } }), message(limit));
            for (const raised of [limit + 1, Infinity]) {
                await assertValid(signed, { key, idAttributes, limits: { [name]: raised } });
            }
            assert.equal(await verifyEverywhere(signXml(xml, optionsFor(3)), { key, limits: { [name]: 2 } }), message(2));
        });
    }

    test("maxCertificates also applies to a list, and to what findKey gets", async () => {
        const limits = { maxCertificates: 21 };
        const signed = signXml(xml, { ...manyCertificates.optionsFor(21), limits });
        for (const list of listers) {
            assert.equal((await list(signed, {}))[0].error?.message, manyCertificates.message(20));
            assert.equal((await list(signed, { limits }))[0].keyInfo.certificates.length, 21);
        }
        const findKey = ({ certificates }: { certificates: unknown[] }) => (certificates.length === 21 ? { publicKey: signerPem } : undefined);
        assert.ok(Array.isArray(await verifyEverywhere(signed, { key: { findKey }, limits, idAttributes })));
    });

    test("charges the budget for the certificates that there are", () => {
        // SignedInfo has about 1 MB, so 100 times would be too much
        const long = { secret, references: [{ ...referencesTo(1, [algorithm])[0], type: `urn:${"x".repeat(MB)}` }], idAttributes };
        assert.ok(verifyXml(signXml(xml, long), { key: hmacKey, limits: { maxCertificates: Infinity }, idAttributes }).valid);
        const { references } = long;
        const signed = signXml(xml, { ...manyCertificates.optionsFor(200), references, limits: { maxCertificates: 200 } });
        assert.match(verify(signed, key, { limits: { maxCertificates: 200 } }) as string, tooComplex);
        // the same for the signature value, which Web Crypto copies each time
        for (const [count, expected] of [
            [20, /The signature value doesn't match/],
            [200, tooComplex]
        ] as const) {
            const limits = { maxCertificates: count };
            const short = signXml(xml, { ...manyCertificates.optionsFor(count), limits });
            const large = replace(short, "<SignatureValue>", `<SignatureValue>${"A".repeat(2 * MB)}`);
            assert.match(verify(large, key, { limits }) as string, expected);
        }
    });
});

describe("budget", () => {
    const limits = { budget: false };

    // the last test sees every budget of the other functions, but not those in the threads of a pool
    test("can be switched off, also in a pool", async () => {
        const xml = `<r${manyNamespaces(5000)}>${many(100, i => `<a Id="i${i}"/>`)}</r>`;
        const options = { secret, references: referencesTo(100, [CANONICALIZATION.C14N]), idAttributes };
        assert.throws(() => signXml(xml, { ...options, limits: { budget: true } }), tooComplex);
        const signed = signXml(xml, { ...options, limits });
        assert.equal(await pool.signXml(xml, { ...options, limits }), signed);
        assert.equal(await readAll(pool.signXmlStream(streamOf(xml), { ...options, limits })), signed);
        assert.match(verifyHmac(signed) as string, tooComplex);
        const verifying = { key: hmacKey, limits, idAttributes };
        for (const result of [
            verifyXml(signed, verifying),
            await pool.verifyXml(signed, verifying),
            await pool.verifyXmlStream(streamOf(signed), verifying)
        ]) {
            assert.equal(problemIn(result), "valid");
        }
    });

    test("also counts what browsers buffer", async () => {
        const xml = `<r><a Id="i0">${"x".repeat(2 * MB)}</a></r>`;
        const options = { secret, references: Array(60).fill(referencesTo(1, [algorithm])[0]), idAttributes };
        const signed = signXml(xml, options);
        await assert.rejects(web.signXml(xml, options), tooMuchMemory);
        assert.equal(await web.signXml(xml, { ...options, limits }), signed);
        assert.match(problemIn(await web.verifyXml(signed, { key: hmacKey, idAttributes })), tooMuchMemory);
        assert.ok((await web.verifyXml(signed, { key: hmacKey, limits, idAttributes })).valid);
    });

    test("is off for everything that a document needs", async t => {
        const content = external({ x: "<a/>" });
        const outside = signatureWith({ uri: "x", transforms: [algorithm], signed: "<a></a>" });
        const seen = new Map<Budget, boolean>();
        for (const name of ["addDocument", "spend", "keep"] as const) {
            const original = Budget.prototype[name];
            t.mock.method(Budget.prototype, name, function (this: Budget, amount: number) {
                original.call(this, amount);
                seen.set(this, Reflect.get(this, "work") === Infinity && Reflect.get(this, "memory") === Infinity);
            });
        }
        const xml = '<!DOCTYPE r [<!ENTITY e "x">]><r xml:lang="en"><a>&e;</a></r>';
        const options = { allowDtd: true, limits };
        const signing = {
            secret,
            // not with idAttributes, which are checked with a budget of their own
            references: [{ target: "document" }, { target: { id: "o" } }] satisfies SignOptions["references"],
            keyInfo: { xml: "<KeyName>n</KeyName>" },
            objects: [{ xml: "<o/>", id: "o" }],
            ...options
        };
        for (const sign of signers) {
            assert.ok(Array.isArray(await verifyEverywhere(await sign(xml, signing), options)));
        }
        assert.ok(Array.isArray(await verifyEverywhere(outside, { ...content, ...options })));
        for (const read of readers) {
            await read("<r/>", options);
        }
        assert.ok(seen.size > 100, String(seen.size));
        assert.deepEqual(new Set(seen.values()), new Set([true]));
    });
});
