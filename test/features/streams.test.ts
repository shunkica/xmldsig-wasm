// signXmlStream() and verifyXmlStream(), which read a document twice instead of holding it in memory.
import assert from "node:assert/strict";
import { createReadStream } from "node:fs";
import { Readable } from "node:stream";
import { describe, test } from "node:test";
import {
    CANONICALIZATION,
    NAMESPACES,
    Signer,
    signXml,
    signXmlStream,
    verifyXml,
    verifyXmlStream,
    XmlParseError,
    XmlSignatureError
} from "../../src/index.ts";
import type { SignOptions, VerifyResult, XmlStream } from "../../src/index.ts";
import { pool } from "../support/everywhere.ts";
import {
    canonicalForms,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    MB,
    outcome,
    privateKey,
    rootReferences,
    signerCertificate,
    signStream,
    streamOf,
    withoutKeyInfo,
    idAttributes
} from "../support/helpers.ts";
import { referenceToToken, WSS } from "../support/key-info.ts";

const key = { publicKey: signerCertificate };

describe("same results as in memory", () => {
    test("signs and verifies like signXml and verifyXml", async () => {
        const attempt = async (run: () => unknown): Promise<unknown> => {
            try {
                return await run();
            } catch (error) {
                return String(error);
            }
        };
        const comparable = (result: VerifyResult<unknown>) => (result.valid ? result : String(result.error));
        const algorithms = Object.values(CANONICALIZATION);
        const sizes = [7, 100, 64 * 1024];
        let count = 0;
        let valid = 0;
        for (const { xml, element, skipped } of canonicalForms.filter(({ element }) => element !== undefined)) {
            for (const position of ["append", "prepend", "before", "after"] as const) {
                for (const target of ["document", { id: element! }] as const) {
                    count++;
                    const algorithm = algorithms[count % algorithms.length];
                    const options: SignOptions = {
                        privateKey,
                        prefix: count % 3 === 0 ? "ds" : undefined,
                        idAttributes: ["n"],
                        signedInfo: { canonicalizationAlgorithm: algorithm },
                        references: [{ target, transforms: [ENVELOPED_SIGNATURE, algorithm] }],
                        location: { element: { id: skipped! }, position }
                    };
                    // the smallest chunks take long; 31 has no factor in common with what else depends on the count,
                    // and the other sizes change after each round of the algorithms, so that each algorithm gets all of them
                    const size = count % 31 === 0 ? 1 : sizes[Math.floor(count / algorithms.length) % sizes.length];
                    const expected = await attempt(() => signXml(xml, options));
                    const signed = await attempt(() => signStream(streamOf(xml, size), options));
                    assert.equal(signed, expected, xml);

                    const changed = String(signed).replace(/(<[^?!/][^>]* n=")/, "$1x");
                    for (const document of [String(signed), changed]) {
                        const verified = await verifyXmlStream(streamOf(document, size), { key, idAttributes: ["n"] });
                        assert.deepEqual(comparable(verified), comparable(verifyXml(document, { key, idAttributes: ["n"] })), document);
                        valid += verified.valid ? 1 : 0;
                    }
                }
            }
        }
        assert.ok(valid >= count * 0.9, `only ${valid} of ${count} were valid`);
    });

    test("reads the prolog of a stream whatever its chunks are", async () => {
        const comment = `<!--${"x".repeat(200_000)}-->`;
        for (const size of [1000, 64 * 1024, 10 * MB]) {
            for (const xml of [`\ufeff<?xml version="1.0" encoding="UTF-8"?>\n${comment}\n<r Id="1"/>`, `${comment}<r Id="1"/>`]) {
                assert.equal(await signStream(streamOf(xml, size), withoutKeyInfo), signXml(xml, withoutKeyInfo));
            }
            await assert.rejects(signStream(streamOf(`${comment}<!DOCTYPE r><r/>`, size), withoutKeyInfo), /with a DTD are not accepted/);
        }
    });

    test("reads a stream that uses the same buffer for all of its chunks", async () => {
        const xml = `<!--${"xyz".repeat(30_000)}--><r Id="1">${"y".repeat(1000)}</r>`;
        const buffer = Buffer.alloc(32);
        const stream: XmlStream = function* () {
            const bytes = Buffer.from(xml);
            for (let i = 0; i < bytes.length; i += buffer.length) {
                yield buffer.subarray(0, bytes.copy(buffer, 0, i));
            }
        };
        assert.equal(await signStream(stream, withoutKeyInfo), signXml(xml, withoutKeyInfo));
    });
});

describe("opening the stream", () => {
    test("waits for a function that opens the stream later", async () => {
        const later =
            (xml: string): XmlStream =>
            async () =>
                Readable.from([Buffer.from(xml)]);
        const signed = signXml("<r/>", withoutKeyInfo);
        assert.match(await signStream(later("<r/>"), withoutKeyInfo), /<\/Signature><\/r>$/);
        assert.deepEqual(outcome(await verifyXmlStream(later(signed), { key, idAttributes })), ["r"]);
        assert.deepEqual(outcome(await pool.verifyXmlStream(later(signed), { key, idAttributes })), ["r"]);
    });

    test("rejects what isn't a function that opens a stream of bytes", async () => {
        for (const [stream, message] of [
            ["<r/>", /^TypeError: The XML must be a function that opens a stream of it/],
            [() => undefined, /^TypeError: The function that opens the XML has to return a stream/],
            [() => "<r/>", /^TypeError: The stream must consist of bytes/]
        ] as [never, RegExp][]) {
            await assert.rejects(signStream(stream, withoutKeyInfo), message);
            await assert.rejects(verifyXmlStream(stream, { key }), message);
        }
    });

    test("throws the errors of a stream, also when verifying", async () => {
        const failing: XmlStream = async function* () {
            yield Buffer.from("<r>");
            throw new Error("disk on fire");
        };
        // says nothing about this document, although it is of the class for one that isn't well-formed
        const ofAnother = new XmlParseError("in another document", 1, 2);
        for (const [stream, error] of [
            [failing, /^Error: disk on fire$/],
            [() => Promise.reject(new Error("no connection")), /^Error: no connection$/],
            [() => Promise.reject(ofAnother), (error: unknown) => error === ofAnother],
            [() => createReadStream("does-not-exist.xml"), { code: "ENOENT" }]
        ] as [XmlStream, RegExp | { code: string } | ((error: unknown) => boolean)][]) {
            await assert.rejects(signStream(stream, withoutKeyInfo), error);
            await assert.rejects(verifyXmlStream(stream, { key }), error);
        }
    });
});

describe("reading it twice", () => {
    /** Gives another one of the documents each time. */
    const changing =
        (...documents: string[]): XmlStream =>
        () =>
            streamOf(documents.shift()!)();

    test("explains that a stream which can only be read once doesn't work", async () => {
        const unsigned = `<r Id="1"><a>${"x".repeat(MB)}</a></r>`;
        const signed = signXml(unsigned, withoutKeyInfo);
        const once: Record<string, (xml: string) => AsyncIterable<Uint8Array>> = {
            "a Node.js stream": xml => Readable.from([Buffer.from(xml)], { objectMode: false }),
            "a web stream": xml => new Blob([xml]).stream(),
            "a generator": async function* (xml) {
                yield Buffer.from(xml);
            }
        };
        for (const [name, open] of Object.entries(once)) {
            const [toSign, toVerify] = [open(unsigned), open(signed)];
            await assert.rejects(signXmlStream(() => toSign, withoutKeyInfo).next(), /has to open a new stream each time/, name);
            await assert.rejects(
                verifyXmlStream(() => toVerify, { key, idAttributes }),
                /has to open a new stream each time/,
                name
            );
        }
        // the first pass stops after the signature, which destroys the stream before its end
        const early = signXml(unsigned, { ...withoutKeyInfo, location: { element: "root", position: "prepend" } });
        const stream = Readable.from(streamOf(early)() as Iterable<Uint8Array>, { objectMode: false });
        await assert.rejects(
            verifyXmlStream(() => stream, { key, idAttributes }),
            ({ message, cause }: Error) => /has to open a new stream each time/.test(message) && cause instanceof Error
        );
        const chunks = [Buffer.from(signed)];
        assert.ok((await verifyXmlStream(() => chunks, { key, idAttributes })).valid);
    });

    test("doesn't accept what changed between the passes", async () => {
        const unchanged = `<r Id="1"><a>${"x".repeat(MB)}</a></r>`;
        const signed = signXml(unchanged, withoutKeyInfo);
        await assert.rejects(signStream(changing(unchanged, unchanged.replace("xx", "x")), withoutKeyInfo), /didn't give the same document/);
        await assert.rejects(verifyXmlStream(changing(signed, signed.replace("xxx", "x")), { key }), /didn't give the same document/);
        for (const [changed, message] of [
            [signed.replace("xx", "xy"), /was changed after it was signed/],
            [signed.replaceAll("Signature", "Unsigned_"), /changed while it was being verified/],
            // an element Signature, but in another namespace
            [signed.replace(NAMESPACES.ds, "urn:".padEnd(NAMESPACES.ds.length, "x")), /changed while it was being verified/]
        ] as const) {
            assert.match(String(outcome(await verifyXmlStream(changing(signed, changed), { key, idAttributes }))), message);
        }
        // where the signature goes, instead of the end of an empty element
        const empty = { ...withoutKeyInfo, location: { element: { localName: "e", namespaceUri: null }, position: "append" } } as const;
        await assert.rejects(
            signStream(changing("<r><e/></r>", "<r><e></r>"), empty),
            new XmlSignatureError("The document changed while it was being signed")
        );
        // another change of the same length isn't noticed when signing
        assert.equal(
            verifyXml(await signStream(changing(unchanged, unchanged.replace("xx", "xy")), withoutKeyInfo), { key, idAttributes }).valid,
            false
        );
    });

    test("doesn't accept a security token that a stream only has the second time", async () => {
        const signed = signXml(`<r><a Id="a"/><wsse:UsernameToken ${WSS} wsu:Id="t"/><b n="123456"/></r>`, {
            privateKey,
            references: [{ target: { id: "a" }, transforms: [EXCLUSIVE_C14N] }],
            keyInfo: { xml: referenceToToken("t") },
            idAttributes
        });
        const changed = signed.replace("UsernameToken", "BinarySecurityToken").replace("123456", "");
        const result = await verifyXmlStream(changing(signed, changed), { key: { findKey: () => key }, idAttributes });
        assert.equal(outcome(result), "The document changed while it was being verified");
    });
});

describe("documents and options that can't be used", () => {
    test("notices that a document is incomplete", async () => {
        for (const incomplete of ["", " ", "<r", "<!-- x", "<r>"]) {
            await assert.rejects(signStream(streamOf(incomplete), withoutKeyInfo), XmlParseError);
            const result = await verifyXmlStream(streamOf(incomplete), { key });
            assert.ok(!result.valid && result.error instanceof XmlParseError, incomplete);
        }
    });

    test("fails before the first chunk if the document can't be signed", async () => {
        const start = `<r><a>${"x".repeat(MB)}</a>`;
        for (const [xml, options, error] of [
            [start, {}, XmlParseError],
            [`${start}</r>`, { location: { element: { localName: "b", namespaceUri: null }, position: "append" } }, /doesn't contain the location/],
            [
                `${start}</r>`,
                { references: [{ target: { localName: "b", namespaceUri: null }, transforms: [EXCLUSIVE_C14N] }] },
                /what is to be signed/
            ],
            [`${start}</r>`, { references: [] }, /At least one reference/]
        ] as [string, Partial<SignOptions>, RegExp][]) {
            await assert.rejects(signXmlStream(streamOf(xml), { ...withoutKeyInfo, ...options }).next(), error);
        }
    });

    test("only throws errors in the options while the result is read, and leaves none unhandled if nobody reads it", async context => {
        const unhandled = context.mock.fn();
        process.on("unhandledRejection", unhandled);
        context.after(() => process.off("unhandledRejection", unhandled));
        const signer = new Signer({ privateKey });
        for (const sign of [
            () => signXmlStream(streamOf("<r/>"), { ...withoutKeyInfo, privateKey: "not a key" }),
            () => signXmlStream(streamOf("<r/>"), { ...withoutKeyInfo, keyInfo: { certificates: ["not a certificate"] } }),
            () => signXmlStream(streamOf("<r/>"), { references: rootReferences } as never),
            () => signXmlStream(streamOf("<r/>"), undefined as never),
            () => signer.signXmlStream(streamOf("<r/>"), { references: [] })
        ]) {
            // nobody reads this one
            sign();
            await assert.rejects(sign().next(), Error);
        }
        await new Promise(resolve => setImmediate(resolve));
        assert.equal(unhandled.mock.callCount(), 0);
    });
});

describe("closing the stream", () => {
    test("doesn't wait for a web stream to be cancelled when it stops early or fails", { timeout: 10_000 }, async () => {
        const content = "x".repeat(200_000);
        const signed = signXml(`<r>${content}</r>`, { ...withoutKeyInfo, location: { element: "root", position: "prepend" } });
        const malformed = `<r></a>${content}</r>`;
        /** As with clone() of a response, a branch is only cancelled once the other one is too. */
        const split = (xml: string): XmlStream => {
            let rest = new Blob([xml]).stream();
            return () => {
                const [branch, other] = rest.tee();
                rest = other;
                return branch;
            };
        };
        const failing =
            (xml: string): XmlStream =>
            () =>
                new ReadableStream<Uint8Array>({
                    start(controller) {
                        controller.enqueue(Buffer.from(xml));
                    },
                    cancel() {
                        throw new Error("can't be cancelled");
                    }
                });
        assert.ok((await verifyXmlStream(split(signed), { key, idAttributes })).valid);
        for (const open of [split(malformed), failing(malformed)]) {
            const result = await verifyXmlStream(open, { key, idAttributes });
            assert.ok(!result.valid && result.error instanceof XmlParseError);
            await assert.rejects(signXmlStream(open, withoutKeyInfo).next(), XmlParseError);
        }
    });

    test("cancels a web stream once when it fails", async () => {
        let cancelled = 0;
        const observed = () =>
            new ReadableStream<Uint8Array>({
                pull(controller) {
                    controller.enqueue(Buffer.from("<r></a>"));
                },
                cancel() {
                    cancelled++;
                }
            });
        await assert.rejects(signXmlStream(observed, withoutKeyInfo).next(), XmlParseError);
        assert.equal(cancelled, 1);
    });

    test("doesn't keep a web stream locked", async () => {
        const failure = new Error("connection lost");
        const opened: ReadableStream<Uint8Array>[] = [];
        const start: XmlStream = () => {
            const chunks = ["<r>", "<a/>"];
            const stream = new ReadableStream<Uint8Array>({
                pull(controller) {
                    const chunk = chunks.shift();
                    if (chunk === undefined) {
                        controller.error(failure);
                    } else {
                        controller.enqueue(Buffer.from(chunk));
                    }
                }
            });
            opened.push(stream);
            return stream;
        };
        const complete: XmlStream = () => {
            const stream = new Blob(["<r/>"]).stream();
            opened.push(stream);
            return stream;
        };
        await assert.rejects(signXmlStream(start, withoutKeyInfo).next(), failure);
        await assert.rejects(pool.signXmlStream(start, withoutKeyInfo).next(), failure);
        await assert.rejects(verifyXmlStream(start, { key, idAttributes }), failure);
        await assert.rejects(pool.verifyXmlStream(start, { key, idAttributes }), failure);
        assert.equal(opened.length, 4);
        assert.equal((await verifyXmlStream(complete, { key, idAttributes })).valid, false);
        assert.ok(opened.length > 4);
        assert.ok(opened.every(({ locked }) => !locked));
    });
});
