// WorkerPool: the same functions in worker threads.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createSecretKey } from "node:crypto";
import { open } from "node:fs/promises";
import { Readable } from "node:stream";
import { describe, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { promisify } from "node:util";
import type { Worker } from "node:worker_threads";
import { DIGEST, signXml, verifyXml, XmlParseError, XmlSignatureError } from "../../src/index.ts";
import type { KeySource, SigningKey, SignOptions, VerifyOptions, XmlStream } from "../../src/index.ts";
import { WorkerPool } from "../../src/pool.ts";
import {
    ENVELOPED_SIGNATURE,
    fixture,
    MB,
    privateKey,
    publicPem,
    readAll,
    rootReferences,
    signerCertificate,
    signerKey,
    streamOf,
    withoutKeyInfo,
    idAttributes
} from "../support/helpers.ts";
import { observed } from "../support/observed.ts";

const { publicKey } = signerCertificate;
const key = { publicKey };

/** Closes the pool, so that the process can end. */
async function withPool(run: (pool: WorkerPool) => Promise<void>, maxWorkers = 1): Promise<void> {
    const pool = new WorkerPool({ maxWorkers });
    try {
        await run(pool);
    } finally {
        await pool.close();
    }
}

const documentOf = (id: number, size = 1000) => `<r Id="${id}"><a>${String(id).repeat(size)}</a></r>`;

describe("the same as without a pool", () => {
    test("gives the same results", async () => {
        await withPool(async pool => {
            const documents = Array.from({ length: 20 }, (_, i) => documentOf(i, i * 40_000));
            const expected = documents.map(xml => signXml(xml, withoutKeyInfo));
            const [signed, fromBytes, streamed] = await Promise.all([
                Promise.all(documents.map(xml => pool.signXml(xml, withoutKeyInfo))),
                Promise.all(documents.map(xml => pool.signXml(Buffer.from(xml), withoutKeyInfo))),
                Promise.all(documents.map((xml, i) => readAll(pool.signXmlStream(streamOf(xml, 10 ** ((i % 5) + 2)), withoutKeyInfo))))
            ]);
            assert.deepEqual(signed, expected);
            assert.deepEqual(fromBytes, expected);
            assert.deepEqual(streamed, expected);

            // also the error for the one that was changed
            for (const xml of [...expected, expected[3].replace("333", "343")]) {
                const result = verifyXml(xml, { key });
                assert.deepEqual(await pool.verifyXml(xml, { key }), result);
                assert.deepEqual(await pool.verifyXml(Buffer.from(xml), { key }), result);
                assert.deepEqual(await pool.verifyXmlStream(streamOf(xml), { key }), result);
            }
        }, 3);
    });

    test("takes every kind of key", async () => {
        await withPool(async pool => {
            const secret = Buffer.from("not much of a secret");
            const keys: [SigningKey, KeySource][] = [
                [{ privateKey: signerKey }, { publicKey: publicPem }],
                [{ privateKey: Buffer.from(signerKey) }, { trustedKeys: [publicKey] }],
                [{ secret }, { secret: createSecretKey(secret) }],
                [{ secret: createSecretKey(secret) }, { secret }]
            ];
            for (const [signingKey, verifyingKey] of keys) {
                const keyInfo = "secret" in signingKey ? undefined : { keyValue: true };
                const signed = await pool.signXml(documentOf(1), { ...signingKey, references: rootReferences, keyInfo, idAttributes });
                assert.ok((await pool.verifyXml(signed, { key: verifyingKey, idAttributes })).valid);
            }
        });
    });

    test("reads the same options, also accessors and inherited ones", async () => {
        await withPool(async pool => {
            class Reference {
                get target() {
                    return "document" as const;
                }
                get transforms() {
                    return [ENVELOPED_SIGNATURE];
                }
                get digestAlgorithm() {
                    return DIGEST.SHA512;
                }
                get xml(): string {
                    throw new Error("isn't an option of a reference");
                }
            }
            // what isn't an option doesn't matter if it is inherited
            const inherited = <Options extends object>(options: Options): Options => Object.create({ ...options, logger: () => {} }) as Options;
            const signing = inherited<SignOptions>({
                privateKey,
                references: [new Reference()],
                id: "draft",
                prefix: "ds",
                location: inherited({ element: "root", position: "prepend" })
            });
            const signed = signXml(documentOf(1), signing);
            assert.match(signed, /^<r Id="1"><ds:Signature [^>]*Id="draft".*xmlenc#sha512/);
            assert.equal(await pool.signXml(documentOf(1), signing), signed);
            assert.equal(await readAll(pool.signXmlStream(streamOf(documentOf(1)), signing)), signed);

            for (const [id, isValid] of [
                ["draft", true],
                ["approval", false]
            ] as const) {
                const verifying = inherited<VerifyOptions>({ key: inherited({ publicKey }), signature: inherited({ id }) });
                for (const result of [
                    verifyXml(signed, verifying),
                    await pool.verifyXml(signed, verifying),
                    await pool.verifyXmlStream(streamOf(signed), verifying)
                ]) {
                    assert.equal(result.valid, isValid, id);
                }
            }
        });
    });

    test("throws the same errors, with their class, properties and cause", async () => {
        await withPool(async pool => {
            await assert.rejects(pool.signXml("<r>", withoutKeyInfo), XmlParseError);
            const noReferences = { ...withoutKeyInfo, references: [] };
            await assert.rejects(pool.signXml("<r/>", noReferences), new XmlSignatureError("At least one reference is required"));
            await assert.rejects(readAll(pool.signXmlStream(streamOf("<r/>"), noReferences)), XmlSignatureError);
            await assert.rejects(pool.signXml("<r/>", { ...withoutKeyInfo, objects: ["<o>"] }), ({ cause }: Error) => {
                return cause instanceof XmlParseError && cause.line === 1;
            });
            await assert.rejects(pool.signXml("<r/>", { ...withoutKeyInfo, privateKey: "" }), ({ cause }: Error) => {
                return cause instanceof Error && (cause as NodeJS.ErrnoException).code === "ERR_OSSL_UNSUPPORTED";
            });
        });
    });

    test("throws the error of a stream itself, not a copy", async () => {
        await withPool(async pool => {
            class OwnError extends XmlSignatureError {}
            const diskError = () => Object.assign(new Error("disk on fire"), { code: "EIO" });
            const failures: Error[] = [
                diskError(),
                Object.freeze(diskError()),
                new OwnError("disk on fire"),
                Object.freeze(new XmlParseError("disk on fire", 1, 2))
            ];
            for (const failure of failures) {
                const failing: XmlStream = async function* () {
                    yield Buffer.from(`<r>${"x".repeat(1_000_000)}`);
                    throw failure;
                };
                const unopened: XmlStream = () => {
                    throw failure;
                };
                const isFailure = (error: Error) => error === failure;
                for (const stream of [failing, unopened]) {
                    await assert.rejects(readAll(pool.signXmlStream(stream, withoutKeyInfo)), isFailure);
                    await assert.rejects(pool.verifyXmlStream(stream, { key }), isFailure);
                }
            }
            assert.equal(await pool.signXml(documentOf(1), withoutKeyInfo), signXml(documentOf(1), withoutKeyInfo));
        });
    });
});

describe("what is sent to a worker", () => {
    test("takes the document and the options as they are when it is called, not when a worker is free", async () => {
        await withPool(async pool => {
            const secret = Buffer.from("not much of a secret");
            const target = { id: "1" };
            const signing: SignOptions = { secret, id: "early", references: [{ target, transforms: [ENVELOPED_SIGNATURE] }], idAttributes };
            const expected = signXml(documentOf(1), signing);
            const bytes = Buffer.from(documentOf(1));
            const byOther = signXml(documentOf(2), {
                privateKey: fixture("other.key.pem"),
                references: rootReferences,
                keyInfo: { certificates: [fixture("other.crt.pem")] },
                idAttributes
            });
            const verifying: VerifyOptions = { key: { trustedCertificates: [signerCertificate] }, signature: { index: 0 }, idAttributes };

            const busy = pool.signXml(documentOf(3), withoutKeyInfo);
            const signed = [pool.signXml(documentOf(1), signing), pool.signXml(bytes, signing)];
            const streamed = pool.signXmlStream(streamOf(documentOf(1)), signing);
            const verified = [pool.verifyXml(byOther, verifying), pool.verifyXmlStream(streamOf(byOther), verifying)];
            const document = Buffer.from(expected);
            const read = pool.verifyXml(document, { key: { secret }, idAttributes });

            verifying.key = { trustedCertificates: [fixture("other.crt.pem")] };
            verifying.signature = { index: 1 };
            signing.id = "late";
            target.id = "2";
            for (const buffer of [secret, bytes, document]) {
                buffer.fill(0);
            }
            await busy;
            assert.deepEqual(await Promise.all(signed), [expected, expected]);
            assert.equal(await readAll(streamed), expected);
            for (const result of await Promise.all(verified)) {
                assert.equal(!result.valid && result.error.message, "The signing certificate is not trusted");
            }
            assert.ok((await read).valid);
        });
    });

    test("copies the bytes of a key, and not the memory around them", async () => {
        await withPool(async pool => {
            const size = 10_000_000;
            const shared = new Uint8Array(new SharedArrayBuffer(32)).fill(1);
            const secret = new Uint8Array(size).subarray(100, 132).fill(1);
            const before = process.memoryUsage().arrayBuffers;
            const options = [{ secret: shared }, ...Array.from({ length: 20 }, () => ({ secret }))];
            const signed = options.map(key => pool.signXml("<r/>", { ...key, references: rootReferences, idAttributes }));
            const kept = process.memoryUsage().arrayBuffers - before;
            assert.ok(kept < size, `keeps ${kept} bytes`);
            shared.fill(0);
            secret.fill(0);
            for (const xml of await Promise.all(signed)) {
                assert.ok(verifyXml(xml, { key: { secret: new Uint8Array(32).fill(1) }, idAttributes }).valid);
            }
            shared.fill(1);
            const verified = pool.verifyXml(await signed[0], { key: { secret: shared }, idAttributes });
            shared.fill(0);
            assert.ok((await verified).valid);
        });
    });

    test("copies the bytes of certificates, and not the memory around them", async () => {
        await withPool(async pool => {
            const size = 10_000_000;
            const certificate = new Uint8Array(size).subarray(100, 100 + signerCertificate.raw.length);
            certificate.set(signerCertificate.raw);
            const before = process.memoryUsage().arrayBuffers;
            const signed = pool.signXml(documentOf(1), { ...withoutKeyInfo, keyInfo: { certificates: [certificate] } });
            const expected = signXml(documentOf(1), { ...withoutKeyInfo, keyInfo: { certificates: [signerCertificate] } });
            const verified = [{ trustedCertificates: [certificate] }, { trustedKeys: [certificate] }, { publicKey: certificate }].map(key =>
                pool.verifyXml(expected, { key, idAttributes })
            );
            const kept = process.memoryUsage().arrayBuffers - before;
            assert.ok(kept < size, `keeps ${kept} bytes`);
            certificate.fill(0);
            assert.equal(await signed, expected);
            assert.ok((await Promise.all(verified)).every(({ valid }) => valid));
        });
    });

    test("rejects what can't be sent", async () => {
        await withPool(async pool => {
            const uncloneable = { ...withoutKeyInfo, privateKey: { export() {} } } as never;
            await assert.rejects(pool.signXml("<r/>", uncloneable), { name: "DataCloneError" });
            await assert.rejects(readAll(pool.signXmlStream(streamOf("<r/>"), uncloneable)), { name: "DataCloneError" });
            await assert.rejects(readAll(pool.signXmlStream("<r/>" as never, withoutKeyInfo)), TypeError);
            const strings = (() => ["<r/>"]) as never;
            await assert.rejects(readAll(pool.signXmlStream(strings, withoutKeyInfo)), /must consist of bytes/);
            assert.equal(await pool.signXml(documentOf(1), withoutKeyInfo), signXml(documentOf(1), withoutKeyInfo));
        });
    });
});

describe("the workers of a pool", () => {
    /** The private field with the workers that are running. */
    /** Also ends after 5 s, for the test to fail. */
    async function until(isDone: () => boolean): Promise<void> {
        for (let i = 0; i < 500 && !isDone(); i++) {
            await sleep(10);
        }
    }

    const workersOf = (pool: WorkerPool) => (pool as unknown as { workers: Set<Worker> }).workers;

    test("rejects anything but a whole number of workers, from 1", () => {
        for (const maxWorkers of [0, -1, 1.5, NaN, undefined]) {
            assert.throws(() => new WorkerPool({ maxWorkers } as never), RangeError);
        }
    });

    test("runs as many jobs at a time as it has workers", async () => {
        await withPool(async pool => {
            let active = 0;
            let most = 0;
            const slow: XmlStream = async function* () {
                most = Math.max(most, ++active);
                // a worker can take a while to start
                await until(() => most === 2);
                await sleep(20);
                yield Buffer.from("<r/>");
                active--;
            };
            const results = await Promise.all(Array.from({ length: 6 }, () => pool.verifyXmlStream(slow, { key })));
            assert.ok(results.every(({ valid }) => !valid));
            assert.equal(most, 2);
        }, 2);
    });

    test("doesn't read ahead of who reads the result", async () => {
        await withPool(async pool => {
            const { state, stream } = observed(1000, Buffer.alloc(64 * 1024, "x"), "");
            const signed = pool.signXmlStream(stream, withoutKeyInfo);
            await signed.next();
            await sleep(200);
            assert.ok(state.read * 64 * 1024 < 4 * MB, `${state.read} blocks were read`);
            await signed.return(undefined);
        });
    });

    test("frees a worker when nobody reads on, and closes the stream", { timeout: 10_000 }, async () => {
        await withPool(async pool => {
            const large = observed(200, Buffer.alloc(64 * 1024, "x"), "");
            const malformed = observed(200, Buffer.alloc(64 * 1024, "<"), "");
            for await (const chunk of pool.signXmlStream(large.stream, withoutKeyInfo)) {
                assert.ok(chunk.length > 0);
                break;
            }
            assert.equal((await pool.verifyXmlStream(malformed.stream, { key })).valid, false);
            assert.equal(await pool.signXml(documentOf(1), withoutKeyInfo), signXml(documentOf(1), withoutKeyInfo));
            for (const { state } of [large, malformed]) {
                await until(() => state.closed === state.opened);
                assert.ok(state.opened > 0 && state.closed === state.opened, JSON.stringify(state));
            }
        });
    });

    test("closes a stream that waits for data which nobody needs any more", { timeout: 10_000 }, async () => {
        const malformed = Buffer.from(`<r></a>${" ".repeat(300_000)}`);
        const large = Buffer.from(documentOf(1, 1_000_000));
        /** Streams that end if they are complete, and otherwise wait after this. */
        const stalling = (content: Buffer, completePasses: number) => {
            const nodeStreams: Readable[] = [];
            const cancelled: boolean[] = [];
            const isComplete = (pass: number) => pass < completePasses;
            const ofNode: XmlStream = () => {
                const stream = new Readable({ read() {} });
                stream.push(content);
                if (isComplete(nodeStreams.length)) {
                    stream.push(null);
                }
                nodeStreams.push(stream);
                return stream;
            };
            const ofWeb: XmlStream = () => {
                const pass = cancelled.push(isComplete(cancelled.length)) - 1;
                return new ReadableStream<Uint8Array>({
                    start(controller) {
                        controller.enqueue(new Uint8Array(content));
                        if (isComplete(pass)) {
                            controller.close();
                        }
                    },
                    cancel() {
                        cancelled[pass] = true;
                    }
                });
            };
            return [
                [ofNode, () => nodeStreams.length > completePasses && nodeStreams.every(({ destroyed }) => destroyed)],
                [ofWeb, () => cancelled.length > completePasses && cancelled.every(Boolean)]
            ] as const;
        };
        await withPool(async pool => {
            for (const [stream, isClosed] of stalling(malformed, 0)) {
                assert.equal((await pool.verifyXmlStream(stream, { key })).valid, false);
                await until(isClosed);
                assert.ok(isClosed());
            }
            for (const [stream, isClosed] of stalling(large, 1)) {
                for await (const chunk of pool.signXmlStream(stream, withoutKeyInfo)) {
                    assert.ok(chunk.length > 0);
                    break;
                }
                await until(isClosed);
                assert.ok(isClosed());
            }
            // only opened when it isn't needed any more
            for (const [stream, isClosed] of stalling(large, 0)) {
                const late: XmlStream = async () => {
                    await [...workersOf(pool)][0].terminate();
                    await sleep(20);
                    return stream();
                };
                await assert.rejects(pool.verifyXmlStream(late, { key }), /The worker has stopped/);
                await until(isClosed);
                assert.ok(isClosed());
            }
        });
    });

    test("leaves a file open that was read to its end", { timeout: 10_000 }, async () => {
        const file = await open(new URL("../fixtures/interop-c14n.xml", import.meta.url));
        try {
            const streams: Readable[] = [];
            const stream: XmlStream = () => {
                const opened = file.createReadStream({ start: 0, autoClose: false });
                streams.push(opened);
                return opened;
            };
            await withPool(async pool => {
                const options = { privateKey, references: [{ target: "document", transforms: [ENVELOPED_SIGNATURE] }] } satisfies SignOptions;
                const expected = signXml(fixture("interop-c14n.xml"), options);
                assert.equal(await readAll(pool.signXmlStream(stream, options)), expected);
            });
            await sleep(20);
            assert.deepEqual(
                streams.map(({ destroyed }) => destroyed),
                [false, false]
            );
            assert.ok((await file.stat()).size > 0);
        } finally {
            await file.close();
        }
    });

    test("only closes what is a stream, and ignores if that fails", { timeout: 10_000 }, async () => {
        const malformed = Buffer.from(`<r></a>${" ".repeat(300_000)}`);
        let destroyed = 0;
        const iterable = (destroy: unknown) => () => ({
            destroy,
            async *[Symbol.asyncIterator]() {
                yield malformed;
                await sleep(20);
                yield Buffer.from(" ");
            }
        });
        class Undestroyable extends Readable {
            override _read(): void {}
            override destroy(): this {
                destroyed++;
                throw new Error("can't be destroyed");
            }
        }
        const stalled = () => {
            const stream = new Undestroyable();
            stream.push(malformed);
            return stream;
        };
        const counted = iterable(() => destroyed++);
        await withPool(async pool => {
            for (const stream of [iterable(true), counted]) {
                const result = await pool.verifyXmlStream(stream, { key });
                assert.ok(!result.valid && result.error instanceof XmlParseError);
            }
            // an error that nobody catches would also fail the test
            await sleep(50);
            assert.equal(destroyed, 0);
            const result = await pool.verifyXmlStream(stalled, { key });
            assert.ok(!result.valid && result.error instanceof XmlParseError);
            await until(() => destroyed > 0);
            assert.ok(destroyed > 0);
        });
    });

    test("reads no more than the next chunk of a generator that nobody needs any more", { timeout: 10_000 }, async () => {
        await withPool(async pool => {
            let proceed = () => {};
            const waiting = new Promise<void>(resolve => (proceed = resolve));
            let [read, isClosed] = [0, false];
            const slow: XmlStream = async function* () {
                try {
                    yield Buffer.from(`<r></a>${" ".repeat(300_000)}`);
                    await waiting;
                    for (; read < 1000; read++) {
                        yield Buffer.from(" ");
                    }
                } finally {
                    isClosed = true;
                }
            };
            assert.equal((await pool.verifyXmlStream(slow, { key })).valid, false);
            await sleep(20);
            proceed();
            await until(() => isClosed);
            assert.ok(isClosed);
            assert.equal(read, 0);
        });
    });

    test("frees a worker when an error is thrown into the result", { timeout: 10_000 }, async () => {
        await withPool(async pool => {
            const { state, stream } = observed(200, Buffer.alloc(64 * 1024, "x"), "");
            const failure = new Error("disk full");
            const signed = pool.signXmlStream(stream, withoutKeyInfo);
            await signed.next();
            await assert.rejects(signed.throw(failure), (error: Error) => error === failure);
            assert.equal(await pool.signXml(documentOf(1), withoutKeyInfo), signXml(documentOf(1), withoutKeyInfo));
            await until(() => state.closed === state.opened);
            assert.ok(state.opened > 0 && state.closed === state.opened, JSON.stringify(state));
        });
    });

    test("passes on an error that is thrown into the result, even if the job has failed too", async () => {
        await withPool(async pool => {
            const { stream } = observed(200, Buffer.alloc(64 * 1024, "x"), "");
            const failure = new Error("disk full");
            const signed = pool.signXmlStream(stream, withoutKeyInfo);
            await signed.next();
            await [...workersOf(pool)][0].terminate();
            await assert.rejects(signed.throw(failure), (error: Error) => error === failure);
        });
    });

    test("replaces a worker that died, whether it was working or not", async () => {
        await withPool(async pool => {
            const workers = workersOf(pool);
            const interrupted: XmlStream = async function* () {
                yield Buffer.from("<r>");
                await [...workers][0].terminate();
            };
            await assert.rejects(readAll(pool.signXmlStream(interrupted, withoutKeyInfo)), /The worker has stopped/);
            await assert.rejects(pool.verifyXmlStream(interrupted, { key }), /The worker has stopped/);
            const expected = signXml(documentOf(1), withoutKeyInfo);
            assert.equal(await pool.signXml(documentOf(1), withoutKeyInfo), expected);
            await [...workers][0].terminate();
            assert.equal(await pool.signXml(documentOf(1), withoutKeyInfo), expected);
        });
    });

    test("closes a stream that is only opened after its worker has died", async () => {
        await withPool(async pool => {
            const { state, stream } = observed(100, Buffer.alloc(64 * 1024, "x"), "");
            let isDead = false;
            const late: XmlStream = async () => {
                await [...workersOf(pool)][0].terminate();
                isDead = true;
                await sleep(20);
                return stream();
            };
            await assert.rejects(pool.verifyXmlStream(late, { key }), /The worker has stopped/);
            assert.ok(isDead);
            await until(() => state.closed > 0);
            assert.deepEqual([state.opened, state.closed], [1, 1]);
        });
    });

    test("ignores an error in a stream after the part of it that it needs", async () => {
        await withPool(async pool => {
            const signed = Buffer.from(signXml(documentOf(1, 900_000), { ...withoutKeyInfo, location: { element: "root", position: "prepend" } }));
            let opened = 0;
            let hasFailed = false;
            const failing: XmlStream = async function* () {
                const isFirst = ++opened === 1;
                yield signed.subarray(0, 300_000);
                if (isFirst) {
                    // the second pass has begun, so the worker doesn't read this one any more
                    await until(() => opened === 2);
                    await sleep(20);
                    hasFailed = true;
                    throw new Error("connection lost");
                }
                await until(() => hasFailed);
                await sleep(20);
                yield signed.subarray(300_000);
            };
            assert.ok((await pool.verifyXmlStream(failing, { key, idAttributes })).valid);
            assert.ok(hasFailed);
        });
    });

    test("rejects a job with the error that ended its worker", async () => {
        const failure = new Error("Worker terminated due to reaching memory limit");
        await withPool(async pool => {
            const failing: XmlStream = async function* () {
                yield Buffer.from("<r>");
                // what happens if there is an error in a thread
                const [worker] = workersOf(pool);
                worker.emit("error", failure);
                await worker.terminate();
            };
            await assert.rejects(pool.verifyXmlStream(failing, { key }), (error: Error) => error === failure);
        });
    });

    test("rejects a job if it can't start a worker for it, and goes on", { timeout: 10_000 }, async context => {
        const failure = new Error("no thread left");
        await withPool(async pool => {
            const { mock } = context.mock.method(pool as unknown as { start(): unknown }, "start");
            const failOnce = () =>
                mock.mockImplementationOnce(() => {
                    throw failure;
                }, mock.callCount());
            failOnce();
            await assert.rejects(pool.signXml(documentOf(1), withoutKeyInfo), (error: Error) => error === failure);
            failOnce();
            await assert.rejects(readAll(pool.signXmlStream(streamOf(documentOf(1)), withoutKeyInfo)), (error: Error) => error === failure);

            const expected = signXml(documentOf(1), withoutKeyInfo);
            assert.equal(await pool.signXml(documentOf(1), withoutKeyInfo), expected);
            const interrupted: XmlStream = async function* () {
                yield Buffer.from("<r>");
                failOnce();
                await [...workersOf(pool)][0].terminate();
            };
            const jobs = [
                pool.verifyXmlStream(interrupted, { key }),
                pool.signXml(documentOf(1), withoutKeyInfo),
                pool.signXml(documentOf(1), withoutKeyInfo)
            ];
            const [stopped, unstarted, signed] = await Promise.allSettled(jobs);
            assert.match(String(stopped.status === "rejected" && stopped.reason), /The worker has stopped/);
            assert.equal(unstarted.status === "rejected" && unstarted.reason, failure);
            assert.equal(signed.status === "fulfilled" && signed.value, expected);
        });
    });
});

describe("the end of a pool", () => {
    /** Runs a script with a `pool` in a process of its own, until that exits. @returns what it writes */
    async function runScript(script: string, ...flags: string[]): Promise<string> {
        const source = `
            import { WorkerPool } from ${JSON.stringify(new URL("../../src/pool.ts", import.meta.url).href)};
            const pool = new WorkerPool({ maxWorkers: 2 });
            const options = { key: { secret: Buffer.from("x") } };
            ${script}`;
        const args = ["--no-warnings", ...flags, "--input-type=module", "-e", source];
        return (await promisify(execFile)(process.execPath, args, { timeout: 10_000 })).stdout;
    }

    test("close waits for the jobs, and there are no more after that", async () => {
        const pool = new WorkerPool({ maxWorkers: 1 });
        const jobs = [1, 2, 3].map(id => pool.signXml(documentOf(id), withoutKeyInfo));
        await pool.close();
        assert.deepEqual(
            await Promise.all(jobs),
            [1, 2, 3].map(id => signXml(documentOf(id), withoutKeyInfo))
        );
        await assert.rejects(pool.signXml("<r/>", withoutKeyInfo), /closed/);
        await assert.rejects(readAll(pool.signXmlStream(streamOf("<r/>"), withoutKeyInfo)), /closed/);
    });

    test("doesn't keep the process running if it isn't closed, but its jobs do", async () => {
        const stdout = await runScript(`
            const result = await pool.verifyXml("<r/>", options);
            pool.verifyXml("<r/>", options).then(() => console.log("second"));
            console.log(result.valid);`);
        assert.equal(stdout, "false\nsecond\n");
    });

    test("doesn't keep the process running for a job that can't be sent to a worker", async () => {
        const stdout = await runScript(`await pool.verifyXml("<r/>", { key: { secret: { export() {} } } }).catch(({ name }) => console.log(name));`);
        assert.equal(stdout, "DataCloneError\n");
    });

    test("can be closed if the process may not start threads", async () => {
        const script = `
            const jobs = [pool.verifyXml("<r/>", options), pool.verifyXml("<r/>", options)];
            for (const { reason } of await Promise.allSettled(jobs)) {
                console.log(reason.code);
            }
            // keeps the process running until close() is done
            setInterval(() => {}, 1000);
            await pool.close();
            process.exit();`;
        assert.equal(await runScript(script, "--permission", "--allow-fs-read=*"), "ERR_ACCESS_DENIED\nERR_ACCESS_DENIED\n");
    });
});
