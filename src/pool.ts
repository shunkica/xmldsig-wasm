import { Readable } from "node:stream";
import { MessageChannel, Worker } from "node:worker_threads";
import type { MessagePort, Transferable } from "node:worker_threads";
import { InterruptedError, receiveBlocks, sendBlocks } from "./blocks.ts";
import { asBuffer } from "./node-bytes.ts";
import { unpackError } from "./errors.ts";
import { readKeySource } from "./key-info.ts";
import { object, signOptions as readSignOptions, snapshotDocument, throwWhenRead, verifyOptions as readVerifyOptions } from "./snapshot.ts";
import type { Table } from "./snapshot.ts";
import { checkStream, toChunks, WebStreamChunks } from "./stream.ts";
import type { Chunks, XmlStream } from "./stream.ts";
import type { SignOptions } from "./node-sign.ts";
import type { ReferenceToRead, VerifyOptions, VerifyResult } from "./node-verify.ts";
import { withContent } from "./verify.ts";
import type { Job, JobResults, Message, PackedResult } from "./worker.ts";

export interface WorkerPoolOptions {
    /** Maximum number of jobs at the same time, each in its own thread. */
    maxWorkers: number;
}

const readPoolOptions = object({ maxWorkers: value => value } satisfies Table<WorkerPoolOptions>);

interface Task {
    readonly xml: XmlStream | undefined;
    /** Where the output of the job is read. */
    readonly reader: MessagePort | undefined;
    inputFailure?: { error: unknown };
    readonly resolve: (result: unknown) => void;
    readonly reject: (error: unknown) => void;
}

// TypeScript when running from source, as the tests do
/* node:coverage ignore next */
const WORKER_URL = new URL(import.meta.url.endsWith(".ts") ? "./worker.ts" : "./worker.js", import.meta.url);

/**
 * Signs and verifies in worker threads. Workers are started when they are needed, up to `maxWorkers`; further jobs are queued.
 * Each method copies the document and the options before it returns. Idle workers don't keep the process running.
 */
export class WorkerPool {
    private readonly maxWorkers: number;
    private readonly workers = new Set<Worker>();
    private readonly running = new Map<Worker, Task>();
    private readonly queue: (Task & { readonly job: Job })[] = [];
    private readonly unfinished = new Set<Promise<unknown>>();
    private isClosed = false;

    constructor(options: WorkerPoolOptions) {
        const { maxWorkers } = readPoolOptions(options, "");
        if (!Number.isInteger(maxWorkers) || maxWorkers < 1) {
            throw new RangeError("maxWorkers must be a whole number of at least 1");
        }
        this.maxWorkers = maxWorkers;
    }

    /** `signXml` in a worker. */
    async signXml(xml: string | Uint8Array, options: SignOptions): Promise<string> {
        return this.run({ method: "signXml", xml: snapshotDocument(xml), options: signOptions(options) });
    }

    /** `verifyXml` in a worker. `getSignedContent` is another job, which copies `xml` and `externalContent` again. */
    async verifyXml(xml: string | Uint8Array, options: VerifyOptions): Promise<VerifyResult<Promise<Buffer>>> {
        const copy = verifyOptions(options);
        const result = await this.run({ method: "verifyXml", xml: snapshotDocument(xml), options: copy });
        return unpackResult(result, copy, async reference => {
            const content = await this.run({ method: "getSignedContent", xml: snapshotDocument(xml), reference });
            return asBuffer(content);
        });
    }

    /**
     * `signXmlStream` in a worker, which stays occupied until the result has been read to the end, or the loop that reads it is
     * left.
     */
    signXmlStream(xml: XmlStream, options: SignOptions): AsyncGenerator<Buffer> {
        return throwWhenRead(() => {
            checkStream(xml);
            const copy = signOptions(options);
            return this.stream(output => ({ method: "signXmlStream", output, options: copy }), xml);
        });
    }

    /** Run a job that has an output, once that is read. */
    private async *stream(jobWith: (output: MessagePort) => Job, xml: XmlStream): AsyncGenerator<Buffer> {
        const { port1, port2 } = new MessageChannel();
        const job = this.run(jobWith(port2), xml, port1);
        job.catch(() => port1.close());
        try {
            yield* receiveBlocks(port1);
        } catch (error) {
            // the job has the reason; but if the reader has thrown the error, the job may fail because of that, which nobody needs to know
            if (error instanceof InterruptedError) {
                await job;
            }
            throw error;
        }
        await job;
    }

    /** `verifyXmlStream` in a worker. `getSignedContent` is another job, which occupies a worker like `signXmlStream`. */
    async verifyXmlStream(xml: XmlStream, options: VerifyOptions): Promise<VerifyResult<AsyncGenerator<Buffer>>> {
        checkStream(xml);
        const copy = verifyOptions(options);
        const result = await this.run({ method: "verifyXmlStream", options: copy }, xml);
        return unpackResult(result, copy, reference => this.stream(output => ({ method: "streamSignedContent", output, reference }), xml));
    }

    /** Stop the workers after all pending jobs have finished. */
    async close(): Promise<void> {
        this.isClosed = true;
        await Promise.allSettled(this.unfinished);
        await Promise.all([...this.workers].map(worker => worker.terminate()));
    }

    private run<J extends Job>(job: J, xml?: XmlStream, reader?: MessagePort): Promise<JobResults[J["method"]]> {
        if (this.isClosed) {
            return Promise.reject(new Error("The WorkerPool is closed"));
        }
        const result = new Promise<JobResults[J["method"]]>((resolve, reject) => {
            this.queue.push({ job, xml, reader, resolve: resolve as Task["resolve"], reject });
        });
        this.track(result);
        this.dispatch();
        return result;
    }

    /** A closure in `run` keeps the document in memory. */
    private track(result: Promise<unknown>): void {
        this.unfinished.add(result);
        const forget = () => this.unfinished.delete(result);
        result.then(forget, forget);
    }

    private dispatch(): void {
        while (this.queue.length > 0 && this.running.size < this.maxWorkers) {
            // `job` has the document, which isn't kept while the worker is running
            const { job, ...task } = this.queue.shift()!;
            try {
                const worker = [...this.workers].find(started => !this.running.has(started)) ?? this.start();
                worker.postMessage(job, transferOf(job));
                this.running.set(worker, task);
                worker.ref();
            } catch (error) {
                task.reject(error);
            }
        }
    }

    /** Throws if this process can't start another thread. */
    private start(): Worker {
        // some options of this process, such as --input-type, don't work for a worker
        const worker = new Worker(WORKER_URL, { execArgv: [] });
        this.workers.add(worker);
        let failure: unknown = new Error("The worker has stopped");
        worker.on("message", (message: Message) => {
            const task = this.running.get(worker)!;
            if (message.type === "open") {
                void sendInput(task, message.input);
                return;
            }
            this.running.delete(worker);
            worker.unref();
            finish(task, message);
            this.dispatch();
        });
        worker.on("error", error => {
            failure = error;
        });
        worker.on("exit", () => {
            this.workers.delete(worker);
            this.running.get(worker)?.reject(failure);
            this.running.delete(worker);
            this.dispatch();
        });
        // after adding the listeners, because one for messages keeps the process running again
        worker.unref();
        return worker;
    }
}

/** Copies the options now, although the job may have to wait. Throws for a function, which a worker can't get. */
function signOptions(options: SignOptions): SignOptions {
    const copy = readSignOptions(options, "");
    if ("sign" in copy) {
        throw new TypeError("A sign function can't be sent to a worker; use signXmlAsync or signXmlStream without a WorkerPool");
    }
    return copy;
}

function verifyOptions(options: VerifyOptions): VerifyOptions {
    const { key, ...settings } = readVerifyOptions(options, "");
    const source = readKeySource(key);
    if (source.findKey !== undefined) {
        throw new TypeError("findKey can't be sent to a worker; use verifyXmlAsync or verifyXmlStream without a WorkerPool");
    }
    return { ...settings, key: source };
}

/** What the worker takes over, instead of getting another copy. */
function transferOf(job: Job): Transferable[] {
    if ("output" in job) {
        return [job.output];
    }
    return "xml" in job && job.xml instanceof Uint8Array ? [job.xml.buffer as ArrayBuffer] : [];
}

/**
 * Close a stream that is still read, but may not give another chunk. Anything else, such as a generator, is only closed once it gives one:
 * if it has a method called destroy, that can be for something else.
 */
function destroyChunks(chunks: Chunks): void {
    if (chunks instanceof Readable || chunks instanceof WebStreamChunks) {
        try {
            chunks.destroy();
        } catch {
            // of a class with its own destroy(); nobody waits for the stream any more
        }
    }
}

async function sendInput(task: Task, port: MessagePort): Promise<void> {
    // without a reader, the worker would only notice that at its next output, and there may be none before the end of the document
    task.reader?.once("close", () => port.close());
    /** Only while it is read: one that is complete can still be in use, such as the file of a FileHandle. */
    let chunks: Chunks | undefined;
    let isClosed = false;
    port.once("close", () => {
        isClosed = true;
        // it may be waiting for data that never comes
        if (chunks) {
            destroyChunks(chunks);
        }
    });
    /** Only opens the stream once it is read: `sendBlocks` has to know the port before that, to notice if the worker ends in the meantime. */
    async function* openLater(): AsyncGenerator<Uint8Array> {
        chunks = toChunks(await task.xml!());
        if (isClosed) {
            destroyChunks(chunks);
        }
        try {
            // also if it is closed, because that closes what can't be destroyed
            yield* chunks;
        } finally {
            chunks = undefined;
        }
    }
    try {
        await sendBlocks(openLater(), port);
    } catch (error) {
        task.inputFailure = { error };
        port.close();
    }
}

function finish({ inputFailure, resolve, reject }: Task, message: Exclude<Message, { type: "open" }>): void {
    if (inputFailure) {
        reject(inputFailure.error);
    } else if (message.type === "failed") {
        reject(unpackError(message.error));
    } else {
        resolve(message.result);
    }
}

function unpackResult<Content>(
    result: PackedResult,
    { key: _, ...settings }: VerifyOptions,
    read: (reference: ReferenceToRead) => Content
): VerifyResult<Content> {
    if (!result.valid) {
        return { valid: false, error: unpackError(result.error) as Error };
    }
    const { references, digests, ...rest } = result;
    return {
        ...rest,
        references: references.map((details, index) => withContent(details, () => read({ settings, index, digest: digests[index] })))
    };
}
