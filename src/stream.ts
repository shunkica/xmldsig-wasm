import { concat } from "./bytes.ts";
import type { Limits } from "./limits.ts";
import { MIN_LENGTH, PushParser, withoutBom } from "./parse.ts";
import type { DocumentOptions, XmlVisitor } from "./parse.ts";
import { PIECE_SIZE, XmlParser } from "./xml-parser.ts";

// Documents that aren't held in memory. Only for Node.js: the browser entry has no streams.

export type Chunks = AsyncIterable<Uint8Array> | Iterable<Uint8Array>;

/** Opens a UTF-8 document from the start, such as `() => createReadStream(path)`. Called once for each pass. */
export type XmlStream = () => Chunks | Promise<Chunks>;

/** Unlike a loop over it, this doesn't wait for the stream to be cancelled: a branch of tee() or clone() only is once the other one is too. */
export class WebStreamChunks implements AsyncIterableIterator<Uint8Array, undefined> {
    private readonly stream: ReadableStream<Uint8Array>;
    private reader: ReadableStreamDefaultReader<Uint8Array> | undefined;

    constructor(stream: ReadableStream<Uint8Array>) {
        this.stream = stream;
    }

    async next(): Promise<IteratorResult<Uint8Array, undefined>> {
        const reader = (this.reader ??= this.stream.getReader());
        let isOpen = false;
        try {
            const { done, value } = await reader.read();
            isOpen = !done;
            return done ? { done, value: undefined } : { done, value };
        } finally {
            // also if the stream fails, because a loop doesn't call return() then
            if (!isOpen) {
                reader.releaseLock();
            }
        }
    }

    async return(): Promise<IteratorReturnResult<undefined>> {
        this.destroy();
        return { done: true, value: undefined };
    }

    /** Also ends a call of next() that waits. */
    destroy(): void {
        (this.reader ?? this.stream).cancel().catch(() => {});
        this.reader?.releaseLock();
    }

    [Symbol.asyncIterator](): this {
        return this;
    }
}

export function toChunks(stream: Chunks): Chunks {
    if (stream instanceof ReadableStream) {
        return new WebStreamChunks(stream);
    }
    // `in` throws for a string, with an error that quotes all of it
    const object = Object(stream) as object;
    if (Symbol.asyncIterator in object || Symbol.iterator in object) {
        return stream;
    }
    throw new TypeError("The function that opens the XML has to return a stream of its bytes");
}

export function checkStream(open: XmlStream): void {
    if (typeof open !== "function") {
        throw new TypeError("The XML must be a function that opens a stream of it, because it can be read more than once");
    }
}

export function checkChunk(chunk: Uint8Array): void {
    if (!(chunk instanceof Uint8Array)) {
        throw new TypeError("The stream must consist of bytes; don't set an encoding on it");
    }
}

function changedError(cause?: unknown): Error {
    return new Error("The stream didn't give the same document again; the function has to open a new stream each time it is called", {
        cause
    });
}

/** Run a generator to its end. */
async function drain(steps: AsyncGenerator<undefined>): Promise<void> {
    let step;
    do {
        step = await steps.next();
    } while (!step.done);
}

/** A document that is read again for each pass, and never held in memory. */
export class StreamSource {
    private readonly open: XmlStream;
    private readonly options: { readonly allowDtd: boolean; readonly limits: Limits | undefined };
    /** Size of the previous pass. */
    private size: number | undefined;
    /** How much the previous pass read, if it was stopped before the end. */
    private sizeSoFar = 0;
    private previous: Chunks | undefined;
    /** An error of the stream itself, which says nothing about the document. */
    failure: { readonly error: unknown } | undefined;

    constructor(open: XmlStream, { allowDtd = false, limits }: DocumentOptions) {
        checkStream(open);
        this.open = open;
        this.options = { allowDtd, limits };
    }

    /** Parse the document. The visitor may stop the parser before the end. */
    async parse(visitor: XmlVisitor): Promise<void> {
        await drain(this.parseInPieces(visitor));
    }

    /**
     * Like `parse`, but pauses after each piece of the document. Take the output before asking for the next piece: it can be hundreds of times
     * larger, because exclusive canonicalization can repeat a namespace for each element.
     */
    async *parseInPieces(visitor: XmlVisitor): AsyncGenerator<undefined> {
        const parser = new PushParser(visitor, { ...this.options, acceptsUtf16: false });
        let size = 0;
        for await (const chunk of this.chunks()) {
            size += chunk.length;
            for (let start = 0; start < chunk.length; start += PIECE_SIZE) {
                parser.push(chunk.subarray(start, start + PIECE_SIZE));
                if (parser.isStopped) {
                    this.sizeSoFar = size;
                    return;
                }
                yield;
            }
        }
        this.checkSize(size);
        parser.finish();
    }

    /** The unchanged document, without a byte order mark. Call only after a first pass. */
    async *read(visitor?: XmlVisitor): AsyncGenerator<Uint8Array> {
        const parser = visitor && new XmlParser(visitor, this.options);
        let size = 0;
        let head: Uint8Array | undefined = new Uint8Array();
        for await (const chunk of this.chunks()) {
            size += chunk.length;
            let bytes = chunk;
            if (head) {
                head = concat([head, chunk]);
                if (head.length < MIN_LENGTH) {
                    continue;
                }
                bytes = withoutBom(head);
                head = undefined;
            }
            parser?.push(bytes);
            yield bytes;
        }
        this.checkSize(size);
        parser?.finish();
    }

    private async *chunks(): AsyncGenerator<Uint8Array> {
        let isSame = false;
        try {
            const stream = await this.open();
            const chunks = toChunks(stream);
            isSame = stream === this.previous;
            this.previous = stream;
            for await (const chunk of chunks) {
                checkChunk(chunk);
                yield chunk;
            }
        } catch (error) {
            // a Node.js stream is destroyed when the first pass stops before the end
            throw this.failed(isSame ? changedError(error) : error);
        }
    }

    private failed(error: unknown): unknown {
        this.failure ??= { error };
        return error;
    }

    private checkSize(size: number): void {
        if ((this.size !== undefined && this.size !== size) || size < this.sizeSoFar) {
            throw this.failed(changedError());
        }
        this.size = size;
    }
}
