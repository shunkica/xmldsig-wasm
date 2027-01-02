import { on } from "node:events";
import type { MessagePort } from "node:worker_threads";
import { asBuffer } from "./node-bytes.ts";
import { checkChunk } from "./stream.ts";

const BLOCK_SIZE = 256 * 1024;

/** Maximum number of blocks that the receiver hasn't taken yet. */
const WINDOW = 4;

/** Send a stream to another thread, with backpressure. Stops when the receiver closes the port. */
export async function sendBlocks(chunks: AsyncIterable<Uint8Array> | Iterable<Uint8Array>, port: MessagePort): Promise<void> {
    let credit = WINDOW;
    let isClosed = false;
    let wake = () => {};
    port.on("message", () => {
        credit++;
        wake();
    });
    port.on("close", () => {
        isClosed = true;
        wake();
    });
    try {
        for await (const block of blocksOf(chunks, () => isClosed)) {
            while (credit === 0 && !isClosed) {
                await new Promise<void>(resolve => (wake = resolve));
            }
            if (isClosed) {
                return;
            }
            credit--;
            port.postMessage(block, [block.buffer]);
        }
        port.postMessage(null);
    } catch (error) {
        // the receiver has what it needs, or is gone, so an error in the rest of the stream doesn't matter
        if (isClosed) {
            return;
        }
        // the receiver throws if the final null is missing
        port.close();
        throw error;
    }
}

/** The other thread has stopped sending before the end. Only that thread knows why. */
export class InterruptedError extends Error {}

/** Receive what `sendBlocks` sends. Throws an `InterruptedError` if that failed. */
export async function* receiveBlocks(port: MessagePort): AsyncGenerator<Buffer> {
    try {
        const messages = on(port, "message", { close: ["close"] }) as AsyncIterable<[block: Uint8Array | null]>;
        for await (const [block] of messages) {
            if (block === null) {
                return;
            }
            yield asBuffer(block);
            port.postMessage("taken");
        }
        throw new InterruptedError("The stream from the other thread was interrupted");
    } finally {
        port.close();
    }
}

/** Copy chunks of any size into blocks that can be transferred to another thread. */
async function* blocksOf(chunks: AsyncIterable<Uint8Array> | Iterable<Uint8Array>, isClosed: () => boolean): AsyncGenerator<Uint8Array<ArrayBuffer>> {
    let block = new Uint8Array(BLOCK_SIZE);
    let length = 0;
    for await (const chunk of chunks) {
        if (isClosed()) {
            return;
        }
        checkChunk(chunk);
        for (let offset = 0; offset < chunk.length;) {
            const part = chunk.subarray(offset, offset + BLOCK_SIZE - length);
            block.set(part, length);
            length += part.length;
            offset += part.length;
            if (length === BLOCK_SIZE) {
                yield block;
                block = new Uint8Array(BLOCK_SIZE);
                length = 0;
            }
        }
    }
    if (length > 0) {
        yield block.subarray(0, length);
    }
}
