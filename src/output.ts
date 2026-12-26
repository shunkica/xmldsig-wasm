import type { Budget } from "./budget.ts";
import { concat } from "./bytes.ts";

/** Collects canonical XML in memory. */
export class PendingOutput {
    private chunks: Uint8Array<ArrayBuffer>[] = [];
    private size = 0;
    private readonly budget: Budget | undefined;

    /** @param budget for a stream: a single entity can have many times the size of the piece that it is in */
    constructor(budget?: Budget) {
        this.budget = budget;
    }

    /** @param chunk only valid during the call */
    readonly add = (chunk: Uint8Array): void => {
        this.budget?.keep(chunk.length);
        this.size += chunk.length;
        this.chunks.push(new Uint8Array(chunk));
    };

    /** What was added since the last call. */
    take(): Uint8Array<ArrayBuffer>[] {
        const { chunks } = this;
        this.budget?.keep(-this.size);
        this.size = 0;
        this.chunks = [];
        return chunks;
    }

    /** The same in one piece. */
    takeAll(): Uint8Array<ArrayBuffer> {
        return concat(this.take());
    }
}
