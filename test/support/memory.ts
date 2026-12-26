// Measures memory. Import this before anything that loads src/index.ts: it only knows the parsers that are made afterwards.
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";

setFlagsFromString("--expose-gc");
const gc = runInNewContext("gc") as () => void;

/** The first one may leave the memory of buffers to be freed in the background; the second one waits for that. */
export const collectGarbage = (): void => {
    gc();
    gc();
};

/** What is still used: the heap and buffers. Long strings are in neither. */
export function usedMemory(): number {
    collectGarbage();
    const { heapUsed, arrayBuffers } = process.memoryUsage();
    return heapUsed + arrayBuffers;
}

/** The memory of all instances of libxml2.wasm, also of those that aren't used any more. */
const memories: WebAssembly.Memory[] = [];
WebAssembly.Instance = class extends WebAssembly.Instance {
    constructor(module: WebAssembly.Module, imports?: WebAssembly.Imports) {
        super(module, imports);
        memories.push(this.exports.memory as WebAssembly.Memory);
    }
};
export const wasmMemory = (): number => memories.reduce((sum, { buffer }) => sum + buffer.byteLength, 0);

/** Node.js 26 doesn't count it as `external` any more. */
const isExternal = ((): boolean => {
    // or what is freed in the meantime could hide it
    collectGarbage();
    const before = process.memoryUsage().external;
    const { buffer } = new WebAssembly.Memory({ initial: 16 });
    return process.memoryUsage().external - before >= buffer.byteLength;
})();

/** Like `usedMemory`, but with long strings. The memory of the parsers isn't counted, because it is used again. */
export function usedMemoryWithStrings(): number {
    collectGarbage();
    const { heapUsed, external } = process.memoryUsage();
    return heapUsed + external - (isExternal ? wasmMemory() : 0);
}
