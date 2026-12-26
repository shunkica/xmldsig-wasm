// Counts what runs in wasm/*.c. wasm/coverage.sh loads this before each test file, with the module to use instead of src/libxml2.wasm in
// WASM_COVERAGE_MODULE, and the directory for the profiles in WASM_COVERAGE_PROFILES. Threads of the pool still use the usual module.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

interface Exports {
    readonly memory: WebAssembly.Memory;
    _initialize(): void;
    // those of wasm/coverage.c
    getCounters(): number;
    getCountersEnd(): number;
    getProfileSize(): number;
    writeProfile(address: number): number;
}

const { WASM_COVERAGE_MODULE, WASM_COVERAGE_PROFILES } = process.env;
const { Module, Instance, compile } = WebAssembly;
const usual = readFileSync(new URL("../../src/libxml2.wasm", import.meta.url));
const counting = readFileSync(WASM_COVERAGE_MODULE!);

/** Tests also load modules that they have changed; those stay as they are. */
const replace = (bytes: AllowSharedBufferSource): Uint8Array<ArrayBuffer> => {
    const view = ArrayBuffer.isView(bytes) ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength) : new Uint8Array(bytes);
    return usual.equals(view) ? counting : new Uint8Array(view);
};

let total: BigUint64Array | undefined;

const countersOf = ({ memory, getCounters, getCountersEnd }: Exports): BigUint64Array => {
    const start = getCounters();
    return new BigUint64Array(memory.buffer, start, (getCountersEnd() - start) / BigUint64Array.BYTES_PER_ELEMENT);
};

/** Move the counters to the total. After each call, because src/xml-parser.ts resets the memory after each document. */
const collect = (exports: Exports): void => {
    const counters = countersOf(exports);
    total ??= new BigUint64Array(counters.length);
    // most are 0, and adding a BigInt takes long
    for (let i = 0; i < counters.length; i++) {
        if (counters[i] !== 0n) {
            total[i] += counters[i];
        }
    }
    counters.fill(0n);
};

const counted = (exports: Exports): WebAssembly.Exports => {
    let depth = 0;
    return Object.fromEntries(
        Object.entries(exports).map(([name, value]: [string, unknown]) => {
            if (typeof value !== "function") {
                return [name, value as WebAssembly.ExportValue];
            }
            const call = (...args: unknown[]): unknown => {
                depth++;
                try {
                    return value(...args);
                } finally {
                    // the functions that a visitor calls are part of the call that reports to it
                    if (--depth === 0) {
                        collect(exports);
                    }
                }
            };
            return [name, call];
        })
    );
};

WebAssembly.Module = new Proxy(Module, { construct: (_, [bytes]: [AllowSharedBufferSource]) => new Module(replace(bytes)) });
WebAssembly.compile = bytes => compile(replace(bytes));
WebAssembly.Instance = new Proxy(Instance, {
    construct(_, args, newTarget) {
        const instance = Reflect.construct(Instance, args, newTarget) as WebAssembly.Instance;
        if ("getCounters" in instance.exports) {
            Object.defineProperty(instance, "exports", { value: counted(instance.exports as unknown as Exports) });
        }
        return instance;
    }
});

process.on("exit", () => {
    if (!total) {
        return;
    }
    const module = new Module(counting);
    const imports: Record<string, Record<string, () => number>> = {};
    for (const { module: from, name } of Module.imports(module)) {
        (imports[from] ??= {})[name] = () => 0;
    }
    const exports = new Instance(module, imports).exports as unknown as Exports;
    exports._initialize();
    countersOf(exports).set(total);
    const size = exports.getProfileSize();
    const address = exports.memory.buffer.byteLength;
    exports.memory.grow(Math.ceil(size / 2 ** 16));
    if (exports.writeProfile(address) !== 0) {
        throw new Error("Could not write the profile");
    }
    writeFileSync(join(WASM_COVERAGE_PROFILES!, `${process.pid}.profraw`), new Uint8Array(exports.memory.buffer, address, size));
});
