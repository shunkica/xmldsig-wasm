import { parserModule, setParserModule } from "./xml-parser.ts";

type Source = string | URL | WebAssembly.Module | Uint8Array<ArrayBuffer> | ArrayBuffer;

let loading: Promise<void> | undefined;

/**
 * Load the WebAssembly module from another place than next to this one. Call it before anything else: only the first successful call counts.
 * Without it, the first operation loads the module.
 */
export function init(source?: Source): Promise<void> {
    return (loading ??= load(source).catch(error => {
        loading = undefined;
        throw error;
    }));
}

async function load(source?: Source): Promise<void> {
    if (!globalThis.crypto?.subtle) {
        throw new Error("XML signatures need Web Crypto in a secure context (HTTPS or localhost)");
    }
    if (parserModule) {
        return;
    }
    source ??= new URL("./libxml2.wasm", import.meta.url);
    if (typeof source === "string" || source instanceof URL) {
        const response = await fetch(source);
        if (!response.ok) {
            throw new Error(`Could not load libxml2.wasm (${response.status} ${response.statusText})`);
        }
        source = await response.arrayBuffer();
    }
    setParserModule(source instanceof WebAssembly.Module ? source : await WebAssembly.compile(source));
}
