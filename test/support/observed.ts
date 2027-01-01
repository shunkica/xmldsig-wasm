// A stream that counts how it is read.
import { signXmlStream } from "../../src/index.ts";
import type { SignOptions, XmlStream } from "../../src/index.ts";
import { idAttributes, privateKey, rootReferences } from "./helpers.ts";

/** A stream that tells how much of it was read. */
export function observed(blocks: number, block: Buffer, signature: string) {
    const state = { opened: 0, closed: 0, read: 0 };
    const stream: XmlStream = async function* () {
        state.opened++;
        state.read = 0;
        try {
            yield Buffer.from('<r Id="1"><c Id="2">');
            for (let i = 0; i < blocks; i++) {
                state.read++;
                yield block;
            }
            yield Buffer.from(`</c><s>${signature}</s></r>`);
        } finally {
            state.closed++;
        }
    };
    return { state, stream };
}

export async function observedAndSigned(blocks: number, block: Buffer, references = rootReferences) {
    const unsigned = observed(blocks, block, "");
    let tail = "";
    const options: SignOptions = {
        privateKey,
        references,
        idAttributes,
        location: { element: { localName: "s", namespaceUri: null }, position: "append" }
    };
    for await (const chunk of signXmlStream(unsigned.stream, options)) {
        tail = (tail + chunk.toString("latin1")).slice(-10_000);
    }
    return observed(blocks, block, /<Signature .*<\/Signature>/.exec(tail)![0]);
}
