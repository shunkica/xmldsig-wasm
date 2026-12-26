import { canonicalize, canonicalizeStream } from "./canonicalize.ts";
import type { CanonicalizeOptions } from "./canonicalize.ts";
import { asBuffer } from "./node-bytes.ts";
import { canonicalizeOptions, throwWhenRead } from "./snapshot.ts";
import { StreamSource } from "./stream.ts";
import type { XmlStream } from "./stream.ts";

/** Canonicalize a document or an element of it, such as for a timestamp in XAdES. */
export const canonicalizeXml = (xml: string | Uint8Array, options: CanonicalizeOptions): Buffer =>
    asBuffer(canonicalize(xml, canonicalizeOptions(options, "")));

/**
 * Like `canonicalizeXml`, but without holding the document or the result in memory. The document is read once.
 *
 * All errors, also in the options, are thrown while you read the result, possibly after the last chunk. Don't use the result before its end.
 */
export function canonicalizeXmlStream(xml: XmlStream, options: CanonicalizeOptions): AsyncGenerator<Buffer> {
    return throwWhenRead(() => {
        const settings = canonicalizeOptions(options, "");
        return readBuffers(canonicalizeStream(new StreamSource(xml, settings), settings));
    });
}

async function* readBuffers(chunks: AsyncIterable<Uint8Array>): AsyncGenerator<Buffer> {
    for await (const chunk of chunks) {
        yield asBuffer(chunk);
    }
}
