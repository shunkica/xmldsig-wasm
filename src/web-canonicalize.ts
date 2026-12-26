import { canonicalize } from "./canonicalize.ts";
import type { CanonicalizeOptions } from "./canonicalize.ts";
import { canonicalizeOptions, snapshotDocument } from "./snapshot.ts";
import { init } from "./web-parser.ts";

/** Canonicalize a document or an element of it, such as for a timestamp in XAdES. */
export async function canonicalizeXml(xml: string | Uint8Array, options: CanonicalizeOptions): Promise<Uint8Array<ArrayBuffer>> {
    const document = snapshotDocument(xml);
    const settings = canonicalizeOptions(options, "");
    await init();
    return canonicalize(document, settings);
}
