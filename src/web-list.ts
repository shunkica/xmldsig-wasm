import { listSignatures as list } from "./list.ts";
import type { ListOptions, SignatureInfo } from "./list.ts";
import { listOptions, snapshotDocument } from "./snapshot.ts";
import { init } from "./web-parser.ts";

/**
 * List the signatures in a document, in document order. Use it to choose which one to verify, with its `index`. One that is malformed has an
 * `error`, and doesn't keep the others from being listed. Rejects if the document is not well-formed.
 *
 * **Nothing is verified.** Take what you rely on from the result of `verifyXml`.
 */
export async function listSignatures(xml: string | Uint8Array, options: ListOptions = {}): Promise<SignatureInfo[]> {
    const document = snapshotDocument(xml);
    const copy = listOptions(options, "");
    await init();
    return list(document, copy);
}
