import { SignatureLister } from "./list.ts";
import type { ListOptions, SignatureInfo } from "./list.ts";
import { listOptions } from "./snapshot.ts";
import { StreamSource } from "./stream.ts";
import type { XmlStream } from "./stream.ts";

/** Like `listSignatures`, but without holding the document in memory. It is read once. */
export async function listSignaturesStream(xml: XmlStream, options: ListOptions = {}): Promise<SignatureInfo[]> {
    const settings = listOptions(options, "");
    const lister = new SignatureLister();
    await new StreamSource(xml, settings).parse(lister);
    return lister.list();
}
