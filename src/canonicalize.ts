import { canonicalizationMethod } from "./algorithms.ts";
import { Budget } from "./budget.ts";
import { Canonicalizer, wholeDocument } from "./c14n.ts";
import { XmlSignatureError } from "./errors.ts";
import type { Limits } from "./limits.ts";
import { PendingOutput } from "./output.ts";
import { parse, readSource } from "./parse.ts";
import type { ElementNode, XmlVisitor } from "./parse.ts";
import { describe, ElementFinder, filterFor, withIdHint } from "./select.ts";
import type { ElementSelector, IdAttribute } from "./select.ts";
import type { StreamSource } from "./stream.ts";
import type { CanonicalizationUri } from "./uris.ts";

export interface CanonicalizeOptions {
    algorithm: CanonicalizationUri;
    /** The only element that matches, with the namespaces that it has in the document. Default: the whole document. */
    element?: ElementSelector;
    /** PrefixList for exclusive canonicalization. */
    inclusiveNamespaces?: readonly string[];
    /** Attributes that hold the IDs of elements, to select one by that. The `Id` of XMLDSig elements that have one by its schema always counts. */
    idAttributes?: readonly IdAttribute[];
    /** Accept documents with a DTD. Entities are replaced and default attributes added. */
    allowDtd?: boolean;
    /** What is rejected as too much. Lower it as you like, but we don't recommend raising it. */
    limits?: Limits;
}

/** Keeps comments if the algorithm does, unlike a reference. */
export function canonicalize(xml: string | Uint8Array, options: CanonicalizeOptions): Uint8Array<ArrayBuffer> {
    const output = new PendingOutput();
    const { visitor, check } = canonicalizeTo(output.add, options);
    parse(readSource(xml, options), visitor);
    check();
    return output.takeAll();
}

/** The same without holding the document or the result in memory. */
export async function* canonicalizeStream(source: StreamSource, options: CanonicalizeOptions): AsyncGenerator<Uint8Array<ArrayBuffer>> {
    const output = new PendingOutput(new Budget(options.limits));
    const { visitor, check } = canonicalizeTo(output.add, options);
    for await (const _ of source.parseInPieces(visitor)) {
        yield* output.take();
    }
    yield* output.take();
    check();
}

/** @returns `check` throws unless what is to be canonicalized was there exactly once */
function canonicalizeTo(
    consume: (chunk: Uint8Array) => void,
    { algorithm, element: selector, inclusiveNamespaces, idAttributes = [] }: CanonicalizeOptions
): { visitor: XmlVisitor; check: () => void } {
    // throws if it isn't a canonicalization
    canonicalizationMethod(algorithm);
    const canonicalizer = new Canonicalizer(consume, [{ algorithm, inclusiveNamespaces }]);
    if (selector === undefined) {
        return { visitor: wholeDocument(canonicalizer), check() {} };
    }
    const finder = new ElementFinder(selector, idAttributes);
    let found = 0;
    const visitor: XmlVisitor = {
        filter: filterFor(finder.names, idAttributes),
        attach: parser => canonicalizer.attach(parser, true),
        startElement(element: ElementNode) {
            if (finder.isAt(element) && ++found === 1) {
                canonicalizer.beginElement(element);
            }
        }
    };
    const check = () => {
        if (found !== 1) {
            const message = `The document has to contain what is to be canonicalized exactly once, not ${found} times: ${describe(selector)}`;
            throw new XmlSignatureError(found === 0 ? withIdHint(message, idAttributes, selector) : message);
        }
    };
    return { visitor, check };
}
