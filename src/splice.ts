import { decodeUtf8, utf8 } from "./bytes.ts";
import { XmlSignatureError } from "./errors.ts";
import { qualifiedName } from "./parse.ts";
import type { ElementNode } from "./parse.ts";
import { PIECE_SIZE } from "./xml-parser.ts";
import type { XmlParser } from "./xml-parser.ts";

/**
 * Size of a start tag that the parser accepts anywhere. libxml2 only lets 10 MB wait in its buffer, which can also have most of a piece that
 * follows the tag, and a little of what precedes it.
 */
const MAX_START_TAG = 10_000_000 - PIECE_SIZE - 1000;

/** Something to insert into a document. */
interface Insertion {
    /** In bytes of UTF-8 from the start of the document. */
    readonly position: number;
    /** What it replaces: "/>" if the signature goes into an empty-element tag. */
    readonly replaced: "" | "/>";
    readonly text: (signature: string) => string;
}

/** Collects what to insert into a document while that is being parsed, in order. */
export class Insertions {
    private readonly parser: XmlParser;
    private readonly insertions: Insertion[] = [];

    constructor(parser: XmlParser) {
        this.parser = parser;
    }

    /** Call while the start of the element is reported. @param text attributes, with a space before each */
    addToStartTag(text: string): void {
        const { position, tagPosition } = this.parser;
        if (position - tagPosition + utf8(text).length > MAX_START_TAG) {
            throw new XmlSignatureError("A start tag of almost 10 MB can't get an ID as well, because it would be too long to be read again");
        }
        this.add(position, () => text);
    }

    /** While the parser reports the start of the element. */
    placeSignatureBefore(): void {
        this.add(this.parser.tagPosition, signature => signature);
    }

    /** While the parser reports the start of the element. */
    placeSignatureFirst(element: ElementNode): void {
        if (this.parser.isEmptyTag) {
            this.placeSignatureInEmpty(element, this.parser.position);
        } else {
            this.add(this.parser.position + 1, signature => signature);
        }
    }

    /** Call while the end of the element is reported. @param isEmpty whether it has an empty-element tag */
    placeSignatureLast(element: ElementNode, isEmpty: boolean): void {
        if (isEmpty) {
            this.placeSignatureInEmpty(element, this.parser.position - 2);
        } else {
            this.add(this.parser.tagPosition, signature => signature);
        }
    }

    /** While the parser reports the end of the element. */
    placeSignatureAfter(): void {
        this.add(this.parser.position, signature => signature);
    }

    private placeSignatureInEmpty(element: ElementNode, position: number): void {
        this.add(position, signature => `>${signature}</${qualifiedName(element)}>`, "/>");
    }

    private add(position: number, text: Insertion["text"], replaced: Insertion["replaced"] = ""): void {
        this.insertions.push({ position, replaced, text });
    }

    /** Insert into the document that was parsed. */
    splice(document: string | Uint8Array, signature: string): string {
        const slice = (start: number, end?: number) =>
            typeof document === "string" ? document.slice(start, end) : decodeUtf8(document.subarray(start, end));
        let result = "";
        let offset = 0;
        for (const { position, replaced, text } of this.insertions) {
            const start = typeof document === "string" ? this.parser.textIndexOf(position) : position;
            result += slice(offset, start) + text(signature);
            offset = start + replaced.length;
        }
        return result + slice(offset);
    }

    /** Insert into the document while it is read again. */
    async *spliceStream(chunks: AsyncIterable<Uint8Array>, signature: string): AsyncGenerator<Uint8Array> {
        const remaining = [...this.insertions];
        /** The rest of what is being replaced. */
        let replaced = "";
        let position = 0;
        for await (const chunk of chunks) {
            let offset = 0;
            const leaveOut = () => {
                for (; replaced !== "" && offset < chunk.length; offset++) {
                    if (chunk[offset] !== replaced.charCodeAt(0)) {
                        throw new XmlSignatureError("The document changed while it was being signed");
                    }
                    replaced = replaced.slice(1);
                }
            };
            leaveOut();
            while (remaining.length > 0 && remaining[0].position < position + chunk.length) {
                const next = remaining.shift()!;
                const end = next.position - position;
                if (end > offset) {
                    yield new Uint8Array(chunk.subarray(offset, end));
                }
                yield utf8(next.text(signature));
                offset = end;
                replaced = next.replaced;
                leaveOut();
            }
            if (offset < chunk.length) {
                // the stream may reuse its buffer
                yield new Uint8Array(chunk.subarray(offset));
            }
            position += chunk.length;
        }
    }
}
