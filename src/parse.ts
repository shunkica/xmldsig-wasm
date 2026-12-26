import { concat, utf8 } from "./bytes.ts";
import { XmlSignatureError } from "./errors.ts";
import type { Limits } from "./limits.ts";
import { NAMESPACES } from "./uris.ts";
import { XmlParser } from "./xml-parser.ts";
import type { ParserOptions } from "./xml-parser.ts";

export interface XmlAttribute {
    readonly localName: string;
    readonly prefix: string | null;
    readonly namespaceUri: string | null;
    readonly value: string;
}

export interface ElementNode {
    readonly localName: string;
    readonly prefix: string | null;
    readonly namespaceUri: string | null;
    /** Namespaces declared on this element; "" is the default namespace. */
    readonly declarations: [prefix: string, uri: string][];
    readonly attributes: XmlAttribute[];
    readonly parent: ElementNode | null;
    /** Position among the elements of the document, in document order. */
    readonly index: number;
}

/**
 * Limits what is reported. The document element and elements with xml:* attributes are always reported. An element that isn't
 * reported can still be the `parent` of one that is, but without its attributes.
 */
export interface EventFilter {
    /** Local names of elements to report, with all of their attributes. */
    readonly elements: readonly string[];
    /** Local names of elements to report with all of their content, except where `skipContent` of the parser is called. */
    readonly subtrees: readonly string[];
    /** Local names of attributes: elements that have one are reported, but only with those and xml:* attributes. */
    readonly attributes: readonly string[];
}

export interface XmlVisitor {
    readonly filter: EventFilter;
    /** Whether it reads the `prolog` of the parser, which is then kept in memory. */
    readonly needsProlog?: boolean;
    /** Called before the first event of a document. */
    attach?(parser: XmlParser): void;
    startElement(element: ElementNode): void;
    endElement?(element: ElementNode): void;
    /** Only in `subtrees`, also for CDATA sections. The data is a view that is only valid during the call. */
    text?(data: Uint8Array): void;
}

/** A document in memory, without a byte order mark. */
export interface XmlSource extends ParserOptions {
    readonly content: string | Uint8Array;
}

/** What is accepted of a document. */
export interface DocumentOptions {
    readonly allowDtd?: boolean | undefined;
    readonly limits?: Limits | undefined;
}

/** Checks what the arguments are, but not yet what the document has. */
export function readSource(xml: string | Uint8Array, { allowDtd = false, limits }: DocumentOptions = {}): XmlSource {
    const options = { allowDtd, limits };
    if (typeof xml === "string") {
        checkWellFormed(xml);
        return { content: xml.charCodeAt(0) === 0xfeff ? xml.slice(1) : xml, ...options };
    }
    if (!(xml instanceof Uint8Array)) {
        throw new TypeError("The XML must be a string or a Uint8Array");
    }
    const encoding = utf16Encoding(xml);
    return encoding
        ? { content: decodeUtf16(utf16Decoder(encoding), xml, true), ...options, checkEncoding: checkUtf16(encoding) }
        : { content: withoutBom(xml), ...options, checkEncoding: checkUtf8(true) };
}

/** Part of ES2024, but tsconfig.json only has the types of ES2023. */
const isWellFormed = (text: string): boolean => (text as string & { isWellFormed(): boolean }).isWellFormed();

/** Call for each string that is going to be parsed, which would replace half of a surrogate pair by another character. */
export function checkWellFormed(xml: string): void {
    if (!isWellFormed(xml)) {
        throw new XmlSignatureError("XML in a string can't have half of a surrogate pair");
    }
}

const UTF8 = /^utf-?8$/i;

const BOM_LENGTH = 3;

export function withoutBom(bytes: Uint8Array): Uint8Array {
    return bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? bytes.subarray(BOM_LENGTH) : bytes;
}

/** Byte order marks, which XML in UTF-16 must have. */
function utf16Encoding(bytes: Uint8Array): string | undefined {
    if (bytes[0] === 0xff && bytes[1] === 0xfe) {
        return "utf-16le";
    }
    return bytes[0] === 0xfe && bytes[1] === 0xff ? "utf-16be" : undefined;
}

const utf16Decoder = (encoding: string) => new TextDecoder(encoding, { fatal: true });

function decodeUtf16(decoder: TextDecoder, bytes: Uint8Array | undefined, isLast: boolean): string {
    try {
        return decoder.decode(bytes, { stream: !isLast });
    } catch {
        throw new XmlSignatureError("The XML document is not valid UTF-16");
    }
}

/** Compares what the XML declaration says with what the document is in. */
const checkUtf16 =
    (encoding: string) =>
    (declared: string): void => {
        const name = declared.toLowerCase().replace(/^utf16/, "utf-16");
        if (name !== "utf-16" && name !== encoding) {
            const actual = name.startsWith("utf-16") ? encoding.toUpperCase() : "UTF-16";
            throw new XmlSignatureError(`The bytes of the XML document are ${actual}, but it says that they are ${declared}`);
        }
    };

const checkUtf8 =
    (acceptsUtf16: boolean) =>
    (declared: string): void => {
        if (!UTF8.test(declared)) {
            throw new XmlSignatureError(
                acceptsUtf16
                    ? `The bytes of an XML document must be UTF-8 or UTF-16 with a byte order mark, not ${declared}; decode it to a string first`
                    : streamEncodingProblem(declared)
            );
        }
    };

const streamEncodingProblem = (encoding: string) => `A stream of an XML document must be UTF-8, not ${encoding}`;

export function parse({ content, ...options }: XmlSource, visitor: XmlVisitor): void {
    const parser = new XmlParser(visitor, options);
    if (typeof content === "string") {
        parser.pushText(content);
    } else {
        parser.push(content);
    }
    parser.finish();
}

/** No well-formed document is shorter, and no byte order mark longer. */
export const MIN_LENGTH = 4;

/** Parses the bytes of a document as they come. Only holds back the first few, until it is clear what encoding they are in. */
export class PushParser {
    private readonly visitor: XmlVisitor;
    private readonly options: Pick<ParserOptions, "allowDtd" | "budget" | "limits"> & { readonly acceptsUtf16: boolean };
    private parser: XmlParser | undefined;
    private head = new Uint8Array();
    /** For UTF-16. */
    private decoder: TextDecoder | undefined;

    constructor(visitor: XmlVisitor, options: PushParser["options"]) {
        this.visitor = visitor;
        this.options = options;
    }

    /** @param chunk of any size. It may be reused afterwards */
    push(chunk: Uint8Array): void {
        if (this.parser) {
            this.parser.push(this.decode(chunk));
            return;
        }
        this.head = concat([this.head, chunk]);
        if (this.head.length >= MIN_LENGTH) {
            this.start();
        }
    }

    /** Check that the document is complete. */
    finish(): void {
        const parser = this.parser ?? this.start();
        if (this.decoder) {
            parser.push(utf8(decodeUtf16(this.decoder, undefined, true)));
        }
        parser.finish();
    }

    /** Whether the visitor doesn't need the rest. */
    get isStopped(): boolean {
        return this.parser?.isStopped ?? false;
    }

    private start(): XmlParser {
        const { acceptsUtf16, ...options } = this.options;
        const encoding = utf16Encoding(this.head);
        if (encoding && !acceptsUtf16) {
            throw new XmlSignatureError(streamEncodingProblem(encoding));
        }
        this.decoder = encoding ? utf16Decoder(encoding) : undefined;
        const checkEncoding = encoding ? checkUtf16(encoding) : checkUtf8(acceptsUtf16);
        this.parser = new XmlParser(this.visitor, { ...options, checkEncoding });
        this.parser.push(this.decode(withoutBom(this.head)));
        return this.parser;
    }

    private decode(bytes: Uint8Array): Uint8Array {
        return this.decoder ? utf8(decodeUtf16(this.decoder, bytes, false)) : bytes;
    }
}

/** In-scope namespaces by prefix, without `xml`. */
export function namespacesInScope(element: ElementNode): Map<string, string> {
    const ancestry: ElementNode[] = [];
    for (let current: ElementNode | null = element; current; current = current.parent) {
        ancestry.push(current);
    }
    const namespaces = new Map(ancestry.reverse().flatMap(({ declarations }) => declarations));
    if (namespaces.get("") === "") {
        namespaces.delete("");
    }
    return namespaces;
}

export function qualifiedName(node: { prefix: string | null; localName: string }): string {
    return node.prefix ? `${node.prefix}:${node.localName}` : node.localName;
}

/** Get the value of an attribute, by default of one without a namespace. */
export function getAttribute(element: ElementNode, localName: string, namespaceUri: string | null = null): string | undefined {
    return element.attributes.find(attribute => attribute.localName === localName && attribute.namespaceUri === namespaceUri)?.value;
}

export function xmlAttributes(element: ElementNode): XmlAttribute[] {
    return element.attributes.filter(attribute => attribute.namespaceUri === NAMESPACES.xml);
}
