import { Budget, ITEM_SIZE, PARSING } from "./budget.ts";
import { concat, decodeUtf8, utf8 } from "./bytes.ts";
import { notAllowed, toError, XmlParseError, XmlSignatureError } from "./errors.ts";
import type { Limits } from "./limits.ts";
import type { ElementNode, XmlAttribute, XmlVisitor } from "./parse.ts";

/** Exports of libxml2.wasm, see wasm/parser.c. Pointers are numbers. */
interface Exports {
    readonly memory: WebAssembly.Memory;
    _initialize(): void;
    /** Missing if the file is some other module. */
    getVersion?(): number;
    getInput(): number;
    getInputSize(): number;
    createParser(allowDtd: number): number;
    parse(context: number, length: number, isLast: number): number;

    // strings are written to getStrings() one after another, and passed as lengths
    getStrings(size: number): number;
    addName(context: number, kind: number, length: number): void;
    addCanonicalizer(context: number, id: number, method: number, withComments: number): number;
    addListedPrefix(context: number, canonicalizer: number, onlyChecked: number, length: number): void;
    inheritAttribute(context: number, canonicalizer: number, localNameLength: number, valueLength: number): void;
    beginCanonicalizer(context: number, canonicalizer: number): void;
    skipElement(context: number, canonicalizer: number): void;
    skipContent(context: number): void;
    addAttribute(context: number, localNameLength: number, prefixLength: number, uriLength: number, valueLength: number): void;
    addNamespace(context: number, prefixLength: number, uriLength: number): void;
    getOpenElements(context: number): number;
    getNamespaces(context: number): number;
    getUnread(context: number): number;
    getTagLength(context: number): number;
    isEmptyTag(context: number): number;
}

/** The module that this code is for. Raise it with every change of the module, as wasm/parser.c says. */
export const MODULE_VERSION = 1;

/** Values of the enums in wasm/parser.c and wasm/c14n.h. */
const NAME_KINDS = { elements: 0, subtrees: 1, attributes: 2 };
const METHODS = { "text": 0, "copy": 1, "inclusive": 2, "exclusive": 3, "inclusive, then exclusive": 4 };

/** Size of an OpenElement of wasm/parser.c, in words. */
const OPEN_ELEMENT_SIZE = 6;

/** Work to report an element. An entity can have many, for less than a byte of the document each. */
const REPORTING = 100;

/** Values of this length or more are always decoded with TextDecoder. */
const LONG_VALUE = 16;

/** Maximum number of names in the cache. */
const MAX_NAMES = 4096;
/** Longer names always stay in the cache. Otherwise, each element and attribute could get its own copy of a long namespace URI. */
const LONG_NAME = 64;

/** How much of a document is parsed at a time, in bytes. The size of the input buffer in wasm/parser.c. */
export const PIECE_SIZE = 16 * 1024;

/** Entry of the stack of open elements. */
interface OpenElement {
    readonly element: ElementNode;
    /** In the budget. */
    readonly size: number;
    /** Whether something refers to the element, or to one in it, after its end. */
    isKept: boolean;
}

export interface ParserOptions {
    /** Accept a DTD, replace its entities and add its default attributes. */
    readonly allowDtd: boolean;
    /** Called with the encoding that the XML declaration names. */
    readonly checkEncoding?: ((declared: string) => void) | undefined;
    /** Of the document that this one is a part of. */
    readonly budget?: Budget | undefined;
    /** For a document that isn't a part of another one. */
    readonly limits?: Limits | undefined;
}

/** An xml:* attribute that an element gets from its ancestors, which replaces one of its own. Null takes that away. */
export interface InheritedAttribute {
    readonly localName: string;
    readonly value: string | null;
}

/** Parses a UTF-8 document with the push parser of libxml2, and reports it to a visitor. Nothing external is ever read. */
export class XmlParser {
    private readonly visitor: XmlVisitor;
    /** Until the end of the document. */
    private ownInstance: Instance | undefined;
    private readonly context: number;
    /** By address, because libxml2 interns names. */
    private readonly names = new Map<number, string>();
    private readonly longNames = new Map<number, string>();
    /** The first error, of the parser or thrown by the visitor. It stops the parser. */
    private failure: Error | undefined;
    private hasStopped = false;
    /** How much the parser has been given, and how much is waiting in its input buffer. */
    private size = 0;
    private waiting = 0;
    /** What the document may cost. */
    readonly budget: Budget;
    /** In that budget. */
    private instanceSize = 0;
    private readonly options: ParserOptions;
    /** What precedes the document element, if a DTD is allowed and the visitor needs it. */
    private readonly prologPieces: Uint8Array[] = [];
    private prologSize: number | undefined;
    /** From the document element down to the last element that was reported. */
    private readonly open: OpenElement[] = [];
    /** By ID: the address, and what receives the output. */
    private readonly canonicalizers: { address: number; consume: (chunk: Uint8Array) => void }[] = [];
    /** Where the pieces of `text` start, in the string and in bytes. */
    private readonly textPieces: { index: number; position: number }[] = [];
    private text = "";

    constructor(visitor: XmlVisitor, options: ParserOptions) {
        this.visitor = visitor;
        this.options = options;
        this.budget = options.budget ?? new Budget(options.limits);
        const instance = Instance.for(this);
        this.ownInstance = instance;
        this.context = instance.wasm.createParser(Number(options.allowDtd));
        // a new instance has enough memory for a parser
        /* node:coverage ignore next 3 */
        if (this.context === 0) {
            throw new Error("There is not enough memory for an XML parser");
        }
        try {
            for (const kind of ["elements", "subtrees", "attributes"] as const) {
                for (const name of new Set(visitor.filter[kind])) {
                    this.instance.wasm.addName(this.context, NAME_KINDS[kind], ...this.instance.writeStrings(name));
                }
            }
            visitor.attach?.(this);
        } catch (error) {
            throw this.crashed(error);
        }
    }

    /**
     * Parse the next piece of the document, which may end anywhere. libxml2 always gets pieces of the same size, so that nothing depends on
     * the size of these.
     */
    push(piece: Uint8Array): void {
        for (let offset = 0; offset < piece.length && !this.hasStopped;) {
            const { view, input } = this.instance;
            const part = piece.subarray(offset, offset + PIECE_SIZE - this.waiting);
            view.set(part, input + this.waiting);
            this.waiting += part.length;
            offset += part.length;
            if (this.waiting === PIECE_SIZE) {
                this.run(false);
            }
        }
    }

    /** Parse a whole document from a string. */
    pushText(text: string): void {
        this.text = text;
        for (let index = 0, position = 0; index < text.length && !this.hasStopped;) {
            let end = Math.min(index + PIECE_SIZE, text.length);
            if (end < text.length && isHighSurrogate(text.charCodeAt(end - 1))) {
                end--;
            }
            this.textPieces.push({ index, position });
            const bytes = utf8(text.slice(index, end));
            this.push(bytes);
            position += bytes.length;
            index = end;
        }
    }

    /** Check that the document is complete. */
    finish(): void {
        if (!this.hasStopped) {
            this.run(true);
        }
    }

    /** Stop reporting. The rest of the document isn't checked. To be called by the visitor. */
    stop(): void {
        this.hasStopped = true;
    }

    get isStopped(): boolean {
        return this.hasStopped;
    }

    /**
     * Position in the document, in bytes: before the ">" or "/>" while the start of an element is reported, and after the end tag
     * while its end is reported. Throws if that is in an entity.
     */
    get position(): number {
        const unread = this.instance.wasm.getUnread(this.context);
        if (unread === -1) {
            throw new XmlSignatureError("Neither the signature nor an ID can be put into an entity");
        }
        return this.size - unread;
    }

    /** Position of the start of the tag being reported. */
    get tagPosition(): number {
        const length = this.instance.wasm.getTagLength(this.context);
        // libxml2 keeps a tag in its buffer until it has been reported
        /* node:coverage ignore next 3 */
        if (length === -1) {
            throw new Error("The start of the tag is gone");
        }
        return this.position - length;
    }

    /** What precedes the document element. Only with `allowDtd`, for a visitor with `needsProlog`. */
    get prolog(): string {
        return decodeUtf8(concat(this.prologPieces).subarray(0, this.prologSize));
    }

    /** Whether the element whose start is being reported has an empty-element tag. */
    get isEmptyTag(): boolean {
        return this.instance.wasm.isEmptyTag(this.context) !== 0;
    }

    /** Convert a position in bytes to an index in the string that was parsed. */
    textIndexOf(position: number): number {
        const piece = this.textPieces.findLast(piece => piece.position <= position)!;
        let { index } = piece;
        for (let current = piece.position; current < position; index++) {
            const code = this.text.charCodeAt(index);
            if (code < 0x80) {
                current += 1;
            } else if (code < 0x800) {
                current += 2;
            } else if (isHighSurrogate(code) && isLowSurrogate(this.text.charCodeAt(index + 1))) {
                current += 4;
                index++;
            } else {
                current += 3;
            }
        }
        return index;
    }

    /**
     * Add a canonicalizer. Call before the first event.
     *
     * @param prefixes the PrefixList, with "" for the default namespace
     * @param consume receives the output; a chunk is only valid during the call
     * @param checkedPrefixes those that the output doesn't have, but whose namespaces must not have a relative URI either
     * @returns its ID for the methods below
     */
    addCanonicalizer(
        method: keyof typeof METHODS,
        withComments: boolean,
        prefixes: Iterable<string>,
        consume: (chunk: Uint8Array) => void,
        checkedPrefixes: Iterable<string> = []
    ): number {
        const id = this.canonicalizers.length;
        const address = this.instance.wasm.addCanonicalizer(this.context, id, METHODS[method], Number(withComments));
        for (const [list, onlyChecked] of [
            [prefixes, 0],
            [checkedPrefixes, 1]
        ] as const) {
            for (const prefix of list) {
                this.instance.wasm.addListedPrefix(this.context, address, onlyChecked, ...this.instance.writeStrings(prefix || null));
            }
        }
        this.canonicalizers.push({ address, consume });
        return id;
    }

    /**
     * Start with the element being reported, up to its end tag, or before the first event, with the whole document.
     *
     * @param inherited what the element gets from its ancestors
     */
    beginCanonicalizer(id: number, inherited: readonly InheritedAttribute[] = []): void {
        const { address } = this.canonicalizers[id];
        for (const { localName, value } of inherited) {
            this.instance.wasm.inheritAttribute(this.context, address, ...this.instance.writeStrings(localName, value));
        }
        this.instance.wasm.beginCanonicalizer(this.context, address);
    }

    /** Leave out the element being reported. */
    skipElement(id: number): void {
        this.instance.wasm.skipElement(this.context, this.canonicalizers[id].address);
    }

    /** Add an attribute, and the declaration of its namespace if needed, to the canonical form of the element being reported. */
    addAttribute({ localName, prefix, namespaceUri, value }: XmlAttribute, isDeclared: boolean): void {
        this.instance.wasm.addAttribute(this.context, ...this.instance.writeStrings(localName, prefix, namespaceUri, value));
        if (!isDeclared) {
            this.addNamespace(prefix, namespaceUri);
        }
    }

    /** Declare a namespace in the canonical form of the element being reported, unless one of its ancestors does. */
    addNamespace(prefix: string | null, namespaceUri: string | null): void {
        this.instance.wasm.addNamespace(this.context, ...this.instance.writeStrings(prefix, namespaceUri));
    }

    /** Don't report what is in the element whose start is being reported, except for elements and attributes that the filter has. */
    skipContent(): void {
        this.instance.wasm.skipContent(this.context);
    }

    /** The element whose start is being reported will be used after its end. */
    keepElement(): void {
        this.open.at(-1)!.isKept = true;
    }

    /** Parse what is in the input buffer. */
    private run(isLast: boolean): void {
        const { instance, waiting, budget, options, visitor } = this;
        this.size += waiting;
        this.waiting = 0;
        if (options.budget) {
            budget.spend(waiting * PARSING);
        } else {
            const { maxSize } = budget.limits;
            if (this.size > maxSize) {
                throw notAllowed(`The document is larger than limits.maxSize, ${maxSize.toLocaleString("en")} bytes`);
            }
            budget.addDocument(waiting);
        }
        if (options.allowDtd && visitor.needsProlog && this.prologSize === undefined) {
            budget.keep(waiting);
            this.prologPieces.push(instance.view.slice(instance.input, instance.input + waiting));
        }
        const status = this.parse(instance, waiting, isLast);
        this.countInstance(instance.view.length);
        if (isLast || status !== 0 || this.isDone) {
            this.ownInstance = undefined;
            this.countInstance(0);
            instance.recycle();
            // a result can keep this parser
            this.names.clear();
            this.longNames.clear();
        }
        if (this.failure) {
            throw this.failure;
        }
        // libxml2 reports every error before it returns it
        /* node:coverage ignore next 3 */
        if (status !== 0 && !this.hasStopped) {
            throw new XmlParseError(`libxml2 failed with error ${status}`);
        }
    }

    /** Count the memory of the instance for a parser within another one, of which there can be hundreds. */
    private countInstance(size: number): void {
        if (this.options.budget) {
            this.budget.keep(size - this.instanceSize);
            this.instanceSize = size;
        }
    }

    private parse(instance: Instance, length: number, isLast: boolean): number {
        try {
            return instance.wasm.parse(this.context, length, Number(isLast));
        } catch (error) {
            throw this.crashed(error);
        }
    }

    /** Call when the instance has crashed: it must not be used again. @returns the error to throw, which can be an earlier one about memory */
    private crashed(error: unknown): unknown {
        this.ownInstance = undefined;
        return this.failure ?? error;
    }

    /** Fails after the end of the document, when another parser may have the instance. */
    private get instance(): Instance {
        if (!this.ownInstance) {
            throw new Error("The parser has already finished");
        }
        return this.ownInstance;
    }

    private name(address: number): string {
        let name = this.names.get(address) ?? this.longNames.get(address);
        if (name === undefined) {
            name = this.instance.readString(address);
            if (name.length > LONG_NAME) {
                // within another parser, the memory of the instance is counted, which has it as well
                this.budget.keep(this.options.budget ? 0 : name.length * 2);
                this.longNames.set(address, name);
            } else {
                if (this.names.size === MAX_NAMES) {
                    this.names.clear();
                }
                this.names.set(address, name);
            }
        }
        return name;
    }

    private nullableName(address: number): string | null {
        return address === 0 ? null : this.name(address);
    }

    private get isDone(): boolean {
        return this.hasStopped || this.failure !== undefined;
    }

    private declarationsAt(start: number, count: number): [prefix: string, uri: string][] {
        const declarations: [prefix: string, uri: string][] = [];
        for (let i = start, end = start + count * 2; i < end; i += 2) {
            declarations.push([this.nullableName(this.instance.pointers[i]) ?? "", this.name(this.instance.pointers[i + 1])]);
        }
        return declarations;
    }

    private attributesAt(start: number, count: number): XmlAttribute[] {
        const attributes: XmlAttribute[] = [];
        for (let i = start, end = start + count * 5; i < end; i += 5) {
            attributes.push({
                localName: this.name(this.instance.pointers[i]),
                prefix: this.nullableName(this.instance.pointers[i + 1]),
                namespaceUri: this.nullableName(this.instance.pointers[i + 2]),
                value: this.instance.readValue(this.instance.pointers[i + 3], this.instance.pointers[i + 4])
            });
        }
        return attributes;
    }

    /** The parent of the element at `depth`, which starts now. Creates the ancestors that weren't reported. */
    private parentAt(depth: number): ElementNode | null {
        const first = this.instance.wasm.getOpenElements(this.context) >>> 2;
        const wordsOf = (level: number) => first + level * OPEN_ELEMENT_SIZE;
        // some may have ended without being reported
        let level = Math.min(this.open.length, depth - 1);
        while (level > 0 && this.open[level - 1].element.index !== this.instance.pointers[wordsOf(level - 1) + 3]) {
            level--;
        }
        this.close(level);
        for (; level < depth - 1; level++) {
            const [localName, prefix, namespaceUri, index, firstNamespace, namespaceCount] = this.instance.pointers.subarray(
                wordsOf(level),
                wordsOf(level + 1)
            );
            const element = {
                localName: this.name(localName),
                prefix: this.nullableName(prefix),
                namespaceUri: this.nullableName(namespaceUri),
                declarations: this.declarationsAt((this.instance.wasm.getNamespaces(this.context) >>> 2) + firstNamespace, namespaceCount),
                attributes: [],
                // wasm/parser.c always reports the document element, so there is one
                parent: this.open.at(-1)!.element,
                index
            };
            this.open.push({ element, size: this.keepNode(namespaceCount), isKept: false });
        }
        return this.open.at(-1)?.element ?? null;
    }

    /** Count the memory for an element, before it is created: a start tag can have a million attributes. @returns the size */
    private keepNode(namespaceCount: number, attributeCount = 0, attributes = 0): number {
        let size = (2 + namespaceCount + attributeCount) * ITEM_SIZE;
        for (let i = 0; i < attributeCount; i++) {
            const value = (attributes >>> 2) + i * 5 + 3;
            size += this.instance.pointers[value + 1] - this.instance.pointers[value];
        }
        this.budget.keep(size);
        return size;
    }

    /** Forget the open elements from this level on. */
    private close(level: number): void {
        while (this.open.length > level) {
            const { size, isKept } = this.open.pop()!;
            if (!isKept) {
                this.budget.keep(-size);
            } else if (this.open.length > 0) {
                this.open.at(-1)!.isKept = true;
            }
        }
    }

    /** @returns whether to stop */
    startDocument(encoding: number): boolean {
        if (encoding !== 0) {
            this.options.checkEncoding?.(this.instance.readString(encoding));
        }
        return false;
    }

    /** @returns whether to stop */
    startElement(
        localName: number,
        prefix: number,
        namespaceUri: number,
        namespaceCount: number,
        namespaces: number,
        attributeCount: number,
        attributes: number,
        index: number,
        depth: number
    ): boolean {
        if (depth === 1 && this.options.allowDtd && this.visitor.needsProlog) {
            this.prologSize = this.tagPosition;
        }
        this.budget.spend(REPORTING);
        const parent = this.parentAt(depth);
        const size = this.keepNode(namespaceCount, attributeCount, attributes);
        const element: ElementNode = {
            localName: this.name(localName),
            prefix: this.nullableName(prefix),
            namespaceUri: this.nullableName(namespaceUri),
            declarations: this.declarationsAt(namespaces >>> 2, namespaceCount),
            attributes: this.attributesAt(attributes >>> 2, attributeCount),
            parent,
            index
        };
        this.open.push({ element, size, isKept: false });
        this.visitor.startElement(element);
        return this.isDone;
    }

    /** @returns whether to stop */
    endElement(depth: number): boolean {
        this.visitor.endElement?.(this.open[depth - 1].element);
        this.close(depth - 1);
        return this.isDone;
    }

    /** @returns whether to stop */
    reportText(data: Uint8Array): boolean {
        this.visitor.text?.(data);
        return this.isDone;
    }

    /** @returns whether to stop */
    output(id: number, chunk: Uint8Array): boolean {
        this.canonicalizers[id].consume(chunk);
        return this.failure !== undefined;
    }

    /** @returns whether to stop */
    spend(work: number): boolean {
        this.budget.spend(work);
        return false;
    }

    /** Keep the first error. @returns that the parser has to stop */
    fail(error: unknown): true {
        this.failure ??= toError(error);
        return true;
    }
}

const encoder = new TextEncoder();
/** Longer strings are always written with `encodeInto`. */
const SHORT = 48;

const isHighSurrogate = (code: number) => (code & 0xfc00) === 0xd800;
const isLowSurrogate = (code: number) => (code & 0xfc00) === 0xdc00;

/** Instances that are ready for the next document. */
const idle: Instance[] = [];
const MAX_IDLE = 4;

/** The memory of a new instance: all of it is 0, except for `words`. */
let initialMemory: { size: number; start: number; words: Uint32Array } | undefined;

/** An instance of the module, for one parser at a time. All of its state is in its memory, which is reset after each document. */
class Instance {
    readonly wasm: Exports;
    // views of the memory, recreated when it grows
    view!: Uint8Array<ArrayBuffer>;
    pointers!: Uint32Array;
    /** Where the next piece of the document goes. */
    readonly input: number;
    private parser: XmlParser | undefined;

    static for(parser: XmlParser): Instance {
        if (!parserModule) {
            throw new Error("libxml2.wasm isn't loaded");
        }
        const instance = idle.pop() ?? new Instance(parserModule);
        instance.parser = parser;
        return instance;
    }

    constructor(module: WebAssembly.Module) {
        this.wasm = new WebAssembly.Instance(module, this.imports()).exports as unknown as Exports;
        // the size is compared as well, because PIECE_SIZE can be changed here alone
        if (this.wasm.getVersion?.() !== MODULE_VERSION || this.wasm.getInputSize() !== PIECE_SIZE) {
            throw new Error("libxml2.wasm was built for another version of this package");
        }
        this.viewMemory();
        this.wasm._initialize();
        this.input = this.wasm.getInput();
        if (!initialMemory) {
            const isUsed = (word: number) => word !== 0;
            const start = this.pointers.findIndex(isUsed);
            const words = this.pointers.slice(start, this.pointers.findLastIndex(isUsed) + 1);
            initialMemory = { size: this.pointers.length, start, words };
        }
    }

    /** Reset the memory for the next document. To be called when no function of the module is running, and none has thrown. */
    recycle(): void {
        this.parser = undefined;
        const { size, start, words } = initialMemory!;
        // memory can't shrink
        if (this.pointers.length === size && idle.length < MAX_IDLE) {
            this.pointers.fill(0, 0, start);
            this.pointers.set(words, start);
            this.pointers.fill(0, start + words.length);
            idle.push(this);
        }
    }

    private imports(): WebAssembly.Imports {
        return {
            visitor: {
                startElement: (...element: Parameters<XmlParser["startElement"]>) => this.report(parser => parser.startElement(...element)),
                endElement: (depth: number) => this.report(parser => parser.endElement(depth)),
                text: (start: number, length: number) => this.report(parser => parser.reportText(this.view.subarray(start, start + length))),
                startDocument: (encoding: number) => this.report(parser => parser.startDocument(encoding)),
                error: (message: number, line: number, column: number): void => {
                    this.parser!.fail(new XmlParseError(this.readString(message).trimEnd(), line, column));
                },
                unsupported: (start: number): void => {
                    const message = this.readString(start);
                    this.parser!.fail(message.includes("allowDtd") ? notAllowed(message) : new XmlSignatureError(message));
                }
            },
            canonicalizer: {
                output: (id: number, start: number, length: number) =>
                    this.report(parser => parser.output(id, this.view.subarray(start, start + length))),
                work: (amount: number) => this.report(parser => parser.spend(amount)),
                relativeUri: (uri: number): void => {
                    this.parser!.fail(new XmlSignatureError(`A relative namespace URI can't be canonicalized: ${this.readString(uri)}`));
                }
            },
            platform: { random: (start: number, length: number) => crypto.getRandomValues(this.view.subarray(start, start + length)) },
            env: { emscripten_notify_memory_growth: () => this.viewMemory() }
        };
    }

    /** Keeps exceptions from passing through libxml2. @returns whether to stop */
    private report(event: (parser: XmlParser) => boolean): boolean {
        const parser = this.parser!;
        try {
            return event(parser);
        } catch (error) {
            return parser.fail(error);
        }
    }

    private viewMemory(): void {
        const { buffer } = this.wasm.memory;
        this.view = new Uint8Array(buffer);
        this.pointers = new Uint32Array(buffer);
    }

    /** Write strings to where the next call reads them. @returns their lengths in bytes, with -1 for null */
    writeStrings<Strings extends (string | null)[]>(...strings: Strings): { [Index in keyof Strings]: number } {
        let size = 0;
        for (const string of strings) {
            // a UTF-16 code unit takes at most 3 bytes of UTF-8
            size += (string?.length ?? 0) * 3;
        }
        let position = this.wasm.getStrings(size);
        const lengths = strings.map(string => {
            if (string === null) {
                return -1;
            }
            const length = this.writeString(string, position);
            position += length;
            return length;
        });
        return lengths as { [Index in keyof Strings]: number };
    }

    /** @returns the length in bytes */
    writeString(string: string, position: number): number {
        if (string.length > SHORT) {
            return encoder.encodeInto(string, this.view.subarray(position)).written;
        }
        for (let i = 0; i < string.length; i++) {
            const code = string.charCodeAt(i);
            if (code >= 0x80) {
                return encoder.encodeInto(string, this.view.subarray(position)).written;
            }
            this.view[position + i] = code;
        }
        return string.length;
    }

    readString(start: number): string {
        return decodeUtf8(this.view.subarray(start, this.view.indexOf(0, start)));
    }

    /** Read an attribute value. */
    readValue(start: number, end: number): string {
        if (end - start >= LONG_VALUE) {
            return decodeUtf8(this.view.subarray(start, end));
        }
        let value = "";
        for (let i = start; i < end; i++) {
            const byte = this.view[i];
            if (byte > 0x7f) {
                return decodeUtf8(this.view.subarray(start, end));
            }
            value += String.fromCharCode(byte);
        }
        return value;
    }
}

/** @internal Set once by the first entry that loads it. */
export let parserModule: WebAssembly.Module | undefined;

/** @internal Throws if the module doesn't fit, so that a wrong file isn't taken for an invalid document later. */
export function setParserModule(module: WebAssembly.Module): void {
    if (!parserModule) {
        idle.push(new Instance(module));
        parserModule = module;
    }
}
