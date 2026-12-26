import { canonicalizationMethod } from "./algorithms.ts";
import { joinBaseUris } from "./base-uri.ts";
import { PARSING } from "./budget.ts";
import type { Budget } from "./budget.ts";
import { xmlAttributes } from "./parse.ts";
import type { ElementNode, XmlVisitor } from "./parse.ts";
import { TRANSFORM } from "./uris.ts";
import type { InheritedAttribute, XmlParser } from "./xml-parser.ts";

export interface Canonicalization {
    /** Of canonicalization, or the base64 transform, whose input is only the text. */
    readonly algorithm: string;
    /** PrefixList of exclusive canonicalization. */
    readonly inclusiveNamespaces?: readonly string[] | undefined;
}

/** Work for each attribute of an ancestor. */
const INHERITING = 500;

/** Memory for each character of an xml:base while its path is split into segments. */
const SEGMENTS = 20;

/**
 * Streaming canonicalization of a document or an element: Canonical XML 1.0 (https://www.w3.org/TR/2001/REC-xml-c14n-20010315)
 * and 1.1 (https://www.w3.org/TR/xml-c14n11/), and Exclusive XML Canonicalization 1.0 (https://www.w3.org/TR/xml-exc-c14n/).
 */
export class Canonicalizer {
    private readonly consume: (chunk: Uint8Array) => void;
    private readonly method: "text" | "inclusive" | "exclusive" | "inclusive, then exclusive";
    private readonly withComments: boolean;
    private readonly prefixes: readonly string[];
    /** Those that only the first canonicalization declares, which fails if the URI is relative. */
    private readonly checkedPrefixes: readonly string[];
    /** What the output has of the xml:* attributes of the ancestors. */
    private readonly inherits: "1.0" | "1.1" | undefined;
    private parser: XmlParser | undefined;
    private id = 0;
    private hasBegun = false;

    /**
     * Does several canonicalizations in a row as one. The first decides what is inherited, because the others get a document. If any of them
     * is exclusive, the result is, with the prefixes that are in the PrefixList of each exclusive one.
     *
     * @param consume receives the output; a chunk is only valid during the call
     */
    constructor(consume: (chunk: Uint8Array) => void, steps: readonly Canonicalization[]) {
        this.consume = consume;
        if (steps[0].algorithm === TRANSFORM.BASE64) {
            this.method = "text";
            this.withComments = false;
            this.prefixes = this.checkedPrefixes = [];
            return;
        }
        const methods = steps.map(({ algorithm }) => canonicalizationMethod(algorithm));
        const { version } = methods[0];
        this.inherits = version === "exclusive" ? undefined : version;
        this.withComments = methods.every(({ withComments }) => withComments);
        const lists = steps
            .filter((_, i) => methods[i].version === "exclusive")
            .map(({ inclusiveNamespaces = [] }) => new Set(splitPrefixList(inclusiveNamespaces.join(" "))));
        this.method = lists.length === 0 ? "inclusive" : this.inherits ? "inclusive, then exclusive" : "exclusive";
        const isKept = (prefix: string) => lists.every(list => list.has(prefix));
        const first = [...(lists[0] ?? [])].map(prefix => [prefix === "#default" ? "" : prefix, isKept(prefix)] as const);
        this.prefixes = first.filter(([, isKept]) => isKept).map(([prefix]) => prefix);
        this.checkedPrefixes = first.filter(([, isKept]) => !isKept).map(([prefix]) => prefix);
    }

    /** That of the document. */
    get budget(): Budget {
        return this.parser!.budget;
    }

    /** Call before the first event of a document. @param keepsComments whether to keep them, if the algorithm does */
    attach(parser: XmlParser, keepsComments: boolean): void {
        if (this.hasBegun) {
            return;
        }
        this.parser = parser;
        this.id = parser.addCanonicalizer(this.method, this.withComments && keepsComments, this.prefixes, this.consume, this.checkedPrefixes);
    }

    /** Canonicalize the whole document. Call before its first event. */
    beginDocument(): void {
        this.hasBegun = true;
        this.parser!.beginCanonicalizer(this.id);
    }

    /** Canonicalize the element whose start is being reported. @param parent of the element, if that isn't in the same document */
    beginElement(element: ElementNode, parent = element.parent): void {
        this.hasBegun = true;
        this.parser!.beginCanonicalizer(this.id, this.inherits && this.inherited(element, parent, this.inherits));
    }

    /** Leave out the element whose start is being reported. */
    skipElement(): void {
        this.parser!.skipElement(this.id);
    }

    /**
     * The nearest xml:* attributes of the ancestors, unless the element has the same one. With C14N 1.1 only xml:lang and xml:space, and
     * xml:base is resolved against those of the ancestors.
     */
    private inherited(element: ElementNode, parent: ElementNode | null, version: "1.0" | "1.1"): InheritedAttribute[] {
        const { budget } = this;
        budget.spend(element.attributes.length * INHERITING);
        const own = xmlAttributes(element);
        const seen = new Set(own.map(({ localName }) => localName));
        const bases = version === "1.1" ? own.filter(({ localName }) => localName === "base") : [];
        const ownBases = bases.length;
        const found: InheritedAttribute[] = [];
        for (let ancestor = parent; ancestor; ancestor = ancestor.parent) {
            budget.spend(ancestor.attributes.length * INHERITING);
            for (const attribute of xmlAttributes(ancestor)) {
                const { localName } = attribute;
                if (version === "1.1" && localName === "base") {
                    bases.push(attribute);
                } else if (!seen.has(localName) && (version === "1.0" || localName === "lang" || localName === "space")) {
                    seen.add(localName);
                    found.push(attribute);
                }
            }
        }
        if (bases.length > ownBases) {
            const values = bases.map(({ value }) => value);
            const size = values.reduce((size, { length }) => size + length, 0);
            budget.spend(size * PARSING);
            budget.keep(size * SEGMENTS);
            found.push({ localName: "base", value: joinBaseUris(values) || null });
            budget.keep(-size * SEGMENTS);
        }
        return found;
    }
}

/** A visitor that canonicalizes the whole document. */
export function wholeDocument(canonicalizer: Canonicalizer): XmlVisitor {
    return {
        filter: { elements: [], subtrees: [], attributes: [] },
        attach(parser) {
            canonicalizer.attach(parser, true);
            canonicalizer.beginDocument();
        },
        startElement() {}
    };
}

export function splitPrefixList(list: string): string[] {
    return list.match(/[^ \t\r\n]+/g) ?? [];
}
