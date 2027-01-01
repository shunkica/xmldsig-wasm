import { toError, XmlSignatureError } from "./errors.ts";
import { isNcName } from "./names.ts";
import { parse, readSource } from "./parse.ts";
import type { ElementNode, EventFilter, XmlAttribute } from "./parse.ts";
import { writeAttributes } from "./serialize.ts";
import { NAMESPACES } from "./uris.ts";
import { omissionFilter } from "./xpath.ts";
import type { Omissions } from "./xpath.ts";

/** The type of `ANY_NAMESPACE`. */
export interface AnyNamespace {
    readonly any: true;
}

/**
 * As the `namespaceUri` of an element or an ID attribute, matches one in any namespace, and one in none. Not a string, because any string can
 * be a namespace, and not a symbol, which can't be sent to a worker.
 */
export const ANY_NAMESPACE: AnyNamespace = Object.freeze({ any: true });

/**
 * An attribute that holds element IDs: the name of one without a namespace, or one in a namespace: `null` for none, or `ANY_NAMESPACE`.
 * `prefix` is declared if the attribute has to be added to an element. One in `ANY_NAMESPACE` is only found, and never added.
 */
export type IdAttribute = string | { localName: string; namespaceUri: string | null | AnyNamespace; prefix?: string };

/** An element in a path. Its `namespaceUri` is `null` for none, or `ANY_NAMESPACE`. */
export interface ElementStep {
    localName: string;
    namespaceUri: string | null | AnyNamespace;
    /** Which one of the elements with this name in the same parent, from 0. By default, all of them match. */
    index?: number;
}

/**
 * The document element, the only element with an ID, the only one with a name, or the only one at the end of a path. Each element in a path
 * is directly in the one before. It can start anywhere: with a name, with the only element that has an ID, or with `"document"`, which is
 * above the document element.
 */
export type ElementSelector =
    | "root"
    | { id: string }
    | { localName: string; namespaceUri: string | null | AnyNamespace }
    | { path: readonly ["document" | { id: string } | ElementStep, ...ElementStep[]] };

/**
 * The elements of XMLDSig that have an ID by its schema, which is always an `Id` without a namespace. Those of other standards don't belong
 * here, not even if they are only used in signatures, like XAdES: their IDs have to be in `idAttributes`.
 */
const SIGNATURE_ELEMENTS: ReadonlyMap<string | null, readonly string[]> = new Map([
    [
        NAMESPACES.ds,
        ["Signature", "SignedInfo", "SignatureValue", "Reference", "KeyInfo", "Object", "Manifest", "SignatureProperties", "SignatureProperty"]
    ],
    [NAMESPACES.dsig11, ["ECKeyValue", "DEREncodedKeyValue", "KeyInfoReference"]]
]);

/** The attributes without a namespace that a new SignedInfo can have, other than `Id`. */
const SIGNED_INFO_ATTRIBUTES: readonly string[] = ["Algorithm", "Filter", "PrefixList", "Type", "URI"];

/** Whether one of the ID attributes may be in any SignedInfo, where it isn't meant as an ID. */
export const areInSignedInfo = (idAttributes: readonly IdAttribute[]): boolean =>
    idAttributes.some(idAttribute => SIGNED_INFO_ATTRIBUTES.includes(partsOf(idAttribute).localName));

/** The ID attributes of an element, given those of the document. */
export const idAttributesOf = (element: ElementNode, idAttributes: readonly IdAttribute[]): readonly IdAttribute[] =>
    SIGNATURE_ELEMENTS.get(element.namespaceUri)?.includes(element.localName) ? ["Id", ...idAttributes] : idAttributes;

/**
 * Add to an error about an ID that `idAttributes` may be what has to change.
 *
 * @param selector of what the error is about, which may not need an ID
 */
export function withIdHint(message: string, idAttributes: readonly IdAttribute[], selector?: ElementSelector): string {
    if (selector && idIn(selector) === undefined) {
        return message;
    }
    return idAttributes.length > 0
        ? `${message}. If the ID is in an attribute that is missing in idAttributes, add it there`
        : `${message}. Set idAttributes to the attribute that holds the IDs of the document, such as ["Id"]`;
}

/** Options have a copy of `ANY_NAMESPACE`, also in a worker. */
const isAny = (namespaceUri: string | null | AnyNamespace): namespaceUri is AnyNamespace => typeof namespaceUri === "object" && namespaceUri !== null;

const isInNamespace = (node: { namespaceUri: string | null }, namespaceUri: string | null | AnyNamespace) =>
    isAny(namespaceUri) || node.namespaceUri === namespaceUri;

const partsOf = (idAttribute: IdAttribute) =>
    typeof idAttribute === "string" ? { localName: idAttribute, namespaceUri: null, prefix: undefined } : idAttribute;

/** Reject what can't be an attribute, so that no element could have it. */
export function checkIdAttribute(idAttribute: IdAttribute): void {
    const { localName, namespaceUri, prefix } = partsOf(idAttribute);
    if (localName.includes(":")) {
        throw new TypeError(`The ID attribute "${localName}" has to be written as { localName, namespaceUri, prefix }`);
    }
    if (!isNcName(localName) || (localName === "xmlns" && namespaceUri === null)) {
        throw new TypeError(`"${localName}" can't be the name of an ID attribute`);
    }
    if (prefix && (namespaceUri === null || isAny(namespaceUri))) {
        throw new TypeError(`The ID attribute ${localName} can only have a prefix for the URI of a namespace`);
    }
    if (prefix && (!isNcName(prefix) || prefix === "xmlns" || (prefix === "xml" && namespaceUri !== NAMESPACES.xml))) {
        throw new TypeError(`The ID attribute ${localName} can't have the prefix "${prefix}"`);
    }
}

/** An ID attribute that can be added to an element, in one namespace or in none. */
export interface AddableAttribute {
    readonly localName: string;
    readonly namespaceUri: string | null;
    readonly prefix?: string;
}

/** Those in `ANY_NAMESPACE` don't say which attribute to add. */
export const addableAttributes = (idAttributes: readonly IdAttribute[]): AddableAttribute[] =>
    idAttributes.flatMap(idAttribute => {
        const { localName, namespaceUri, prefix } = partsOf(idAttribute);
        return isAny(namespaceUri) ? [] : [{ localName, namespaceUri, prefix }];
    });

/** Reject what can't be added to an element. Only for signing: it needs the parser, which a Verifier in a browser may not have yet. */
export function checkAddedAttributes(idAttributes: readonly IdAttribute[], allowDtd?: boolean): void {
    for (const { localName, namespaceUri, prefix } of addableAttributes(idAttributes)) {
        const used = namespaceUri === null ? null : namespaceUri === NAMESPACES.xml ? "xml" : prefix || "p";
        checkAttribute({ localName, prefix: used, namespaceUri, value: "id" }, allowDtd);
    }
}

/** Has the parser check the attribute, because what is added to a document isn't always parsed again. */
function checkAttribute(attribute: XmlAttribute, allowDtd: boolean | undefined): void {
    const { localName, prefix, namespaceUri } = attribute;
    const declarations: [string, string][] = prefix === null || prefix === "xml" ? [] : [[prefix, namespaceUri!]];
    try {
        // names can't be as long if there is a DTD
        parse(readSource(`${allowDtd ? "<!DOCTYPE a []>" : ""}<a${writeAttributes(declarations, [attribute])}/>`, { allowDtd }), {
            filter: { elements: [], subtrees: [], attributes: [] },
            startElement() {}
        });
    } catch (error) {
        throw new XmlSignatureError(`The ID attribute ${localName} can't be added to an element: ${toError(error).message}`);
    }
}

/** Reports the elements with these local names, those with an ID, and those that may be left out. */
export function filterFor(names: readonly string[], idAttributes: readonly IdAttribute[], omissions: readonly Omissions[] = []): EventFilter {
    const { elements, attributes } = omissionFilter(omissions);
    return {
        elements: [...names, ...elements],
        subtrees: [],
        attributes: ["Id", ...idAttributes.map(id => partsOf(id).localName), ...attributes]
    };
}

/** Runs for every attribute of many elements. */
const isIdAttribute = (attribute: XmlAttribute, id: IdAttribute): boolean =>
    typeof id === "string"
        ? attribute.localName === id && attribute.namespaceUri === null
        : attribute.localName === id.localName && isInNamespace(attribute, id.namespaceUri);

/** The ID of an element, from the first of its ID attributes that it has. Throws if it has several with `ANY_NAMESPACE`, which differ. */
export function findId(element: ElementNode, idAttributes: readonly IdAttribute[]): string | undefined {
    for (const id of idAttributesOf(element, idAttributes)) {
        const [found, another] = new Set(element.attributes.filter(attribute => isIdAttribute(attribute, id)).map(({ value }) => value));
        if (another !== undefined) {
            throw new XmlSignatureError(
                `The element ${element.localName} has more than one ID, "${found}" and "${another}". Set idAttributes to the one to refer to it by`
            );
        }
        if (found !== undefined) {
            return found;
        }
    }
    return undefined;
}

export function idsOf(element: ElementNode, idAttributes: readonly IdAttribute[]): string[] {
    const ids = idAttributesOf(element, idAttributes);
    return element.attributes.filter(attribute => ids.some(id => isIdAttribute(attribute, id))).map(({ value }) => value);
}

export function hasId(element: ElementNode, value: string, idAttributes: readonly IdAttribute[]): boolean {
    return element.attributes.some(
        attribute => attribute.value === value && idAttributesOf(element, idAttributes).some(id => isIdAttribute(attribute, id))
    );
}

/** The IDs that a URI with this fragment can refer to: as it is written, and percent-decoded. Undefined if it could be an XPointer. */
export function idsOfFragment(fragment: string): string[] | undefined {
    let decoded = fragment;
    try {
        decoded = decodeURIComponent(fragment);
    } catch {
        // a "%" that doesn't encode anything
    }
    const ids = [...new Set([fragment, decoded])];
    return ids.every(id => /^[^()]+$/.test(id)) ? ids : undefined;
}

/** The ID in `#xpointer(id('a'))`, given that part. Undefined if it isn't a single one, or needs the escapes of XPointer. */
export function idsOfXPointer(pointer: string): string[] | undefined {
    const [, , id] = /^id\((['"])(.*)\1\)$/s.exec(pointer) ?? [];
    const ids = id === undefined ? undefined : idsOfFragment(id);
    // id() takes a list, with white space in between
    return ids?.every(id => /^[^\s'"^]+$/.test(id)) ? ids : undefined;
}

/** Whether a URI is for something outside of the document, all of it. */
export const isExternal = (uri: string): boolean => uri !== "" && !uri.includes("#");

/** What a Reference stands for if its URI doesn't say that, or says something else. */
export interface ReferenceTarget {
    /** `""` for an empty one, and `null` for a Reference without a URI. */
    uri: "" | null;
    target: "document" | ElementSelector;
}

type Step = "document" | { id: string } | ElementStep;

/** Whether it selects an element by its ID. */
export const isId = (selector: ElementSelector | Step | undefined): selector is { id: string } => typeof selector === "object" && "id" in selector;

/** What the path starts with, if it is one. */
const startOf = (selector: ElementSelector) => (typeof selector === "object" && "path" in selector ? selector.path[0] : undefined);

/** The ID that a selector goes by: that of the element, or of the one that a path starts with. */
export function idIn(selector: ElementSelector): string | undefined {
    const start = startOf(selector) ?? selector;
    return isId(start) ? start.id : undefined;
}

const isNameStep = (step: Step): step is ElementStep => typeof step === "object" && "localName" in step;

const isNamed = (element: ElementNode, { localName, namespaceUri }: ElementStep) =>
    element.localName === localName && isInNamespace(element, namespaceUri);

/** Finds the elements that a selector matches. Call `isAt` for each element that is reported, once and in the order of the document. */
export class ElementFinder {
    /** The local names of the elements to report: the last one of a path, and those to count. The others are only needed as its ancestors. */
    readonly names: readonly string[];
    readonly selector: ElementSelector;
    private readonly idAttributes: readonly IdAttribute[];
    /** From the element up. */
    private readonly steps: readonly Step[];
    /** For each step with an index, how many elements with its name have started in a parent. */
    private readonly counts: ReadonlyMap<Step, WeakMap<ElementNode, number>>;
    /** The element with the ID that the path starts with, once it was there. Weak, because a result keeps this, and the element could be large. */
    private start: WeakRef<ElementNode> | undefined;
    /** The ID that the path starts with, if it does. */
    private readonly startId: string | undefined;
    /** Which of the steps lead up from the element that was given to `place`. */
    private placed: ReadonlySet<number> = new Set();
    /** The index of an element that a path can't start above. */
    private topIndex = -Infinity;

    constructor(selector: ElementSelector, idAttributes: readonly IdAttribute[]) {
        this.selector = selector;
        this.idAttributes = idAttributes;
        this.steps = selector === "root" ? [] : "path" in selector ? [...selector.path].reverse() : [selector];
        const start = startOf(selector);
        this.startId = isId(start) ? start.id : undefined;
        this.names = this.steps.flatMap((step, i) => (isNameStep(step) && (i === 0 || step.index !== undefined) ? step.localName : []));
        this.counts = new Map(this.steps.filter(step => isNameStep(step) && step.index !== undefined).map(step => [step, new WeakMap()]));
    }

    isAt(element: ElementNode): boolean {
        this.checkStart(element);
        this.count(element);
        return this.leadsUp(element, 0);
    }

    /**
     * Call for an element that is added to the document, in between the calls of `isAt` for those before and after it: it counts as one of its
     * siblings, and the indices of what is around it are only known then.
     *
     * @returns whether the selector matches it
     */
    place(element: ElementNode): boolean {
        this.count(element);
        this.placed = new Set(this.steps.flatMap((_, i) => (this.leadsUp(element, i) ? i : [])));
        return this.placed.has(0);
    }

    /**
     * Call when the document is over, and the elements that follow are in the one that was placed, which is parsed on its own. A path can't
     * start above that, because what is around it there only stands in for the document.
     *
     * @param index that it has there
     */
    enterPlaced(index: number): void {
        this.topIndex = index;
    }

    /** Whether the selector matches an element in the one that was placed, once that is in the document. Call `isAt` for it before. */
    isWithin(element: ElementNode): boolean {
        return this.leadsUp(element, 0, this.placed);
    }

    private count(element: ElementNode): void {
        for (const [step, count] of this.counts) {
            if (element.parent && isNamed(element, step as ElementStep)) {
                count.set(element.parent, (count.get(element.parent) ?? 0) + 1);
            }
        }
    }

    /**
     * Whether the steps from this one on match the element and those around it.
     *
     * @param placed which of them lead up from the element with the `topIndex`, to go on above it
     */
    private leadsUp(element: ElementNode, from: number, placed?: ReadonlySet<number>): boolean {
        if (this.selector === "root") {
            return element.parent === null;
        }
        let current: ElementNode | null = element;
        for (let i = from; i < this.steps.length; i++) {
            const step = this.steps[i];
            if (placed && current?.index === this.topIndex) {
                return placed.has(i);
            }
            if (current && current.index < this.topIndex) {
                return false;
            }
            if (step === "document") {
                return current === null;
            }
            if (!current || !this.isStep(current, step)) {
                return false;
            }
            current = current.parent;
        }
        return true;
    }

    /**
     * Throws if the path starts with an ID that a second element has. Otherwise whoever writes the document could choose which one it goes
     * through. `isAt` does this too.
     */
    checkStart(element: ElementNode): void {
        if (this.startId !== undefined && hasId(element, this.startId, this.idAttributes)) {
            if (this.start) {
                throw this.repeatedStart();
            }
            this.start = new WeakRef(element);
        }
    }

    /** Like `checkStart`, once the path has been found, with the IDs of all elements that it wasn't called for. */
    checkOtherIds(ids: ReadonlySet<string>): void {
        if (this.startId !== undefined && ids.has(this.startId)) {
            throw this.repeatedStart();
        }
    }

    private repeatedStart(): XmlSignatureError {
        return new XmlSignatureError(`A path starts with an ID that is not unique, "${this.startId}": ${describe(this.selector)}`);
    }

    /** @param element that was reported last, or an ancestor of it: the last one so far of those with its name in the same parent */
    private isStep(element: ElementNode, step: { id: string } | ElementStep): boolean {
        if (isId(step)) {
            // an ancestor can have any number of attributes, and any number of elements in it can be asked for
            return this.startId === undefined ? hasId(element, step.id, this.idAttributes) : element === this.start?.deref();
        }
        return isNamed(element, step) && (step.index === undefined || step.index === this.indexOf(element, step));
    }

    /** -1 for one that `isAt` wasn't called for. */
    private indexOf({ parent }: ElementNode, step: ElementStep): number {
        return parent ? (this.counts.get(step)!.get(parent) ?? 0) - 1 : 0;
    }
}

export function describe(selector: ElementSelector): string {
    if (selector === "root") {
        return "the document element";
    }
    if ("id" in selector) {
        return `an element with the ID "${selector.id}"`;
    }
    return "path" in selector ? `an element at the path ${selector.path.map(describeStep).join(" > ")}` : `an element ${describeStep(selector)}`;
}

function describeStep(step: Step): string {
    if (step === "document") {
        return step;
    }
    if ("id" in step) {
        return `the ID "${step.id}"`;
    }
    const { localName, namespaceUri, index } = step;
    const name = isAny(namespaceUri)
        ? `${localName} in any namespace`
        : namespaceUri === null
          ? `${localName} without a namespace`
          : `{${namespaceUri}}${localName}`;
    return index === undefined ? name : `${name} with the index ${index}`;
}
