import { toError, XmlSignatureError } from "./errors.ts";
import { isNcName } from "./names.ts";
import { parse, readSource } from "./parse.ts";
import type { ElementNode, XmlAttribute } from "./parse.ts";
import { writeAttributes } from "./serialize.ts";
import { NAMESPACES } from "./uris.ts";

/**
 * An attribute that holds element IDs: a local name in any namespace, or in one namespace (`null` for none). `prefix` is declared
 * if the attribute has to be added to an element.
 */
export type IdAttribute = string | { localName: string; namespaceUri: string | null; prefix?: string };

/** The document element, the element with an ID, or an element by name. Without `namespaceUri`, any namespace matches. */
export type ElementSelector = "root" | { id: string } | { localName: string; namespaceUri?: string | null };

export const DEFAULT_ID_ATTRIBUTES: readonly IdAttribute[] = ["Id", "ID", "id"];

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
    if (namespaceUri === "" || namespaceUri === undefined) {
        throw new TypeError(`The ID attribute ${localName} needs a namespaceUri, which is null for no namespace`);
    }
    if (prefix && (!isNcName(prefix) || prefix === "xmlns" || (prefix === "xml" && namespaceUri !== NAMESPACES.xml))) {
        throw new TypeError(`The ID attribute ${localName} can't have the prefix "${prefix}"`);
    }
}

/** Reject what can't be added to an element. Only for signing: it needs the parser, which a Verifier in a browser may not have yet. */
export function checkAddedAttributes(idAttributes: readonly IdAttribute[], allowDtd?: boolean): void {
    for (const idAttribute of idAttributes) {
        const { localName, namespaceUri, prefix } = partsOf(idAttribute);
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

export function namesOf(idAttributes: readonly IdAttribute[]): string[] {
    return idAttributes.map(id => (typeof id === "string" ? id : id.localName));
}

function isIdAttribute(attribute: XmlAttribute, id: IdAttribute): boolean {
    return typeof id === "string" ? attribute.localName === id : attribute.localName === id.localName && attribute.namespaceUri === id.namespaceUri;
}

/** The ID of an element, from the first of `idAttributes` that it has. */
export function findId(element: ElementNode, idAttributes: readonly IdAttribute[]): string | undefined {
    for (const id of idAttributes) {
        const found = element.attributes.find(attribute => isIdAttribute(attribute, id));
        if (found) {
            return found.value;
        }
    }
    return undefined;
}

export function idsOf(element: ElementNode, idAttributes: readonly IdAttribute[]): string[] {
    return element.attributes.filter(attribute => idAttributes.some(id => isIdAttribute(attribute, id))).map(({ value }) => value);
}

export function hasId(element: ElementNode, value: string, idAttributes: readonly IdAttribute[]): boolean {
    return element.attributes.some(attribute => attribute.value === value && idAttributes.some(id => isIdAttribute(attribute, id)));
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

export function matches(element: ElementNode, selector: ElementSelector, idAttributes: readonly IdAttribute[]): boolean {
    if (selector === "root") {
        return element.parent === null;
    }
    if ("id" in selector) {
        return hasId(element, selector.id, idAttributes);
    }
    return element.localName === selector.localName && (selector.namespaceUri === undefined || element.namespaceUri === selector.namespaceUri);
}

export function describe(selector: ElementSelector): string {
    if (selector === "root") {
        return "the document element";
    }
    if ("id" in selector) {
        return `an element with the ID "${selector.id}"`;
    }
    return `an element ${selector.namespaceUri ? `{${selector.namespaceUri}}` : ""}${selector.localName}`;
}
