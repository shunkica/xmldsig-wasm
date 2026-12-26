import { qualifiedName } from "./parse.ts";
import type { XmlAttribute } from "./parse.ts";

const ATTRIBUTE_ENTITIES: Record<string, string> = {
    "&": "&amp;",
    "<": "&lt;",
    '"': "&quot;",
    "\t": "&#x9;",
    "\n": "&#xA;",
    "\r": "&#xD;"
};

/** Escape an attribute value the way C14N does. */
export function escapeAttribute(value: string): string {
    return /[&<"\t\n\r]/.test(value) ? value.replace(/[&<"\t\n\r]/g, char => ATTRIBUTE_ENTITIES[char]) : value;
}

/** Escape text the way C14N does. */
export const escapeText = (text: string): string => text.replace(/[&<>\r]/g, char => (char === ">" ? "&gt;" : ATTRIBUTE_ENTITIES[char]));

/** Namespace declarations and attributes, with a space before each. */
export function writeAttributes(declarations: Iterable<[prefix: string, uri: string]>, attributes: readonly XmlAttribute[]): string {
    let result = "";
    for (const [prefix, uri] of declarations) {
        result += ` xmlns${prefix && ":"}${prefix}="${escapeAttribute(uri)}"`;
    }
    for (const attribute of attributes) {
        result += ` ${qualifiedName(attribute)}="${escapeAttribute(attribute.value)}"`;
    }
    return result;
}

/** A start tag without the final ">" or "/>". */
export function startTag(
    name: { prefix: string | null; localName: string },
    declarations: Iterable<[prefix: string, uri: string]>,
    attributes: readonly XmlAttribute[]
): string {
    return `<${qualifiedName(name)}${writeAttributes(declarations, attributes)}`;
}
