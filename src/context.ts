import { Budget } from "./budget.ts";
import { toError, XmlSignatureError } from "./errors.ts";
import type { Limits } from "./limits.ts";
import { checkWellFormed, namespacesInScope, parse, qualifiedName, readSource, xmlAttributes } from "./parse.ts";
import type { ElementNode, XmlSource } from "./parse.ts";
import { startTag } from "./serialize.ts";
import { NAMESPACES } from "./uris.ts";

/** Not a name that the DTD of a document may have attributes for. */
const CONTEXT = { prefix: null, localName: "context-of-xmldsig-wasm" };

/**
 * Stands in for an element and its ancestors, with the namespaces and xml:* attributes in scope there, and as deep, so that the
 * limit for nesting applies as in the document.
 */
export class Context {
    private readonly tags: string[] = [];
    private readonly parent: ElementNode;
    private readonly limits: Limits;

    /** @param limits for the document, whose size doesn't matter here */
    constructor(parent: ElementNode, limits: Required<Limits>) {
        this.parent = parent;
        this.limits = { ...limits, maxSize: Infinity };
        const budget = new Budget(limits);
        for (let element: ElementNode | null = parent; element; element = element.parent) {
            const namespaces = element === parent ? namespacesInScope(parent) : [];
            const tag = `${startTag(CONTEXT, namespaces, xmlAttributes(element))}>`;
            // twice in memory, with up to 2 bytes for each character
            budget.keep(tag.length * 4);
            this.tags.push(tag);
        }
        this.tags.reverse();
    }

    /** Index of the first element of the content in what `wrap` returns. */
    get size(): number {
        return this.tags.length;
    }

    /** @param prolog may have a DTD */
    wrap(content: string, prolog = ""): XmlSource {
        checkWellFormed(content);
        const xml = prolog + this.tags.join("") + content + `</${CONTEXT.localName}>`.repeat(this.tags.length);
        return { content: xml, allowDtd: prolog !== "", limits: this.limits };
    }

    /**
     * Throws unless XML that goes into the signature is well-formed on its own, so that it can't end the elements around it. It can use the
     * prefixes that are declared there.
     *
     * @param name for the error
     * @param prefix of the signature
     */
    checkFragment(xml: string, name: string, prefix = ""): void {
        const namespaces = new Map([...namespacesInScope(this.parent), [prefix, NAMESPACES.ds]]);
        // if the XML ends the document element, only comments and processing instructions can follow
        const content = `${startTag({ prefix: null, localName: "fragment" }, namespaces, [])}>${xml}</fragment>`;
        try {
            parse(readSource(content, { limits: this.limits }), { filter: { elements: [], subtrees: [], attributes: [] }, startElement() {} });
        } catch (error) {
            throw new XmlSignatureError(`${name} has to be well-formed on its own: ${toError(error).message}`, { cause: error });
        }
    }

    /**
     * Throws if the DTD of the document adds default attributes to the new signature, or changes attributes of it. Verifiers would apply those,
     * so the author of the document could change what the signer says.
     */
    checkDtd(prolog: string, signature: string): void {
        const tags: string[] = [];
        this.visitTags(this.wrap(signature), (_, tag) => tags.push(tag));
        this.visitTags(this.wrap(signature, prolog), ({ index, ...name }, tag) => {
            if (tag !== tags[index - this.size]) {
                throw new XmlSignatureError(
                    `The DTD of the document changes the attributes of ${qualifiedName(name)} in the signature; another prefix may avoid that`
                );
            }
        });
    }

    private visitTags(source: XmlSource, visit: (element: ElementNode, tag: string) => void): void {
        parse(source, {
            filter: { elements: [], subtrees: ["Signature"], attributes: [] },
            startElement: element => {
                if (element.index >= this.size) {
                    visit(element, startTag(element, element.declarations, element.attributes));
                }
            }
        });
    }
}
