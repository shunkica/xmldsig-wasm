import { XmlSignatureError } from "./errors.ts";
import { NCNAME_PATTERN } from "./names.ts";
import type { ElementNode, EventFilter } from "./parse.ts";
import { NAMESPACES } from "./uris.ts";

/** Maximum length of an expression, because the parser calls itself for each parenthesis. */
const MAX_LENGTH = 2000;

/** What an element has to be. All of it has to match. */
interface ElementTest {
    readonly localNames: string[];
    /** "" for no namespace. */
    readonly namespaceUris: string[];
    readonly attributes: { readonly localName: string; readonly namespaceUri: string; readonly value: string }[];
}

/** What XPath transforms leave out: whole elements, with all of their content. */
export interface Omissions {
    /** Elements to leave out wherever they are. */
    readonly anywhere: readonly ElementTest[];
    /** Of each of these, the nearest one that the signature is in. */
    readonly aroundSignature: readonly ElementTest[];
    /** Whether the signature itself is left out by `here()/ancestor::ds:Signature[1]`, like with the enveloped-signature transform. */
    readonly ownSignature: boolean;
    /** The prefixes that the expressions use. */
    readonly prefixes: readonly string[];
}

/** The URI that a prefix is bound to. */
export interface Namespaces {
    /** @param element the local name, if it is for an element */
    get(prefix: string, element?: string): string | undefined;
}

const declarationsOf = new WeakMap<ElementNode, ReadonlyMap<string, string>>();

/** The namespaces in scope of an element, looked up where they are declared, and not collected as by `namespacesInScope`. */
export const namespacesOf = (element: ElementNode): Namespaces => ({
    get(prefix) {
        for (let current: ElementNode | null = element; current; current = current.parent) {
            let declared = declarationsOf.get(current);
            if (!declared) {
                declared = new Map(current.declarations);
                declarationsOf.set(current, declared);
            }
            const uri = declared.get(prefix);
            if (uri !== undefined) {
                return uri;
            }
        }
        return undefined;
    }
});

/**
 * The XPath transform (https://www.w3.org/TR/xmldsig-core1/#sec-XPath), whose expression is true for each node to keep. Only
 * expressions that leave out whole elements by their names and attributes are supported.
 */
export const parseXPath = (expression: string, namespaces: Namespaces): Omissions => new ExpressionParser(expression, namespaces).parseCondition();

/** XPath Filter 2.0 (https://www.w3.org/TR/xmldsig-filter2/), whose expression selects the elements to subtract. */
export const parseSubtraction = (expression: string, namespaces: Namespaces): Omissions =>
    new ExpressionParser(expression, namespaces).parseSelection();

export interface MergedOmissions extends Omissions {
    /** How much there is to compare for each element. */
    readonly size: number;
}

export function mergeOmissions(all: readonly Omissions[]): MergedOmissions {
    const anywhere = all.flatMap(({ anywhere }) => anywhere);
    const aroundSignature = all.flatMap(({ aroundSignature }) => aroundSignature);
    return {
        anywhere,
        aroundSignature,
        size: [...anywhere, ...aroundSignature].reduce((size, test) => size + sizeOf(test), 0),
        ownSignature: all.some(({ ownSignature }) => ownSignature),
        prefixes: [...new Set(all.flatMap(({ prefixes }) => prefixes))]
    };
}

/** How much there is to compare for each element: the names, and long URIs that may only differ at the end. */
const sizeOf = ({ localNames, namespaceUris, attributes }: ElementTest): number =>
    namespaceUris.reduce((size, uri) => size + 1 + uri.length / 64, 1 + localNames.length + attributes.length);

export function isOmitted(element: Pick<ElementNode, "localName" | "namespaceUri" | "attributes">, tests: readonly ElementTest[]): boolean {
    return tests.some(
        ({ localNames, namespaceUris, attributes }) =>
            localNames.every(name => name === element.localName) &&
            namespaceUris.every(uri => uri === (element.namespaceUri ?? "")) &&
            attributes.every(({ localName, namespaceUri, value }) =>
                element.attributes.some(
                    attribute => attribute.localName === localName && (attribute.namespaceUri ?? "") === namespaceUri && attribute.value === value
                )
            )
    );
}

/** The local names that have to be reported for the tests. Each test has at least one, of the element or of an attribute. */
export function omissionFilter(all: readonly Omissions[]): Pick<EventFilter, "elements" | "attributes"> {
    const tests = all.flatMap(({ anywhere, aroundSignature }) => [...anywhere, ...aroundSignature]);
    return {
        elements: tests.flatMap(({ localNames }) => localNames.slice(0, 1)),
        attributes: tests.flatMap(({ localNames, attributes }) => (localNames.length > 0 ? [] : attributes.map(({ localName }) => localName)))
    };
}

const NAME = `${NCNAME_PATTERN}(?::(?!:)(?:${NCNAME_PATTERN}|\\*))?`;
const IS_NAME = new RegExp(`^${NAME}$`, "u");
const TOKEN = new RegExp(`[ \\t\\r\\n]*(${NAME}|::|//|[()[\\]@|=>/*]|[0-9]+|"[^"]*"|'[^']*'|$)`, "uy");

/**
 * Parses the supported expressions, with `x` standing for a name:
 *
 *     condition := term ("and" term)*
 *     term      := "(" condition ")" | "not(" excluded ")" | "count(" steps ") = 0"
 *                | "count(ancestor-or-self::x | here()/ancestor::x[1]) > count(ancestor-or-self::x)"
 *     excluded  := part ("or" part)*
 *     part      := "(" excluded ")" | steps
 *     steps     := step ("|" step)*
 *     step      := "ancestor-or-self::" test
 *     selection := path ("|" path)*
 *     path      := "//" test | "/descendant::" test | "here()/ancestor::x[1]"
 */
class ExpressionParser {
    private readonly expression: string;
    private readonly namespaces: Namespaces;
    private readonly tokens: string[] = [];
    private position = 0;
    private readonly anywhere: ElementTest[] = [];
    private readonly aroundSignature: ElementTest[] = [];
    private ownSignature = false;
    private readonly prefixes = new Set<string>();

    constructor(expression: string, namespaces: Namespaces) {
        this.expression = expression.trim();
        this.namespaces = namespaces;
        if (this.expression.length > MAX_LENGTH) {
            throw new XmlSignatureError(`An XPath expression is longer than ${MAX_LENGTH} characters`);
        }
        const pattern = new RegExp(TOKEN);
        while (pattern.lastIndex < this.expression.length) {
            const match = pattern.exec(this.expression);
            if (!match) {
                throw this.unsupported();
            }
            this.tokens.push(match[1]);
        }
    }

    parseCondition(): Omissions {
        this.condition();
        return this.finish();
    }

    parseSelection(): Omissions {
        do {
            if (this.peek() === "here") {
                this.addAroundSignature(this.ancestorOfHere());
            } else {
                if (!this.accept("//")) {
                    this.expect("/", "descendant", "::");
                }
                this.anywhere.push(this.elementTest());
            }
        } while (this.accept("|"));
        return this.finish();
    }

    private finish(): Omissions {
        if (this.position < this.tokens.length) {
            throw this.unsupported();
        }
        const { anywhere, aroundSignature, ownSignature } = this;
        return { anywhere, aroundSignature, ownSignature, prefixes: [...this.prefixes] };
    }

    private condition(): void {
        do {
            if (this.accept("(")) {
                this.condition();
                this.expect(")");
            } else if (this.accept("not")) {
                this.expect("(");
                this.excluded();
                this.expect(")");
            } else {
                this.count();
            }
        } while (this.accept("and"));
    }

    private excluded(): void {
        do {
            if (this.accept("(")) {
                this.excluded();
                this.expect(")");
            } else {
                do {
                    this.anywhere.push(this.step());
                } while (this.accept("|"));
            }
        } while (this.accept("or"));
    }

    private count(): void {
        this.expect("count", "(");
        const steps: ElementTest[] = [];
        let around: ElementTest | undefined;
        do {
            if (!around && this.peek() === "here") {
                around = this.ancestorOfHere();
            } else {
                steps.push(this.step());
            }
        } while (this.accept("|"));
        this.expect(")");
        if (!around) {
            this.expect("=", "0");
            this.anywhere.push(...steps);
            return;
        }
        // only true if the element around here() isn't among the ancestors
        this.expect(">", "count", "(");
        steps.push(this.step());
        this.expect(")");
        const name = JSON.stringify(around);
        if (steps.length !== 2 || !steps.every(step => JSON.stringify(step) === name)) {
            throw this.unsupported("it has to have the same name three times");
        }
        this.addAroundSignature(around);
    }

    private step(): ElementTest {
        if (this.peek() === "//" || this.peek() === "/") {
            throw this.unsupported(
                'with "/" at the start, it is about the whole document instead of each node, and selects nothing at all if there is such an element'
            );
        }
        this.expect("ancestor-or-self", "::");
        return this.elementTest();
    }

    /** `here()` is the XPath element, so its ancestors include the signature. */
    private ancestorOfHere(): ElementTest {
        this.expect("here", "(", ")", "/", "ancestor", "::");
        const test = this.nameTest();
        this.expect("[", "1", "]");
        if (test.localNames.length === 0) {
            throw this.unsupported("here() needs the name of an element");
        }
        if (test.namespaceUris[0] === NAMESPACES.ds && test.localNames[0] !== "Signature") {
            throw this.unsupported("it would only leave out a part of the signature");
        }
        return test;
    }

    private addAroundSignature(test: ElementTest): void {
        if (test.namespaceUris[0] === NAMESPACES.ds) {
            this.ownSignature = true;
        } else {
            this.aroundSignature.push(test);
        }
    }

    private elementTest(): ElementTest {
        // without the parentheses, it is a name
        const isAnyNode = this.peek() === "node" && this.tokens[this.position + 1] === "(";
        if (isAnyNode) {
            this.expect("node", "(", ")");
        }
        const test: ElementTest = isAnyNode ? { localNames: [], namespaceUris: [], attributes: [] } : this.nameTest();
        while (this.accept("[")) {
            do {
                this.predicate(test);
            } while (this.accept("and"));
            this.expect("]");
        }
        if (test.attributes.length === 0) {
            // attributes and processing instructions also have a local name
            if (isAnyNode) {
                throw this.unsupported("node() also selects what isn't an element, use * instead");
            }
            if (test.localNames.length === 0) {
                throw this.unsupported("it has to name the element or an attribute");
            }
        }
        return test;
    }

    private nameTest(): ElementTest {
        const token = this.accept("*") ? "*" : this.name();
        const { localName, namespaceUri } = this.resolve(token, true);
        return { localNames: localName === "*" ? [] : [localName], namespaceUris: token === "*" ? [] : [namespaceUri], attributes: [] };
    }

    private predicate({ localNames, namespaceUris, attributes }: ElementTest): void {
        if (this.accept("@")) {
            const { localName, namespaceUri } = this.resolve(this.name());
            if (localName === "*") {
                throw this.unsupported();
            }
            this.expect("=");
            attributes.push({ localName, namespaceUri, value: this.literal() });
            return;
        }
        const values = this.accept("local-name") ? localNames : this.accept("namespace-uri") ? namespaceUris : undefined;
        if (!values) {
            throw this.unsupported();
        }
        this.expect("(", ")", "=");
        values.push(this.literal());
    }

    /** Unlike in XML, a name without a prefix is in no namespace. */
    private resolve(name: string, isElement = false): { localName: string; namespaceUri: string } {
        const colon = name.indexOf(":");
        if (colon === -1) {
            return { localName: name, namespaceUri: "" };
        }
        const prefix = name.slice(0, colon);
        const localName = name.slice(colon + 1);
        const namespaceUri = prefix === "xml" ? NAMESPACES.xml : this.namespaces.get(prefix, isElement ? localName : undefined);
        if (!namespaceUri) {
            throw this.unsupported(`the prefix "${prefix}" isn't declared, or not in what is signed`);
        }
        if (prefix !== "xml") {
            this.prefixes.add(prefix);
        }
        return { localName, namespaceUri };
    }

    private name(): string {
        const token = this.peek();
        if (token === undefined || !IS_NAME.test(token)) {
            throw this.unsupported();
        }
        this.position++;
        return token;
    }

    private literal(): string {
        const token = this.peek();
        if (token === undefined || !/^["']/.test(token)) {
            throw this.unsupported();
        }
        this.position++;
        return token.slice(1, -1);
    }

    private peek(): string | undefined {
        return this.tokens[this.position];
    }

    private accept(token: string): boolean {
        const isNext = this.peek() === token;
        this.position += isNext ? 1 : 0;
        return isNext;
    }

    private expect(...tokens: string[]): void {
        if (!tokens.every(token => this.accept(token))) {
            throw this.unsupported();
        }
    }

    private unsupported(reason?: string): XmlSignatureError {
        return new XmlSignatureError(`Unsupported XPath expression, ${reason ? `${reason}: ` : ""}${this.expression}`);
    }
}
