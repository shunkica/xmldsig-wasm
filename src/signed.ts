import type { ElementPath } from "./element-path.ts";
import { XmlSignatureError } from "./errors.ts";
import { isExternal } from "./select.ts";
import { expectedElements } from "./snapshot.ts";
import type { VerifiedReference } from "./verify.ts";

export interface ElementName {
    localName: string;
    /** `null` for none. */
    namespaceUri: string | null;
}

/** An element that has to be signed. */
export interface ExpectedElement extends ElementName {
    /**
     * The elements in it that the signature may leave out, with `allowXPath`. Anyone can change these, or add more of them. Default: nothing but
     * the signature itself.
     */
    mayOmit?: readonly ElementName[];
}

type Result<Content> = { valid: true; references: VerifiedReference<Content>[] } | { valid: false; error: Error };

/**
 * Get the references to the elements that have to be signed, in the same order. Read the data with their `getSignedContent()`, and not from the
 * document.
 *
 * Throws the error of an invalid result, and one with the code `NOT_SIGNED` unless exactly one reference signs an element with each of the
 * names. The signature may cover other elements too.
 */
export function requireSigned<Content, const Elements extends readonly ExpectedElement[]>(
    result: Result<Content>,
    elements: Elements
): { -readonly [Index in keyof Elements]: VerifiedReference<Content> };
export function requireSigned<Content>(result: Result<Content>, elements: readonly ExpectedElement[]): VerifiedReference<Content>[] {
    if (!Array.isArray(elements) || elements.length === 0) {
        throw new TypeError("requireSigned needs an array of { localName, namespaceUri }, where namespaceUri is null for no namespace");
    }
    const expected = expectedElements(elements as readonly ExpectedElement[], "elements");
    if (typeof result?.valid !== "boolean") {
        throw new TypeError("requireSigned needs the result of verifying, and not a promise of it");
    }
    if (!result.valid) {
        throw result.error;
    }
    const { references } = result;
    return expected.map(element => {
        const found = references.filter(({ path }) => path.length > 0 && isNamed(path, element));
        if (found.length !== 1) {
            const signed = references.map(describeSigned).join(", ");
            throw notSigned(`One reference has to sign an element ${describe(element)}, not ${found.length}. The signature covers: ${signed}`);
        }
        const unexpected = found[0].omitted.find(path => !element.mayOmit?.some((name: ElementName) => isNamed(path, name)));
        if (unexpected) {
            throw notSigned(`The signature of ${describe(element)} leaves out ${describe(unexpected.at(-1)!)}, which isn't in mayOmit`);
        }
        return found[0];
    });
}

function isNamed(path: ElementPath, { localName, namespaceUri }: ElementName): boolean {
    const element = path.at(-1)!;
    return element.localName === localName && element.namespaceUri === namespaceUri;
}

const describeSigned = ({ path, uri = "" }: VerifiedReference): string =>
    path.length > 0 ? describe(path.at(-1)!) : isExternal(uri) ? `"${uri}" outside of the document` : `the decoded text of "${uri}"`;

const describe = ({ localName, namespaceUri }: ElementName) => (namespaceUri === null ? localName : `{${namespaceUri}}${localName}`);

const notSigned = (message: string) => new XmlSignatureError(message, { code: "NOT_SIGNED" });
