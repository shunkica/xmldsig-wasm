import { isCanonicalization } from "./algorithms.ts";
import { Base64Decoder } from "./base64.ts";
import type { Budget } from "./budget.ts";
import { Canonicalizer, wholeDocument } from "./c14n.ts";
import type { Canonicalization } from "./c14n.ts";
import { XmlSignatureError } from "./errors.ts";
import { PushParser } from "./parse.ts";
import { CANONICALIZATION, NAMESPACES, TRANSFORM } from "./uris.ts";
import { isOmitted, mergeOmissions, parseSubtraction, parseXPath } from "./xpath.ts";
import type { MergedOmissions, Namespaces, Omissions } from "./xpath.ts";

export interface Transform extends Canonicalization {
    /** The XPath elements. XPath Filter 2.0 can have several. */
    readonly expressions?: readonly XPathExpression[] | undefined;
}

export interface XPathExpression {
    readonly expression: string;
    readonly namespaces: Namespaces;
}

interface TransformChain {
    /** Whether it has the enveloped-signature transform. */
    readonly enveloped: boolean;
    /** What the XPath transforms leave out. */
    readonly omissions: MergedOmissions;
    /** Those of them before any canonicalization. After it, there is nothing around the signed element. */
    readonly early: MergedOmissions;
    /** Whether an XPath transform comes after a canonicalization. */
    readonly omitsLate: boolean;
    /** The canonicalizations and base64 transforms, in order. At least one. */
    readonly steps: readonly Canonicalization[];
}

/**
 * Check a chain of transforms. The default is C14N 1.0 (https://www.w3.org/TR/xmldsig-core1/#sec-ReferenceProcessingModel).
 *
 * Elements in the signed one can be left out before a canonicalization instead of after it, because that keeps their names and attributes.
 * The only difference is that a relative namespace URI in them isn't an error.
 */
export function parseTransforms(transforms: readonly Transform[]): TransformChain {
    let enveloped = false;
    let isEnvelopedLate = false;
    let isDecoded = false;
    const early: Omissions[] = [];
    const late: Omissions[] = [];
    const steps: Canonicalization[] = [];
    const wrong = (problem: string) => new XmlSignatureError(`${problem}: ${transforms.map(({ algorithm }) => algorithm).join(", ")}`);
    const ENVELOPED_TOO_LATE = "enveloped-signature has to come before any canonicalization";
    for (const [i, transform] of transforms.entries()) {
        const { algorithm, expressions = [] } = transform;
        if (isStep(transform)) {
            if (isBase64(transform) && i > 0 && !isStep(transforms[i - 1])) {
                // it decodes the text of what was not left out, which no canonicalization changes
                steps.length = 0;
            }
            steps.push(transform);
            isDecoded ||= isBase64(transform);
            continue;
        }
        const isLate = steps.length > 0;
        if (algorithm === TRANSFORM.ENVELOPED_SIGNATURE) {
            if (isDecoded) {
                throw wrong(ENVELOPED_TOO_LATE);
            }
            enveloped = true;
            isEnvelopedLate ||= isLate;
        } else if ((algorithm === TRANSFORM.XPATH || algorithm === TRANSFORM.XPATH_FILTER) && expressions.length > 0 && !isDecoded) {
            const parse = algorithm === TRANSFORM.XPATH ? parseXPath : parseSubtraction;
            const parsed = expressions.map(({ expression, namespaces }) => parse(expression, namespaces));
            if (isLate && parsed.some(({ ownSignature, aroundSignature }) => ownSignature || aroundSignature.length > 0)) {
                throw wrong("here() has no meaning after a canonicalization, whose output is another document");
            }
            if (isLate && parsed.some(({ anywhere }) => anywhere.some(testsXmlAttribute))) {
                throw wrong("XPath can't test xml:* attributes after a canonicalization, which may copy them to the signed element");
            }
            (isLate ? late : early).push(...parsed);
        } else {
            throw wrong("Unsupported transforms");
        }
    }
    // the standard doesn't allow it there, and some verifiers ignore it. That makes no difference if XPath leaves out all signatures there
    if (isEnvelopedLate && !isOmitted(ANY_SIGNATURE, mergeOmissions(late).anywhere)) {
        throw wrong(ENVELOPED_TOO_LATE);
    }
    if (steps.length === 0 || !isStep(transforms.at(-1)!)) {
        steps.push({ algorithm: CANONICALIZATION.C14N });
    }
    return {
        enveloped: enveloped || early.some(({ ownSignature }) => ownSignature),
        omissions: mergeOmissions([...early, ...late]),
        early: mergeOmissions(early),
        omitsLate: late.length > 0,
        steps
    };
}

/** Check the transforms of octets, which are digested as they are if there is none. */
export function parseOctetTransforms(transforms: readonly Transform[]): readonly Canonicalization[] {
    if (!transforms.every(isStep)) {
        const algorithms = transforms.map(({ algorithm }) => algorithm).join(", ");
        throw new XmlSignatureError(`Unsupported transforms of something outside of the document: ${algorithms}`);
    }
    return transforms;
}

const ANY_SIGNATURE = { localName: "Signature", namespaceUri: NAMESPACES.ds, attributes: [] };

const testsXmlAttribute = ({ attributes }: MergedOmissions["anywhere"][number]) =>
    attributes.some(({ namespaceUri }) => namespaceUri === NAMESPACES.xml);

const isBase64 = ({ algorithm }: Canonicalization) => algorithm === TRANSFORM.BASE64;
const isStep = (transform: Transform) => isBase64(transform) || isCanonicalization(transform.algorithm);

type Consumer = (chunk: Uint8Array) => void;

/** Applies the steps to what is signed in a document, and outputs the octets to digest. */
export class TransformPipeline {
    readonly input: Canonicalizer;
    private readonly octets: OctetPipeline;

    /** @param allowDtd whether the output of a base64 transform may have a DTD */
    constructor(steps: readonly Canonicalization[], consume: Consumer, allowDtd = false) {
        const position = steps.findIndex(isBase64);
        const count = position === -1 ? steps.length : position;
        this.octets = new OctetPipeline(steps.slice(count), consume, allowDtd, () => this.input.budget);
        // base64 decodes the text of the element
        this.input = new Canonicalizer(this.octets.write, steps.slice(0, Math.max(count, 1)));
    }

    /** Flush all steps, once. Call as soon as there is no more input, because the steps may have parsers. */
    finish(): void {
        this.octets.finish();
    }
}

/** Applies the steps to octets. */
export class OctetPipeline {
    readonly write: Consumer;
    /** From the last to the first. */
    private readonly steps: (Base64Decoder | OctetCanonicalizer)[] = [];

    /**
     * @param allowDtd whether a document that is canonicalized may have a DTD
     * @param getBudget of the document that pays for it. Only called once there is input
     */
    constructor(steps: readonly Canonicalization[], consume: Consumer, allowDtd: boolean, getBudget: () => Budget) {
        // a single canonicalizer does all canonicalizations in a row
        const groups: Canonicalization[][] = [];
        for (const step of steps) {
            const group = groups.at(-1);
            if (group && !isBase64(step) && !isBase64(group[0])) {
                group.push(step);
            } else {
                groups.push([step]);
            }
        }
        let output = consume;
        for (const group of groups.reverse()) {
            const step = isBase64(group[0])
                ? new Base64Decoder(output)
                : new OctetCanonicalizer(new Canonicalizer(output, group), allowDtd, getBudget);
            this.steps.push(step);
            output = chunk => step.write(chunk);
        }
        this.write = output;
    }

    /** Flush all steps, once. */
    finish(): void {
        for (const step of this.steps.splice(0).reverse()) {
            step.finish();
        }
    }
}

/** Parses and canonicalizes octets as they come. */
class OctetCanonicalizer {
    private readonly createParser: () => PushParser;
    private parser: PushParser | undefined;

    constructor(canonicalizer: Canonicalizer, allowDtd: boolean, getBudget: () => Budget) {
        this.createParser = () => new PushParser(wholeDocument(canonicalizer), { allowDtd, acceptsUtf16: true, budget: getBudget() });
    }

    write(chunk: Uint8Array): void {
        this.parser ??= this.createParser();
        this.parser.push(chunk);
    }

    finish(): void {
        this.parser ??= this.createParser();
        this.parser.finish();
    }
}
