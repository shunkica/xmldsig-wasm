import { WORK_STEP } from "./budget.ts";
import type { Budget } from "./budget.ts";
import { keepPath } from "./element-path.ts";
import type { ElementNode, EventFilter, XmlVisitor } from "./parse.ts";
import type { TransformPipeline } from "./transforms.ts";
import type { XmlParser } from "./xml-parser.ts";
import type { MergedOmissions } from "./xpath.ts";

interface DigestedReference {
    /** Index of the signed element, once found, or undefined for the whole document. The element itself could be large. */
    readonly apexIndex: number | undefined;
    readonly pipeline: TransformPipeline;
    readonly omissions: MergedOmissions;
    /** Those of them that also apply to the elements around the signed one. */
    readonly early: MergedOmissions;
    /** Whether it covers comments, if the canonicalization keeps them. */
    readonly hasComments: boolean;
    /** The element that is being left out, if the current position is in one. */
    omitted?: ElementNode | undefined;
    /** Whether an XPath transform leaves out the element. */
    leavesOut(element: ElementNode, omissions: MergedOmissions): boolean;
    /** The error if that is all of what the reference is to. */
    leavesOutAll(): Error;
}

/** Digests what the references cover. */
export abstract class ReferenceVisitor<Reference extends DigestedReference> implements XmlVisitor {
    abstract readonly filter: EventFilter;
    protected readonly references: readonly Reference[];
    /** The references that cover the current position. */
    protected receiving: Reference[];
    /** Of the document. */
    budget!: Budget;

    /** @param whole those of the references that cover the whole document */
    constructor(references: readonly Reference[], whole: readonly Reference[]) {
        this.references = references;
        this.receiving = [...whole];
    }

    attach(parser: XmlParser): void {
        this.budget = parser.budget;
        for (const { pipeline, hasComments } of this.references) {
            pipeline.input.attach(parser, hasComments);
        }
        for (const { pipeline } of this.receiving) {
            pipeline.input.beginDocument();
        }
    }

    abstract startElement(element: ElementNode): void;

    /** Call at the start of the element that the reference covers. */
    protected receive(reference: Reference, apex: ElementNode): void {
        for (let element: ElementNode | null = apex; element; element = element.parent) {
            if (this.isLeftOut(reference, element, element === apex ? reference.omissions : reference.early)) {
                throw reference.leavesOutAll();
            }
        }
        this.receiving.push(reference);
        reference.pipeline.input.beginElement(apex);
    }

    /** Whether an XPath transform of the reference leaves out the element. */
    protected isLeftOut(reference: Reference, element: ElementNode, omissions = reference.omissions): boolean {
        const { size } = omissions;
        this.budget.spend(size * (1 + element.attributes.length) * WORK_STEP);
        return size > 0 && reference.leavesOut(element, omissions);
    }

    /** Leave out the element whose start is being reported. Don't call this in one that is left out already. */
    protected omit(reference: Reference, element: ElementNode): void {
        reference.omitted = element;
        reference.pipeline.input.skipElement();
        // verifying keeps it, so that signing has to count it as well
        keepPath(element, this.budget);
    }

    endElement(element: ElementNode): void {
        for (const reference of this.receiving) {
            if (reference.omitted === element) {
                reference.omitted = undefined;
            }
        }
        for (const reference of this.receiving) {
            if (reference.apexIndex === element.index) {
                // the canonical form of an element is complete before its end is reported
                reference.pipeline.finish();
            }
        }
        this.receiving = this.receiving.filter(({ apexIndex }) => apexIndex !== element.index);
    }
}

/** One hash for each reference, in document order within SignedInfo. */
export interface Hash {
    update(chunk: Uint8Array): void;
}

export type CreateHash<H extends Hash = Hash> = (name: string) => H;

export function collectHashes<H extends Hash>(createHash: CreateHash<H>) {
    const hashes: H[] = [];
    function add(name: string): H {
        const hash = createHash(name);
        hashes.push(hash);
        return hash;
    }
    return { hashes, add };
}
