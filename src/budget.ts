import { XmlSignatureError } from "./errors.ts";
import { allLimits } from "./limits.ts";
import type { Limits } from "./limits.ts";

/**
 * The work that a document may take: `MAX_WORK`, and `MAX_WORK_PER_BYTE` for each byte of it. One unit is what a byte of canonical XML takes,
 * 1 to 4 ns. Real documents of more than a few KB need 1 to 8 for each byte, or 25 with thousands of attributes on an element or XML in base64.
 */
const MAX_WORK = 100_000_000;
const MAX_WORK_PER_BYTE = 50;

/**
 * The memory that may be kept of a document of any size, in approximate bytes: signatures, security tokens, paths, and the elements that are
 * open. Real documents need a few MB. The memory of libxml2 has its own limit, in wasm/build.sh.
 */
const MAX_MEMORY = 100 * 1024 * 1024;

/** Work of a small step, such as comparing two names, and of parsing a byte again. */
export const WORK_STEP = 10;
export const PARSING = 20;

/** Approximate size of an attribute, a namespace, a name in a path or list, or an XPath test, without the characters. An element is like two. */
export const ITEM_SIZE = 250;

/** Counts what a document costs, and throws once that is too much. */
export class Budget {
    /** With the default of each one that isn't set. */
    readonly limits: Required<Limits>;
    private work: number;
    private memory: number;

    constructor(limits: Limits | undefined) {
        this.limits = allLimits(limits);
        this.work = this.limits.budget ? MAX_WORK : Infinity;
        this.memory = this.limits.budget ? MAX_MEMORY : Infinity;
    }

    /** Call for each piece of the document, before anything is spent on it. */
    addDocument(size: number): void {
        this.work += size * MAX_WORK_PER_BYTE;
    }

    /** Only needed for work that can take more than a document of the same size. */
    spend(work: number): void {
        this.work -= work;
        if (this.work < 0) {
            throw new XmlSignatureError("The document is too complex: it would take far more work than others of its size");
        }
    }

    /** Count memory that stays in use. @param size negative for what is released */
    keep(size: number): void {
        this.memory -= size;
        if (this.memory < 0) {
            throw new XmlSignatureError("The document is too complex: it would take too much memory");
        }
    }
}
