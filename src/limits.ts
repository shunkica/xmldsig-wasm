/**
 * What is rejected as too much, by all functions alike. One that a function has no use for is ignored. `Infinity` accepts any.
 *
 * Lower them as you like, such as `maxSize`. We don't recommend raising any of them above its default, or switching off the budget, except in
 * tests: they protect against documents that are made to take too much time or memory.
 */
export interface Limits {
    /** Size of the document in bytes, as UTF-8 and without `externalContent`. Default: 1,000,000,000. */
    maxSize?: number;
    /** References of a signature. Default: 100. */
    maxReferences?: number;
    /** Transforms of a reference. Default: 100. */
    maxTransforms?: number;
    /** Certificates in a KeyInfo, or entries of one kind that identify some, such as X509SKI. Default: 20. */
    maxCertificates?: number;
    /** Reject a document that would take far more work than others of its size, or too much memory. Default: true. */
    budget?: boolean;
}

export const DEFAULT_LIMITS: Required<Limits> = {
    maxSize: 1_000_000_000,
    maxReferences: 100,
    maxTransforms: 100,
    // each is tried before anything about the document can be trusted
    maxCertificates: 20,
    budget: true
};

export const allLimits = (limits: Limits | undefined): Required<Limits> => ({ ...DEFAULT_LIMITS, ...limits });
