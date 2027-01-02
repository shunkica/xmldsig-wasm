import { digestName, findAlgorithm, hashSize, isHmac, rejectSha1 } from "./algorithms.ts";
import type { SignatureMethod } from "./algorithms.ts";
import { Budget, ITEM_SIZE, WORK_STEP } from "./budget.ts";
import { equalBytes } from "./bytes.ts";
import { ancestorsOf, pathOf } from "./element-path.ts";
import type { ElementPath } from "./element-path.ts";
import { errorIn, notAllowed, XmlSignatureError } from "./errors.ts";
import { DEFAULT_LIMITS } from "./limits.ts";
import type { Limits } from "./limits.ts";
import { getAttribute, parse, qualifiedName, readSource } from "./parse.ts";
import type { ElementNode, EventFilter, XmlSource } from "./parse.ts";
import { collectHashes, ReferenceVisitor } from "./references.ts";
import type { CreateHash, Hash } from "./references.ts";
import { describe, ElementFinder, filterFor, idsOf, idsOfFragment, idsOfXPointer, isExternal, withIdHint } from "./select.ts";
import type { ElementSelector, IdAttribute, ReferenceTarget } from "./select.ts";
import {
    base64Content,
    canonicalizeSignedInfo,
    certificateSources,
    limitedSources,
    checkSequence,
    childrenNamed,
    getAlgorithm,
    getInclusiveNamespaces,
    isNamed,
    onlyChild,
    optionalChild,
    parseSignedInfo,
    RemainderCheck,
    SignatureFinder,
    textContent
} from "./signature.ts";
import type { Fragment, SignatureSelector } from "./signature.ts";
import type { StreamSource } from "./stream.ts";
import { OctetPipeline, parseOctetTransforms, parseTransforms, TransformPipeline } from "./transforms.ts";
import type { Transform, XPathExpression } from "./transforms.ts";
import { NAMESPACES, SIGNATURE, TRANSFORM } from "./uris.ts";
import type { DigestUri, XPathTransformUri } from "./uris.ts";
import { PIECE_SIZE } from "./xml-parser.ts";
import { isOmitted, namespacesOf } from "./xpath.ts";
import type { MergedOmissions, Namespaces } from "./xpath.ts";

export interface VerificationSettings {
    /**
     * Attributes that hold the IDs of elements. Needed if a signature refers to an element by its ID, and to choose one by that. The `Id` of
     * XMLDSig elements that have one by its schema always counts, but not that of other standards in the signature, such as XAdES.
     */
    idAttributes?: readonly IdAttribute[];
    /** Accept SHA-1 in signatures and digests. */
    allowSha1?: boolean;
    /**
     * Accept certificates that a trusted CA signed with SHA-1. A greater risk than `allowSha1`: with a collision, an attacker can get a
     * certificate with any name.
     */
    allowSha1Certificates?: boolean;
    /** Accept signatures by RSA keys of 1024 to 2047 bits, also those of a trusted CA. */
    allowRsa1024?: boolean;
    /**
     * Accept documents with a DTD. Entities are replaced and default attributes added. An external subset, external entities and
     * parameter entities are always rejected.
     */
    allowDtd?: boolean;
    /**
     * Accept XPath transforms that leave out other elements than the signature. **What is left out isn't protected**: check `omitted` in
     * the result, or give `requireSigned` what it `mayOmit`. See the README for the supported expressions.
     */
    allowXPath?: boolean;
    /** What is rejected as too much. Lower it as you like, but we don't recommend raising it. */
    limits?: Limits;
}

/** Options for one document. */
export interface VerificationOptions {
    /** Default: the only signature. It is an error if there are several. */
    signature?: SignatureSelector;
    /**
     * What a Reference with an empty URI or without one stands for, if the format says so: one for each of these. An empty URI doesn't stand
     * for the whole document then. A Reference without a URI is only accepted if it is here. **All of these have to be in the signature.**
     */
    references?: readonly ReferenceTarget[];
    /**
     * The content of what the signature covers outside of the document, such as the files of an ASiC container, by the exact URI in the
     * Reference. Nothing is ever looked up or loaded. **All of it has to be signed**: anything here that the signature doesn't cover is an error.
     *
     * Go on with what `getSignedContent` returns, not with what you gave: if the Reference has transforms, those can differ.
     */
    externalContent?: ReadonlyMap<string, Uint8Array>;
}

/** @param Content what `getSignedContent` returns, which depends on the function that verified the document */
export interface VerifiedReference<Content = unknown> {
    /**
     * The URI of the Reference: "" or "#xpointer(/)" for the whole document, "#" and an ID or "#xpointer(id('…'))" for an element, and
     * anything else for what is in `externalContent`. Undefined if there is none. For that and "", the option `references` can say something
     * else: the `path` shows what was signed.
     */
    uri: string | undefined;
    type: string | undefined;
    digestAlgorithm: DigestUri;
    /**
     * The names from the document element down to the signed element. For the whole document, that is the document element. The signature only
     * protects the last name: anyone can move the element. Empty with the base64 transform, which signs the decoded text of an element, but
     * not its name, and for `externalContent`.
     */
    path: ElementPath;
    /** With `allowXPath`, the paths of the elements in it that an XPath transform left out, other than the signature itself. */
    omitted: ElementPath[];
    /**
     * Read exactly what was signed: canonical XML in UTF-8, without an enveloped signature. With the base64 transform, the decoded bytes. For
     * `externalContent` without transforms, that as it is.
     *
     * An element of the document only has its comments if the `uri` is an XPointer and the canonicalization keeps them. `externalContent` and
     * XML in base64 can also have some.
     *
     * This reads the document again, and fails if it has changed since it was verified. A stream only fails at the end, so don't use
     * its content before that. Unless the document is a stream, the result keeps it in memory. It always keeps `externalContent`.
     */
    getSignedContent(): Content;
}

export type ReferenceDetails = Omit<VerifiedReference, "getSignedContent">;

/** Adds the method as not enumerable, so that results can be compared, serialized and sent to other threads. */
export function withContent<Content>(details: ReferenceDetails, getSignedContent: () => Content): VerifiedReference<Content> {
    return Object.defineProperty(details, "getSignedContent", { value: getSignedContent }) as VerifiedReference<Content>;
}

/** The signed digest of each reference, by which a WorkerPool recognizes it when it reads the document again. */
export const signedDigests = new WeakMap<ReferenceDetails, Uint8Array>();

type Options = VerificationSettings & VerificationOptions;

/** Checks the digests of the references, in the order of the `hashes`. */
export type DigestCheck = (digests: Uint8Array[]) => ReferenceDetails[];

type Consumer = (chunk: Uint8Array) => void;

/** Another pass, for the content of one reference. */
export interface ContentPass<H> {
    readonly hash: H;
    /** Compares the digest with the one that was signed. Call after the pass. */
    readonly check: (digest: Uint8Array) => void;
    /** For a stream, which is only read while this is iterated, and pauses after each piece. */
    readonly pieces?: AsyncGenerator<undefined>;
}

/** The first pass, and what requires a crypto implementation. */
interface PreparedVerification<H> {
    /** Finds the BinarySecurityToken that KeyInfo may refer to. */
    readonly finder: SignatureFinder;
    readonly keyInfo: Fragment | undefined;
    readonly method: SignatureMethod;
    /** The canonical SignedInfo. Authenticate it with `signature` before the other passes. */
    readonly data: Uint8Array<ArrayBuffer>;
    readonly signature: Uint8Array<ArrayBuffer>;
    readonly hashes: H[];
    /** The digest that was signed for a reference, or undefined if there is no such reference. */
    readonly signedDigest: (index: number) => Uint8Array | undefined;
}

export interface DocumentVerification<H> extends PreparedVerification<H> {
    /** The second pass. Call after key selection. */
    readonly hashReferences: () => DigestCheck;
    /** @param consume receives the content; a chunk is only valid during the call */
    readonly readContent: (index: number, consume?: Consumer) => ContentPass<H>;
}

export interface StreamVerification<H> extends PreparedVerification<H> {
    readonly hashReferences: () => Promise<DigestCheck>;
    readonly readContent: (index: number, consume?: Consumer) => Required<ContentPass<H>>;
}

export function prepareVerification<H extends Hash>(xml: string | Uint8Array, options: Options, createHash: CreateHash<H>): DocumentVerification<H> {
    const source = readSource(xml, options);
    const finder = new SignatureFinder(options.signature ?? "only");
    parse(source, finder);
    const { createVerifier, createContentVerifier, ...signed } = readSignature(finder, options, createHash);
    return {
        ...signed,
        hashReferences() {
            const verifier = createVerifier();
            parse(source, verifier);
            return verifier.finish();
        },
        readContent(index, consume) {
            const { verifier, ...pass } = createContentVerifier(index, consume);
            parse(source, verifier);
            verifier.finish();
            return pass;
        }
    };
}

export async function prepareStreamVerification<H extends Hash>(
    source: StreamSource,
    options: Options,
    createHash: CreateHash<H>
): Promise<StreamVerification<H>> {
    const finder = new SignatureFinder(options.signature ?? "only");
    await source.parse(finder);
    const { createVerifier, createContentVerifier, ...signed } = readSignature(finder, options, createHash);
    return {
        ...signed,
        async hashReferences() {
            const verifier = createVerifier();
            await source.parse(verifier);
            return verifier.finish();
        },
        readContent(index, consume) {
            const { verifier, ...pass } = createContentVerifier(index, consume);
            async function* read(): AsyncGenerator<undefined> {
                yield* source.parseInPieces(verifier);
                yield* verifier.external;
                verifier.finish();
            }
            return { ...pass, pieces: read() };
        }
    };
}

/**
 * The octets to sign for a new signature. Fails if verifying couldn't read it.
 *
 * @param source has it with any SignatureValue, and with the KeyInfo if that may have too many certificates
 * @param parent of the signature in the document
 * @param references as for verifying it
 */
export function readSignedData(source: XmlSource, parent: ElementNode, references: readonly ReferenceTarget[]): Uint8Array<ArrayBuffer> {
    const finder = new SignatureFinder({ index: 0 });
    parse(source, finder);
    // no reference is digested, so nothing calls update()
    /* node:coverage ignore next */
    const createHash = () => ({ update() {} });
    const { data, keyInfo } = readSignature(finder, { allowSha1: true, references }, createHash, parent);
    if (keyInfo) {
        limitedSources(keyInfo, finder.budget.limits);
    }
    return data;
}

/** @param parent of the signature, if that isn't in the document that was parsed */
function readSignature<H extends Hash>(finder: SignatureFinder, options: Options, createHash: CreateHash<H>, parent?: ElementNode) {
    const { element: found, signedInfo, signedInfoXml, signatureValue, keyInfo } = finder.find();
    const element = parent ? { ...found, parent } : found;
    // the functions below must not refer to the finder: a result keeps them
    const { remainder, budget } = finder;
    const { limits } = budget;
    const { hashes, add } = collectHashes(createHash);
    const createVerifier = (covered: readonly SignedReference[]) => new ReferenceVerifier(covered, element, options, new RemainderCheck(remainder));
    const method = onlyChild(signedInfo, "CanonicalizationMethod");
    const data = canonicalizeSignedInfo(
        { content: signedInfoXml, allowDtd: false, limits: { ...limits, maxSize: Infinity } },
        getAlgorithm(method),
        getInclusiveNamespaces(method, budget),
        element
    );
    budget.spend(signerCount(keyInfo, limits) * (data.length + signatureValue.text.bytes.length));
    const { signatureMethod, elements } = readSignedInfo(parseSignedInfo(data, budget), options, limits);
    const references = createReferences(elements, element, budget, options, add);
    for (const uri of options.externalContent?.keys() ?? []) {
        if (!references.some(reference => reference.uri === uri)) {
            throw new XmlSignatureError(`The signature doesn't cover "${uri}", which is in externalContent`, { code: "NOT_SIGNED" });
        }
    }
    for (const { uri } of options.references ?? []) {
        if (!references.some(reference => (reference.uri ?? null) === uri)) {
            const missing = uri === null ? "without a URI" : "with an empty URI";
            throw new XmlSignatureError(`The signature has no Reference ${missing}, which is in the option references`, { code: "NOT_SIGNED" });
        }
    }
    if (!parent) {
        // not needed any more, and a result keeps the elements in memory
        [element, ...ancestorsOf(element)].forEach(({ attributes }) => attributes.splice(0));
    }
    return {
        finder,
        keyInfo,
        method: { ...signatureMethod, allowRsa1024: options.allowRsa1024 },
        data,
        signature: base64Content(signatureValue),
        hashes,
        signedDigest: (index: number) => references.at(index)?.expected,
        createVerifier: () => createVerifier(references),
        createContentVerifier(index: number, consume?: Consumer) {
            const { hashes, add } = collectHashes(createHash);
            // reading the reference was counted before, in the budget of the document
            const [reference] = createReferences([elements[index]], element, new Budget({ ...limits, budget: false }), options, add, consume);
            const check = (digest: Uint8Array) => void reference.result(digest);
            return { verifier: createVerifier([reference]), hash: hashes[0], check };
        }
    };
}

/**
 * With how many keys the signature may be verified, which hashes SignedInfo, and in browsers copies the signature value: with that of each
 * certificate in KeyInfo. Up to the default limit, the number there doesn't matter. Trusted certificates that KeyInfo only identifies are counted
 * when they are found.
 */
function signerCount(keyInfo: Fragment | undefined, { maxCertificates }: Required<Limits>): number {
    if (maxCertificates <= DEFAULT_LIMITS.maxCertificates) {
        return maxCertificates;
    }
    const count = keyInfo ? certificateSources(keyInfo).embedded.length : 0;
    return Math.min(maxCertificates, Math.max(DEFAULT_LIMITS.maxCertificates, count));
}

function createReferences(
    elements: readonly Fragment[],
    signature: ElementNode,
    budget: Budget,
    options: Options,
    createHash: CreateHash,
    consume?: Consumer
): SignedReference[] {
    return elements.map(element => {
        const uri = getAttribute(element.element, "URI");
        return uri !== undefined && isExternal(uri)
            ? new ExternalReference(element, budget, options, createHash, consume)
            : new ReferenceToVerify(element, signature, budget, options, createHash, consume);
    });
}

function readSignedInfo(
    signedInfo: Fragment,
    { allowSha1 }: Options,
    { maxReferences }: Required<Limits>
): { signatureMethod: SignatureMethod; elements: Fragment[] } {
    const signatureMethod = readSignatureMethod(onlyChild(signedInfo, "SignatureMethod"));
    const elements = childrenNamed(signedInfo, "Reference");
    if (elements.length === 0) {
        throw new XmlSignatureError("SignedInfo has no Reference");
    }
    if (elements.length > maxReferences) {
        throw new XmlSignatureError(`SignedInfo has more than ${maxReferences} references`);
    }
    checkSequence(signedInfo, ["CanonicalizationMethod", "SignatureMethod", "Reference"]);
    if (elements.filter(({ element }) => getAttribute(element, "URI") === undefined).length > 1) {
        throw new XmlSignatureError("SignedInfo has more than one Reference without a URI");
    }
    if (!allowSha1) {
        rejectSha1(signatureMethod.algorithm);
    }
    return { signatureMethod, elements };
}

function readSignatureMethod(method: Fragment): SignatureMethod {
    const algorithm = getAlgorithm(method);
    if (algorithm === RSA_PSS) {
        return { algorithm: readPssAlgorithm(method) };
    }
    const outputLength = optionalChild(method, "HMACOutputLength");
    checkSequence(method, isHmac(algorithm) ? ["HMACOutputLength"] : []);
    return { algorithm, hmacOutputLength: outputLength && readInteger(textContent(outputLength).trim()) };
}

const RSA_PSS = `${NAMESPACES.dsigMore2007}rsa-pss`;
const MGF1 = `${NAMESPACES.dsigMore2007}MGF1`;

/**
 * The algorithm without parameters that is the same as RSA-PSS with parameters
 * (https://www.rfc-editor.org/rfc/rfc9231#section-2.3.9). Throws if there is none.
 */
function readPssAlgorithm(method: Fragment): string {
    const own = NAMESPACES.dsigMore2007;
    checkSequence(method, [["RSAPSSParams", own]]);
    const parameters = optionalChild(method, "RSAPSSParams", own);
    if (!parameters) {
        return SIGNATURE.RSA_PSS_SHA256;
    }
    const hashOf = (parent: Fragment): string | undefined => {
        const digestMethod = optionalChild(parent, "DigestMethod");
        if (!digestMethod) {
            return undefined;
        }
        checkSequence(digestMethod, []);
        return digestName(getAlgorithm(digestMethod));
    };
    const numberOf = (name: string): number | undefined => {
        const element = optionalChild(parameters, name, own);
        return element && readInteger(textContent(element).trim());
    };
    const hash = hashOf(parameters) ?? "SHA-256";
    const mask = optionalChild(parameters, "MaskGenerationFunction", own);
    if (mask) {
        checkSequence(mask, ["DigestMethod"]);
    }
    const algorithm = findAlgorithm("rsa", hash, true);
    if (
        !algorithm ||
        (mask && ((getAttribute(mask.element, "Algorithm") ?? MGF1) !== MGF1 || (hashOf(mask) ?? hash) !== hash)) ||
        (numberOf("SaltLength") ?? hashSize(algorithm)) !== hashSize(algorithm) ||
        (numberOf("TrailerField") ?? 1) !== 1
    ) {
        throw new XmlSignatureError("Unsupported parameters of RSA-PSS: it needs SHA-2, also for MGF1, and a salt as long as the hash");
    }
    // some signers write them in another order, but only those that aren't supported
    checkSequence(parameters, ["DigestMethod", ["MaskGenerationFunction", own], ["SaltLength", own], ["TrailerField", own]]);
    return algorithm;
}

/** NaN for anything but decimal digits, such as "0x80". */
function readInteger(text: string): number {
    return /^[+-]?[0-9]+$/.test(text) ? Number(text) : NaN;
}

/** A Reference, with the digest that was signed. */
abstract class SignedReference {
    readonly uri: string | undefined;
    /** The DigestValue. */
    readonly expected: Uint8Array;
    private readonly type: string | undefined;
    private readonly digestAlgorithm: DigestUri;
    /** Takes what is signed. */
    protected readonly digest: Consumer;

    constructor(reference: Fragment, { allowSha1 }: Options, createHash: CreateHash, consume?: Consumer) {
        this.uri = getAttribute(reference.element, "URI");
        this.type = getAttribute(reference.element, "Type");
        const digestMethod = onlyChild(reference, "DigestMethod");
        const digestAlgorithm = getAlgorithm(digestMethod);
        if (!allowSha1) {
            rejectSha1(digestAlgorithm);
        }
        const hash = createHash(digestName(digestAlgorithm));
        // the line before throws for any other
        this.digestAlgorithm = digestAlgorithm as DigestUri;
        // digest algorithms have no parameters
        checkSequence(digestMethod, []);
        this.expected = base64Content(onlyChild(reference, "DigestValue"));
        checkSequence(reference, ["Transforms", "DigestMethod", "DigestValue"]);
        this.digest = chunk => {
            hash.update(chunk);
            consume?.(chunk);
        };
    }

    protected get description(): string {
        return this.uri === undefined ? "without a URI" : `"${this.uri}"`;
    }

    /** What was found in the document. */
    protected abstract get found(): Pick<ReferenceDetails, "path" | "omitted">;

    /** The end of the error for another digest. */
    protected mismatchHint(): string {
        return "";
    }

    result(digest: Uint8Array): ReferenceDetails {
        if (!equalBytes(digest, this.expected)) {
            throw new XmlSignatureError(`The content of the reference ${this.description} was changed after it was signed${this.mismatchHint()}`, {
                code: "DIGEST_MISMATCH"
            });
        }
        const { uri, type, digestAlgorithm, found } = this;
        const details = { uri, type, digestAlgorithm, ...found };
        signedDigests.set(details, this.expected);
        return details;
    }
}

/** The work of decoding a byte of base64, like for text in the document. */
const BASE64_WORK = 8;

/** To something outside of the document, which the caller has given. */
class ExternalReference extends SignedReference {
    readonly content: Uint8Array;
    protected readonly found = { path: [], omitted: [] };
    private readonly pipeline: OctetPipeline;
    private readonly workPerByte: number;
    private budget!: Budget;

    constructor(reference: Fragment, budget: Budget, options: Options, createHash: CreateHash, consume?: Consumer) {
        super(reference, options, createHash, consume);
        const content = options.externalContent?.get(this.uri!);
        if (!content) {
            throw notAllowed(`The reference ${this.description} is to something outside of the document, which has to be given in externalContent`);
        }
        this.content = content;
        const steps = parseOctetTransforms(readTransforms(optionalChild(reference, "Transforms"), budget, new Set()));
        this.workPerByte = steps[0]?.algorithm === TRANSFORM.BASE64 ? BASE64_WORK : 1;
        this.pipeline = new OctetPipeline(steps, this.digest, options.allowDtd ?? false, () => this.budget);
    }

    /** Pauses after each piece, because canonicalization can make a piece hundreds of times larger. */
    *digestContent(budget: Budget): Generator<undefined> {
        this.budget = budget;
        try {
            budget.spend(this.content.length * this.workPerByte);
            for (let start = 0; start < this.content.length; start += PIECE_SIZE) {
                this.pipeline.write(this.content.subarray(start, start + PIECE_SIZE));
                yield;
            }
            this.pipeline.finish();
        } catch (error) {
            throw errorIn(`${this.description}, outside of the document`, error);
        }
    }
}

class ReferenceToVerify extends SignedReference {
    /** Whether it is to the whole document. */
    readonly isDocument: boolean;
    /** The element has one of these IDs. Empty if it isn't found by the URI. */
    readonly ids: readonly string[];
    /** Undefined unless the caller says what the element is. */
    readonly selector: ElementSelector | undefined;
    readonly hasComments: boolean;
    /** Whether it has the enveloped-signature transform. */
    readonly enveloped: boolean;
    readonly pipeline: TransformPipeline;
    apexIndex: number | undefined;
    omitted: ElementNode | undefined;
    readonly omissions: MergedOmissions;
    readonly early: MergedOmissions;
    /** Indexes of the elements that the XPath transforms find with here(). */
    private readonly aroundSignature: readonly number[];
    private readonly signatureIndex: number;
    private readonly allowXPath: boolean;
    /** Empty if the name of the element isn't signed. */
    private path: ElementPath = [];
    private readonly isBase64: boolean;
    private readonly omittedPaths: ElementPath[] = [];
    /** Prefixes that aren't declared in what is signed, and were taken for that of XML signatures. */
    private readonly assumedPrefixes = new Set<string>();

    constructor(reference: Fragment, signature: ElementNode, budget: Budget, options: Options, createHash: CreateHash, consume?: Consumer) {
        super(reference, options, createHash, consume);
        const { allowDtd, allowXPath = false } = options;
        const target = options.references?.find(({ uri }) => uri === (this.uri ?? null))?.target;
        if (this.uri === undefined && !target) {
            throw notAllowed("A Reference without a URI is not accepted, unless the option references says what it stands for");
        }
        const { ids, isDocument, hasComments } = target ? { ids: [], isDocument: target === "document", hasComments: false } : readUri(this.uri!);
        this.ids = ids;
        this.isDocument = isDocument;
        this.hasComments = hasComments;
        this.selector = target === "document" ? undefined : target;

        const transforms = readTransforms(optionalChild(reference, "Transforms"), budget, this.assumedPrefixes);
        // prefixes and here() are each looked up in the elements around the signature
        const length = transforms.reduce((sum, { expressions = [] }) => expressions.reduce((sum, { expression }) => sum + expression.length, sum), 0);
        budget.spend(length * (1 + ancestorsOf(signature).length) * WORK_STEP);
        // the shortest test has four characters, such as "//a|"
        budget.keep((length / 4) * ITEM_SIZE);
        const { enveloped, omissions, early, steps } = parseTransforms(transforms);
        this.enveloped = enveloped;
        this.isBase64 = steps.some(({ algorithm }) => algorithm === TRANSFORM.BASE64);
        this.omissions = omissions;
        this.early = early;
        this.aroundSignature = omissions.aroundSignature.map(test => {
            const around = ancestorsOf(signature).find(element => isOmitted(element, [test]));
            if (!around) {
                throw new XmlSignatureError(`The XPath transform needs the signature to be in an element ${test.localNames[0]}`);
            }
            return around.index;
        });
        this.signatureIndex = signature.index;
        this.allowXPath = allowXPath;
        this.pipeline = new TransformPipeline(steps, this.digest, allowDtd);
    }

    begin(apex: ElementNode): void {
        if (this.apexIndex !== undefined) {
            throw new XmlSignatureError(
                this.selector
                    ? `What the reference ${this.description} stands for is ambiguous, there is more than one: ${describe(this.selector)}`
                    : `The document contains more than one element with the signed ID "${this.ids.join('" or "')}"`
            );
        }
        this.apexIndex = apex.index;
        this.setPath(apex);
    }

    /** @param apex the signed element, or the document element for the whole document */
    setPath(apex: ElementNode): void {
        this.path = this.isBase64 ? [] : pathOf(apex);
    }

    leavesOut(element: ElementNode, { anywhere, aroundSignature }: MergedOmissions): boolean {
        // a stream may give another document in the second pass
        return isOmitted(element, anywhere) || (this.aroundSignature.includes(element.index) && isOmitted(element, aroundSignature));
    }

    leavesOutAll(): XmlSignatureError {
        return new XmlSignatureError(`A transform leaves out all of what the reference ${this.description} is to`);
    }

    /** Call for each element that is left out, unless it is in one that is. */
    addOmitted(element: ElementNode): void {
        // also if it is the signature, which then covers nothing
        if (element.parent === null) {
            throw this.leavesOutAll();
        }
        if (element.index === this.signatureIndex) {
            return;
        }
        if (!this.allowXPath) {
            throw notAllowed(`An XPath transform leaves out an element ${qualifiedName(element)}, which is not accepted unless allowXPath is set`);
        }
        this.omittedPaths.push(pathOf(element));
    }

    finish(idAttributes: readonly IdAttribute[]): void {
        if (!this.isDocument && this.apexIndex === undefined) {
            const { selector } = this;
            const message = selector
                ? `The document doesn't contain what the reference ${this.description} stands for: ${describe(selector)}`
                : `The document doesn't contain the signed element "${this.uri}"`;
            throw new XmlSignatureError(withIdHint(message, idAttributes, selector));
        }
        this.pipeline.finish();
    }

    protected get found(): Pick<ReferenceDetails, "path" | "omitted"> {
        return { path: this.path, omitted: this.omittedPaths };
    }

    protected override mismatchHint(): string {
        const [prefix] = this.assumedPrefixes;
        return prefix ? `, or its XPath has another namespace for the prefix "${prefix}", whose declaration isn't signed` : "";
    }
}

function readTransforms(transforms: Fragment | undefined, budget: Budget, assumedPrefixes: Set<string>): Transform[] {
    if (!transforms) {
        return [];
    }
    checkSequence(transforms, ["Transform"]);
    // an empty Transforms is accepted, although the schema requires a Transform
    const elements = childrenNamed(transforms, "Transform");
    const { maxTransforms } = budget.limits;
    if (elements.length > maxTransforms) {
        throw new XmlSignatureError(`A Reference has more than ${maxTransforms} transforms`);
    }
    return elements.map(transform => {
        const algorithm = getAlgorithm(transform);
        return algorithm === TRANSFORM.XPATH || algorithm === TRANSFORM.XPATH_FILTER
            ? { algorithm, expressions: readExpressions(transform, algorithm, assumedPrefixes) }
            : { algorithm, inclusiveNamespaces: getInclusiveNamespaces(transform, budget) };
    });
}

/** The parameters of an XPath transform. */
function readExpressions(transform: Fragment, algorithm: XPathTransformUri, assumedPrefixes: Set<string>): XPathExpression[] {
    const namespaceUri = algorithm === TRANSFORM.XPATH ? NAMESPACES.ds : NAMESPACES.xpathFilter;
    const elements = transform.children;
    if (elements.length === 0 || !elements.every(({ element }) => isNamed(element, "XPath", namespaceUri))) {
        throw new XmlSignatureError("An XPath transform has to have an XPath element, and nothing else");
    }
    if (algorithm === TRANSFORM.XPATH) {
        onlyChild(transform, "XPath");
    }
    return elements.map(xpath => {
        const filter = getAttribute(xpath.element, "Filter");
        if (algorithm === TRANSFORM.XPATH_FILTER && filter !== "subtract") {
            throw new XmlSignatureError(`Unsupported XPath filter: ${filter}`);
        }
        return { expression: textContent(xpath), namespaces: signedNamespaces(xpath.element, assumedPrefixes) };
    });
}

/**
 * The namespaces for an expression. A prefix has to be declared in the canonical SignedInfo, because anyone could change a declaration that
 * isn't signed. The exception is an element `Signature`, for which some signers leave the declaration out: its prefix then always stands for
 * the namespace of XML signatures, whatever the document says.
 */
function signedNamespaces(xpath: ElementNode, assumedPrefixes: Set<string>): Namespaces {
    const signed = namespacesOf(xpath);
    return {
        get(prefix, element) {
            const uri = signed.get(prefix);
            if (uri !== undefined || element !== "Signature") {
                return uri;
            }
            assumedPrefixes.add(prefix);
            return NAMESPACES.ds;
        }
    };
}

/** What a URI in the document refers to. Comments are only signed with an XPointer (https://www.w3.org/TR/xmldsig-core1/#sec-Same-Document). */
function readUri(uri: string): Pick<ReferenceToVerify, "ids" | "isDocument" | "hasComments"> {
    if (uri === "" || uri === "#xpointer(/)") {
        return { ids: [], isDocument: true, hasComments: uri !== "" };
    }
    const [, pointer] = /^#xpointer\((.*)\)$/s.exec(uri) ?? [];
    const ids = pointer !== undefined ? idsOfXPointer(pointer) : uri.startsWith("#") ? idsOfFragment(uri.slice(1)) : undefined;
    if (!ids) {
        throw new XmlSignatureError(`Unsupported Reference URI: ${uri}`);
    }
    return { ids, isDocument: false, hasComments: pointer !== undefined };
}

class ReferenceVerifier extends ReferenceVisitor<ReferenceToVerify> {
    readonly filter: EventFilter;
    /** Digests what is outside of the document, in pieces. Only start it after the last event; `finish` does what is left. */
    readonly external: Generator<undefined>;
    /** Also those to something outside of the document. */
    private readonly all: readonly SignedReference[];
    private readonly signatureIndex: number;
    private readonly idAttributes: readonly IdAttribute[];
    private readonly remainder: RemainderCheck;
    private readonly byId = new Map<string, ReferenceToVerify[]>();
    /**
     * Those for which the caller says what they stand for. All with the same URI stand for the same element, which is only looked for once: a
     * signature can have many, and looking for each of them at every element isn't counted as work.
     */
    private readonly bySelector: readonly { readonly finder: ElementFinder; readonly same: readonly ReferenceToVerify[] }[];
    private readonly toDocument: readonly ReferenceToVerify[];

    constructor(all: readonly SignedReference[], signature: ElementNode, options: Options, remainder: RemainderCheck) {
        const references = all.filter(reference => reference instanceof ReferenceToVerify);
        const toDocument = references.filter(({ isDocument }) => isDocument);
        super(references, toDocument);
        this.toDocument = toDocument;
        this.all = all;
        // reading the content of one reference may take as much as verifying all of them
        const size = [...(options.externalContent?.values() ?? [])].reduce((size, { length }) => size + length, 0);
        this.external = this.digestExternal(
            all.filter(reference => reference instanceof ExternalReference),
            size
        );
        this.idAttributes = options.idAttributes ?? [];
        this.bySelector = (options.references ?? []).flatMap(({ uri, target }) => {
            const same = references.filter(reference => (reference.uri ?? null) === uri);
            return target === "document" || same.length === 0 ? [] : [{ finder: new ElementFinder(target, this.idAttributes), same }];
        });
        this.filter = filterFor(
            [...RemainderCheck.ELEMENTS, ...this.bySelector.flatMap(({ finder }) => finder.names)],
            this.idAttributes,
            references.map(({ omissions }) => omissions)
        );
        this.signatureIndex = signature.index;
        this.remainder = remainder;
        for (const reference of references) {
            for (const id of reference.ids) {
                const same = this.byId.get(id);
                if (same) {
                    same.push(reference);
                } else {
                    this.byId.set(id, [reference]);
                }
            }
        }
    }

    startElement(element: ElementNode): void {
        this.remainder.startElement(element);
        if (element.parent === null) {
            this.toDocument.forEach(reference => reference.setPath(element));
        }
        if (element.index === this.signatureIndex) {
            // a stream may give another document in the second pass
            if (!isNamed(element, "Signature")) {
                throw new XmlSignatureError("The document changed while it was being verified");
            }
        }
        for (const reference of this.receiving) {
            const isEnveloped = reference.enveloped && element.index === this.signatureIndex;
            if (!reference.omitted && (isEnveloped || this.isLeftOut(reference, element))) {
                this.omit(reference, element);
                reference.addOmitted(element);
            }
        }
        const targets = new Set([
            ...this.bySelector.flatMap(({ finder, same }) => (finder.isAt(element) ? same : [])),
            ...idsOf(element, this.idAttributes).flatMap(id => this.byId.get(id) ?? [])
        ]);
        for (const reference of targets) {
            reference.begin(element);
            if (reference.enveloped && this.isLostInSignature(reference, element)) {
                throw reference.leavesOutAll();
            }
            this.receive(reference, element);
        }
    }

    /**
     * Whether an element is in the signature, of which enveloped-signature leaves nothing. That includes its own KeyInfo and Objects by the
     * standard. But some signers use the transform for those, with the digest of the whole element, so that is accepted, though not with an
     * XPath that does the same. Any other element was probably moved there, to put a forged one in its place.
     */
    private isLostInSignature({ omissions }: ReferenceToVerify, element: ElementNode): boolean {
        const isOwnPart = !omissions.ownSignature && element.parent?.index === this.signatureIndex;
        return !isOwnPart && [element, ...ancestorsOf(element)].some(({ index }) => index === this.signatureIndex);
    }

    private *digestExternal(references: readonly ExternalReference[], size: number): Generator<undefined> {
        this.budget.addDocument(size);
        for (const reference of references) {
            yield* reference.digestContent(this.budget);
        }
    }

    /** Call after the last event. */
    finish(): DigestCheck {
        this.remainder.check();
        for (const reference of this.references) {
            reference.finish(this.idAttributes);
        }
        while (!this.external.next().done) {
            // the caller takes the output, or doesn't have to
        }
        return digests => this.all.map((reference, i) => reference.result(digests[i]));
    }
}
