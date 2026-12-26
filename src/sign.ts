import { canonicalizationMethod, digestName, isCanonicalization, isExclusive } from "./algorithms.ts";
import { Context } from "./context.ts";
import { XmlSignatureError } from "./errors.ts";
import { writeKeyValue } from "./key-value.ts";
import { allLimits } from "./limits.ts";
import type { Limits } from "./limits.ts";
import { isNcName } from "./names.ts";
import { getAttribute, parse, readSource } from "./parse.ts";
import type { ElementNode, EventFilter, XmlAttribute, XmlVisitor } from "./parse.ts";
import { collectHashes, ReferenceVisitor } from "./references.ts";
import type { CreateHash, Hash } from "./references.ts";
import { checkAddedAttributes, DEFAULT_ID_ATTRIBUTES, describe, findId, hasId, idsOf, idsOfFragment, matches, namesOf } from "./select.ts";
import type { ElementSelector, IdAttribute } from "./select.ts";
import { escapeAttribute, escapeText, writeAttributes } from "./serialize.ts";
import { Insertions } from "./splice.ts";
import type { StreamSource } from "./stream.ts";
import { parseTransforms, TransformPipeline } from "./transforms.ts";
import type { XPathExpression } from "./transforms.ts";
import { CANONICALIZATION, DIGEST, NAMESPACES, TRANSFORM } from "./uris.ts";
import type { CanonicalizationUri, DigestUri, SIGNATURE, SignatureUri, TransformUri, XPathTransformUri } from "./uris.ts";
import { readSignedData } from "./verify.ts";
import type { XmlParser } from "./xml-parser.ts";
import { isOmitted, omissionFilter } from "./xpath.ts";
import type { MergedOmissions, Omissions } from "./xpath.ts";

export interface ReferenceOptions {
    /**
     * What to sign: the whole document (`URI=""`), or the only element that the selector matches (`URI="#id"`), in the document
     * or in `keyInfo` and `objects`. An element of the document without an ID gets one.
     */
    target: "document" | ElementSelector;
    /**
     * Default: exclusive C14N, for `"document"` and `"root"` after the enveloped-signature transform.
     *
     * Order: enveloped-signature and XPath transforms first, then canonicalizations and base64. Without any of the latter, C14N 1.0 applies.
     * If the target contains the signature, use the enveloped-signature transform, or an XPath transform that leaves out the signature.
     * After either of these, only a single canonicalization is allowed. A target in `keyInfo` or `objects` can't have either of them.
     */
    transforms?: readonly (TransformUri | XPathTransform)[];
    /** Default: SHA-256. */
    digestAlgorithm?: DigestUri;
    /** PrefixList for exclusive canonicalization. */
    inclusiveNamespaces?: readonly string[];
    /** `Id` attribute of the Reference. */
    id?: string;
    /** `Type` attribute of the Reference. */
    type?: string;
}

/**
 * Leaves out elements with all of their content. **What is left out isn't protected**, and verifiers need `allowXPath` to accept it. See
 * the README for the supported expressions.
 */
export interface XPathTransform {
    algorithm: XPathTransformUri;
    /** For the XPath transform, a condition for what to keep. For XPath Filter 2.0, the elements to subtract. */
    xpath: string;
    /** The namespaces of the prefixes in it. */
    namespaces?: Readonly<Record<string, string>>;
}

export interface ObjectOptions {
    /** The content as XML, inserted unescaped. */
    xml: string;
    /** `Id` attribute. To sign the Object, use it as the target `{ id }`. */
    id?: string;
    /** `MimeType` attribute. */
    mimeType?: string;
    /** `Encoding` attribute, a URI. The content has to be encoded already. */
    encoding?: string;
}

export interface SigningOptions<Certificate> {
    /**
     * Default: RSA-SHA256, HMAC-SHA256 or ECDSA with SHA-256 (SHA-384 for a key on P-384, SHA-512 on P-521). An RSASSA-PSS key uses
     * RSA-PSS with its own hash. In the browser, an RSA or HMAC `CryptoKey` uses its own hash.
     */
    signatureAlgorithm?: Exclude<SignatureUri, typeof SIGNATURE.DSA_SHA1>;
    /** How to canonicalize the SignedInfo element. For what is signed, use the `transforms` of each reference. */
    signedInfo?: {
        /** Default: exclusive C14N 1.0. */
        canonicalizationAlgorithm?: CanonicalizationUri;
        /** PrefixList for exclusive canonicalization. */
        inclusiveNamespaces?: readonly string[];
    };
    /** Prefix of the signature elements. Default: none. */
    prefix?: string;
    /** Content of the KeyInfo that is the same for all documents. */
    keyInfo?: {
        /** Certificates to put into X509Data. */
        certificates?: readonly Certificate[];
        /** Add the public key as a KeyValue. */
        keyValue?: boolean;
    };
    /** Attributes that hold element IDs. Default: `Id`, `ID` and `id`. The first one is added where an ID is missing. */
    idAttributes?: readonly IdAttribute[];
    /**
     * Accept documents with a DTD. Its entities and default attributes are signed as if they were written out. An external subset,
     * external entities and parameter entities are always rejected, and so is a DTD that changes the new signature.
     */
    allowDtd?: boolean;
    /** Only for tests: what is rejected as too much. */
    limits?: Limits;
}

/** Options for one signature. */
export interface SignatureOptions {
    /** What to sign. Default: the whole document. */
    references?: readonly ReferenceOptions[];
    /** Where to put the signature, relative to the first element that matches. Default: at the end of the document element. */
    location?: { element: ElementSelector; position: "append" | "prepend" | "before" | "after" };
    /** `Id` attribute of the Signature. */
    id?: string;
    /** `Id` attribute of the SignatureValue, for a XAdES countersignature or timestamp of it. */
    signatureValueId?: string;
    keyInfo?: {
        /** `Id` attribute of the KeyInfo. */
        id?: string;
        /** More content of the KeyInfo as XML, inserted unescaped after that of the `SignerOptions`. */
        xml?: string;
    };
    /** The Object elements, or just the content of each as XML, inserted unescaped. */
    objects?: readonly (string | ObjectOptions)[];
}

/** Stands in for the new signature, which has no attribute but its Id. */
const signatureElement = (id: string | undefined): ElementNode => ({
    localName: "Signature",
    prefix: null,
    namespaceUri: NAMESPACES.ds,
    declarations: [],
    attributes: id === undefined ? [] : [{ localName: "Id", prefix: null, namespaceUri: null, value: id }],
    parent: null,
    index: -1
});

/** Makes one signature, and holds the state for that. */
class Signing {
    private readonly builder: SignatureBuilder;
    private readonly options: SignatureOptions;
    readonly signatureValueId: string | undefined;
    readonly signatureElement: ElementNode;
    /** The KeyInfo and Object elements. */
    private readonly content: string;
    readonly references: readonly SignedReference[];
    readonly idAttributes: readonly IdAttribute[];
    /** By the IDs that they have or are looked for by. */
    private readonly byId = new Map<string, Set<SignedReference>>();
    /** The others, to elements that are found by name. */
    private readonly byName: readonly SignedReference[];
    /** The IDs of the elements before a target. For a stream, only those that a target with an ID may be confused with. */
    private readonly earlierIds = new Set<string>();
    private readonly keepsIds: boolean;
    /** Whether any earlier IDs weren't kept. */
    hasForgottenIds = false;

    /** @param isStream whether the document isn't in memory */
    constructor(builder: SignatureBuilder, options: SignatureOptions, hash: CreateHash, isStream: boolean) {
        const { references = [{ target: "document" }] } = options;
        if (references.length === 0) {
            throw new XmlSignatureError("At least one reference is required");
        }
        const { allowDtd, idAttributes, limits } = builder.options;
        const { maxReferences, maxTransforms } = limits;
        if (references.length > maxReferences) {
            throw new XmlSignatureError(`A signature can't have more than ${maxReferences} references`);
        }
        this.builder = builder;
        this.options = options;
        this.signatureValueId = options.signatureValueId;
        this.signatureElement = signatureElement(options.id);
        this.content = builder.content(options);
        this.references = references.map(reference => new SignedReference(reference, hash, allowDtd, maxTransforms));
        this.idAttributes = idAttributes ?? DEFAULT_ID_ATTRIBUTES;
        this.keepsIds = !isStream;
        this.byName = this.references.filter(({ options: { target } }) => target !== "document" && !(typeof target === "object" && "id" in target));
        for (const reference of this.references) {
            this.addIds(reference);
        }
    }

    /** Call when the IDs of a reference are known. */
    addIds(reference: SignedReference): void {
        const { target } = reference.options;
        for (const id of [...reference.ids, ...(typeof target === "object" && "id" in target ? [target.id] : [])]) {
            this.byId.set(id, (this.byId.get(id) ?? new Set()).add(reference));
        }
    }

    /** The references that use an ID of the element. */
    private withIdOf(element: ElementNode): SignedReference[] {
        return idsOf(element, this.idAttributes).flatMap(id => [...(this.byId.get(id) ?? [])]);
    }

    /** The references to the element. */
    targetsAt(element: ElementNode): SignedReference[] {
        return [...new Set([...this.byName, ...this.withIdOf(element)])].filter(reference => reference.isTarget(element, this.idAttributes));
    }

    /** Reject an element with the ID of another one that is signed. Before that one, keep the ID for `checkEarlierIds`. */
    checkId(element: ElementNode, isInDocument: boolean): void {
        for (const reference of this.withIdOf(element)) {
            const repeated = reference.ids.filter(id => hasId(element, id, this.idAttributes));
            if (repeated.length > 0 && !reference.covers(element.index, isInDocument)) {
                if (reference.isResolved) {
                    throw reference.repeatedId();
                }
                repeated.forEach(id => this.earlierIds.add(id));
            }
        }
    }

    /** Reject a reference whose ID an element before the signed one has. */
    checkEarlierIds(reference: SignedReference): void {
        if (reference.ids.some(id => this.earlierIds.has(id))) {
            throw reference.repeatedId();
        }
    }

    /** @param isInDocument if not, the IDs are kept for a stream as well */
    addEarlierIds(element: ElementNode, isInDocument: boolean): void {
        if (this.byName.every(({ isResolved, options: { target } }) => isResolved || typeof target !== "object")) {
            return;
        }
        for (const id of idsOf(element, this.idAttributes)) {
            if (this.keepsIds || !isInDocument) {
                this.earlierIds.add(id);
            } else {
                this.hasForgottenIds = true;
            }
        }
    }

    /**
     * Make the signature, once the document has been digested.
     *
     * @param parent the element that the signature goes into
     * @param document its budget is also charged for what is digested of the signature, as when verifying
     */
    prepare<Result>(parent: ElementNode, { prolog, budget }: DocumentSigner, insert: (signature: string) => Result) {
        const { references, builder, content } = this;
        const { signatureValueId } = this;
        const { id, keyInfo, objects = [] } = this.options;
        const context = new Context(parent, budget.limits);
        if (keyInfo?.xml !== undefined) {
            context.checkFragment(keyInfo.xml, "keyInfo.xml", builder.options.prefix);
        }
        objects.forEach((object, i) =>
            context.checkFragment(typeof object === "string" ? object : object.xml, `objects[${i}]`, builder.options.prefix)
        );
        const source = context.wrap(builder.signature(id, content));
        budget.addDocument(source.content.length);
        const signatureContent = new SignatureContentSigner(this, context.size);
        parse({ ...source, budget }, signatureContent);
        for (const reference of references) {
            if (!reference.isResolved) {
                throw new XmlSignatureError(`The document doesn't contain what is to be signed: ${reference.description}`);
            }
            if (reference.ids.some(id => signatureContent.hasOther(id, reference))) {
                throw reference.repeatedId();
            }
        }

        for (const reference of references) {
            reference.pipeline.finish();
        }
        return (digests: string[]) => {
            const signedInfo = builder.signedInfo(references, digests);
            const signature = (value: string) => builder.signature(id, signedInfo + builder.signatureValue(value, signatureValueId) + content);
            if (prolog !== "") {
                context.checkDtd(prolog, signature(""));
            }
            const data = readSignedData(context.wrap(builder.signature(id, signedInfo + builder.signatureValue("AAAA", undefined))), parent);
            return { data, insert: (value: string) => insert(signature(value)) };
        };
    }
}

class SignedReference {
    readonly options: ReferenceOptions;
    readonly transforms: readonly (TransformUri | XPathTransform)[];
    /** Whether it has the enveloped-signature transform. */
    readonly enveloped: boolean;
    readonly omissions: MergedOmissions;
    readonly early: MergedOmissions;
    /** Never for the URIs that are written here (https://www.w3.org/TR/xmldsig-core1/#sec-Same-Document). */
    readonly hasComments = false;
    omitted: ElementNode | undefined;
    /** The index of the only element with each name in `omissions.aroundSignature`, once found. */
    private readonly aroundSignature: (number | undefined)[] = [];
    readonly digestAlgorithm: DigestUri;
    uri: string | undefined;
    /** The IDs that a verifier may look for, once they are known. Empty for the whole document. */
    ids: readonly string[] = [];
    apexIndex: number | undefined;
    /** Whether the signed element is in the document, and not in the new signature. */
    private isInDocument = false;
    readonly pipeline: TransformPipeline;

    constructor(options: ReferenceOptions, createHash: CreateHash, allowDtd: boolean | undefined, maxTransforms: number) {
        const { target, inclusiveNamespaces, transforms = defaultTransforms(target) } = options;
        this.options = options;
        this.transforms = transforms;
        if (transforms.length > maxTransforms) {
            throw new XmlSignatureError(`A reference can't have more than ${maxTransforms} transforms: ${this.description}`);
        }
        const { enveloped, omissions, early, omitsLate, steps } = parseTransforms(
            transforms.map(transform =>
                typeof transform === "string"
                    ? { algorithm: transform, inclusiveNamespaces }
                    : { algorithm: transform.algorithm, expressions: [readXPath(transform)] }
            )
        );
        if (omitsLate) {
            throw new XmlSignatureError(
                `XPath has to come before the canonicalization, because not all verifiers accept it after that: ${this.description}`
            );
        }
        // some verifiers would digest what was left out
        if ((enveloped || omissions.size > 0) && (steps.length > 1 || !isCanonicalization(steps[0].algorithm))) {
            throw new XmlSignatureError(
                `Only one canonicalization can follow enveloped-signature or XPath, because not all verifiers accept anything else there: ${this.description}`
            );
        }
        this.enveloped = enveloped;
        this.omissions = omissions;
        this.early = early;
        this.digestAlgorithm = options.digestAlgorithm ?? DIGEST.SHA256;
        const hash = createHash(digestName(this.digestAlgorithm));
        this.pipeline = new TransformPipeline(steps, chunk => hash.update(chunk), allowDtd);
        if (target === "document") {
            this.uri = "";
        } else if (typeof target === "object" && "id" in target) {
            // an element before the signed one may have the other form of the ID
            this.ids = idsOfFragment(target.id) ?? [];
        }
    }

    get isResolved(): boolean {
        return this.uri !== undefined;
    }

    get description(): string {
        return this.options.target === "document" ? "the document" : describe(this.options.target);
    }

    isTarget(element: ElementNode, idAttributes: readonly IdAttribute[]): boolean {
        return this.options.target !== "document" && matches(element, this.options.target, idAttributes);
    }

    leavesOut(element: ElementNode, { anywhere, aroundSignature }: MergedOmissions): boolean {
        return isOmitted(element, anywhere) || isOmitted(element, aroundSignature);
    }

    /** Whether the new signature can be at the current position, within what this reference covers. */
    accepts(signature: ElementNode): boolean {
        return this.enveloped || this.omitted !== undefined || isOmitted(signature, this.omissions.anywhere);
    }

    /** Throws if the document has a second element with the name that here() looks for. */
    checkAroundSignature(element: ElementNode): void {
        this.omissions.aroundSignature.forEach((test, i) => {
            if (isOmitted(element, [test])) {
                if (this.aroundSignature[i] !== undefined) {
                    throw new XmlSignatureError(`Signing with here() needs the document to have only one element ${test.localNames[0]}`);
                }
                this.aroundSignature[i] = element.index;
            }
        });
    }

    /** @param parent the element that the signature goes into */
    checkSignatureParent(parent: ElementNode): void {
        this.omissions.aroundSignature.forEach(({ localNames: [name] }, i) => {
            const around = this.aroundSignature[i];
            let element: ElementNode | null = parent;
            while (element && element.index !== around) {
                element = element.parent;
            }
            if (!element) {
                throw new XmlSignatureError(`The XPath transform needs the signature to be in an element ${name}`);
            }
        });
    }

    begin(apex: ElementNode, id: string, isInDocument: boolean): void {
        if (this.isResolved) {
            throw new XmlSignatureError(`What is to be signed is ambiguous, there is more than one: ${this.description}`);
        }
        const ids = idsOfFragment(id);
        if (!ids) {
            throw new XmlSignatureError(`A Reference can't refer to an element by the ID "${id}"`);
        }
        if (this.enveloped && !isInDocument) {
            throw new XmlSignatureError(
                `What is inside the signature can't have the enveloped-signature transform, which verifiers don't agree on there: ${this.description}`
            );
        }
        if (this.omissions.anywhere.length + this.omissions.aroundSignature.length > 0 && !isInDocument) {
            throw new XmlSignatureError(`What is inside the signature can't have an XPath transform: ${this.description}`);
        }
        this.apexIndex = apex.index;
        this.isInDocument = isInDocument;
        this.ids = ids;
        this.uri = `#${id}`;
    }

    /** Compares by index, because each pass creates its own element objects. */
    covers(index: number, isInDocument: boolean): boolean {
        return isInDocument === this.isInDocument && index === this.apexIndex;
    }

    leavesOutAll(): XmlSignatureError {
        return new XmlSignatureError(`The XPath transform leaves out all of what is to be signed: ${this.description}`);
    }

    repeatedId(): XmlSignatureError {
        return new XmlSignatureError(`What is to be signed has an ID that is not unique, "${this.ids.join('" or "')}": ${this.description}`);
    }
}

/** With enveloped-signature for the targets that always contain the signature. */
const defaultTransforms = (target: ReferenceOptions["target"]): readonly TransformUri[] =>
    target === "document" || target === "root" ? [TRANSFORM.ENVELOPED_SIGNATURE, TRANSFORM.EXCLUSIVE_C14N] : [TRANSFORM.EXCLUSIVE_C14N];

function readXPath({ algorithm, xpath, namespaces = {} }: XPathTransform): XPathExpression {
    if ((algorithm !== TRANSFORM.XPATH && algorithm !== TRANSFORM.XPATH_FILTER) || typeof xpath !== "string") {
        throw new TypeError("A transform with an xpath needs one of the algorithms for it, and the expression as a string");
    }
    return { expression: xpath, namespaces: new Map(Object.entries(namespaces)) };
}

/** Reports the selected elements, those with an ID, and those that may be left out. */
function filterFor(
    selectors: readonly ReferenceOptions["target"][],
    idAttributes: readonly IdAttribute[],
    omissions: readonly Omissions[] = []
): EventFilter {
    const { elements, attributes } = omissionFilter(omissions);
    return {
        elements: [
            ...selectors.flatMap(selector => (typeof selector === "object" && "localName" in selector ? selector.localName : [])),
            ...elements
        ],
        subtrees: [],
        attributes: [...namesOf(idAttributes), ...attributes]
    };
}

/** Digests the references whose targets it comes across. */
abstract class TargetVisitor extends ReferenceVisitor<SignedReference> {
    protected readonly signing: Signing;
    /** Whether it visits the document, and not the new signature. */
    private readonly isInDocument: boolean;

    constructor(signing: Signing, isInDocument: boolean) {
        const { references } = signing;
        super(
            references,
            references.filter(({ options }) => isInDocument && options.target === "document")
        );
        this.signing = signing;
        this.isInDocument = isInDocument;
    }

    startElement(element: ElementNode): void {
        const { signing, isInDocument } = this;
        for (const reference of signing.targetsAt(element)) {
            reference.begin(element, this.idOf(element, reference), isInDocument);
            signing.addIds(reference);
            this.receive(reference, element);
            signing.checkEarlierIds(reference);
        }
        signing.checkId(element, isInDocument);
        signing.addEarlierIds(element, isInDocument);
    }

    private idOf(element: ElementNode, { options: { target } }: SignedReference): string {
        // an element may have several IDs
        const id = typeof target === "object" && "id" in target ? target.id : findId(element, this.signing.idAttributes);
        return id ?? this.addId(element);
    }

    protected abstract addId(element: ElementNode): string;
}

/** Digests the references into the document, and finds the place of the signature. */
class DocumentSigner extends TargetVisitor {
    readonly filter: EventFilter;
    readonly needsProlog = true;
    /** What to insert into the document. */
    insertions!: Insertions;
    private parser!: XmlParser;
    private readonly location: Required<SignatureOptions>["location"];
    private locationElement: ElementNode | undefined;
    /** Whether that is an empty-element tag. */
    private isLocationEmpty = false;
    private parent: ElementNode | undefined;
    /** What was declared for an ID that was added. */
    private addedNamespace: [prefix: string, uri: string] | undefined;
    /** The references whose XPath transform has here(). */
    private readonly withHere: readonly SignedReference[];

    constructor(signing: Signing, location: SignatureOptions["location"] = { element: "root", position: "append" }) {
        super(signing, true);
        this.location = location;
        this.withHere = signing.references.filter(({ omissions }) => omissions.aroundSignature.length > 0);
        this.filter = filterFor(
            [location.element, ...targetsOf(signing.references)],
            signing.idAttributes,
            signing.references.map(({ omissions }) => omissions)
        );
    }

    get prolog(): string {
        return this.parser.prolog;
    }

    /** The element that the signature goes into. Use after the document has been parsed. */
    get signatureParent(): ElementNode {
        if (!this.parent) {
            throw new XmlSignatureError(`The document doesn't contain the location of the signature: ${describe(this.location.element)}`);
        }
        for (const reference of this.references) {
            reference.checkSignatureParent(this.parent);
        }
        return this.parent;
    }

    override attach(parser: XmlParser): void {
        super.attach(parser);
        this.parser = parser;
        this.insertions = new Insertions(parser);
    }

    override startElement(element: ElementNode): void {
        const isLocation = !this.locationElement && matches(element, this.location.element, this.signing.idAttributes);
        if (isLocation) {
            this.locationElement = element;
            this.isLocationEmpty = this.parser.isEmptyTag;
            if (this.location.position === "before") {
                this.placeSignature(element.parent);
                this.insertions.placeSignatureBefore();
            }
        }
        // may insert an ID, which goes before a signature at the start of the content
        super.startElement(element);
        for (const reference of this.withHere) {
            reference.checkAroundSignature(element);
        }
        for (const reference of this.receiving) {
            if (!reference.omitted && this.isLeftOut(reference, element)) {
                if (element.parent === null) {
                    throw reference.leavesOutAll();
                }
                this.omit(reference, element);
            }
        }
        if (isLocation && this.location.position === "prepend") {
            this.placeSignature(element);
            this.insertions.placeSignatureFirst(element);
        }
    }

    override endElement(element: ElementNode): void {
        const isLocation = element === this.locationElement;
        if (isLocation && this.location.position === "append") {
            this.placeSignature(element);
            this.insertions.placeSignatureLast(element, this.isLocationEmpty);
        }
        super.endElement(element);
        if (isLocation && this.location.position === "after") {
            this.placeSignature(element.parent);
            this.insertions.placeSignatureAfter();
        }
    }

    protected override receive(reference: SignedReference, apex: ElementNode): void {
        super.receive(reference, apex);
        // the parser doesn't know what was added to an element around this one
        if (this.addedNamespace && boundTo(this.addedNamespace[0], apex) === this.addedNamespace[1]) {
            this.parser.addNamespace(...this.addedNamespace);
        }
    }

    protected override addId(element: ElementNode): string {
        const { idAttributes } = this.signing;
        if (idAttributes.length === 0) {
            throw new XmlSignatureError(`The element ${element.localName} has no ID to refer to it by, and idAttributes has none to add`);
        }
        const id = `_${crypto.randomUUID()}`;
        const { attribute, isDeclared } = addIdAttribute(element, idAttributes[0], id);
        this.parser.addAttribute(attribute, isDeclared);
        if (!isDeclared) {
            this.addedNamespace = [attribute.prefix!, attribute.namespaceUri!];
        }
        this.insertions.addToStartTag(writeAttributes(isDeclared ? [] : [[attribute.prefix!, attribute.namespaceUri!]], [attribute]));
        return id;
    }

    private placeSignature(parent: ElementNode | null): void {
        if (!parent) {
            throw new XmlSignatureError("The signature can't be placed outside the document element");
        }
        for (const reference of this.receiving) {
            if (!reference.accepts(this.signing.signatureElement)) {
                throw new XmlSignatureError(
                    `The signature would be inside what it signs, which needs the enveloped-signature transform: ${reference.description}`
                );
            }
        }
        this.parent = parent;
    }
}

/** Second pass: only checks that no other element has the ID of one that was signed. */
class IdCheck implements XmlVisitor {
    readonly filter: EventFilter;
    private readonly signing: Signing;

    constructor(signing: Signing) {
        this.signing = signing;
        this.filter = filterFor([], signing.idAttributes);
    }

    startElement(element: ElementNode): void {
        this.signing.checkId(element, true);
    }
}

const targetsOf = (references: readonly SignedReference[]) => references.map(({ options }) => options.target);

/** Add an ID to an element. @returns the attribute, and whether its namespace was declared already */
function addIdAttribute(element: ElementNode, idAttribute: IdAttribute, id: string): { attribute: XmlAttribute; isDeclared: boolean } {
    const { localName, namespaceUri, prefix } = typeof idAttribute === "string" ? { localName: idAttribute, namespaceUri: null } : idAttribute;
    const declared = element.declarations.length;
    const attribute = { localName, prefix: prefixToAdd(element, localName, namespaceUri, prefix), namespaceUri, value: id };
    element.attributes.push(attribute);
    return { attribute, isDeclared: element.declarations.length === declared };
}

/** The namespace of a prefix at an element, without collecting all of the others. */
function boundTo(prefix: string, element: ElementNode): string | undefined {
    for (let current: ElementNode | null = element; current; current = current.parent) {
        const declaration = current.declarations.find(([name]) => name === prefix);
        if (declaration) {
            return declaration[1];
        }
    }
    return undefined;
}

/** The prefix for an attribute that is added to an element. Declares it there if needed. */
function prefixToAdd(element: ElementNode, localName: string, namespaceUri: string | null, prefix: string | undefined): string | null {
    if (namespaceUri === null) {
        return null;
    }
    if (namespaceUri === NAMESPACES.xml) {
        return "xml";
    }
    if (!prefix) {
        throw new XmlSignatureError(`The ID attribute {${namespaceUri}}${localName} needs a prefix to be added to an element`);
    }
    const bound = boundTo(prefix, element);
    if (bound === undefined) {
        element.declarations.push([prefix, namespaceUri]);
    } else if (bound !== namespaceUri) {
        throw new XmlSignatureError(`The prefix "${prefix}" of the ID attribute is already bound to ${bound}`);
    }
    return prefix;
}

/** Digests the references into the KeyInfo and Object elements of the new signature. */
class SignatureContentSigner extends TargetVisitor {
    readonly filter: EventFilter;
    private readonly signatureIndex: number;
    /** The Ids of the elements of the signature, with the index of each one that is parsed here, and -1 for the others. */
    private readonly signatureIds = new Map<string, number>();

    /** @param signatureIndex index of the Signature element */
    constructor(signing: Signing, signatureIndex: number) {
        super(signing, false);
        const { references, idAttributes, signatureValueId } = signing;
        this.filter = filterFor(targetsOf(references), [...idAttributes, "Id"]);
        this.signatureIndex = signatureIndex;
        this.addSignatureId(signatureValueId);
        for (const { options } of references) {
            this.addSignatureId(options.id);
        }
    }

    override startElement(element: ElementNode): void {
        if (element.index > this.signatureIndex) {
            super.startElement(element);
        }
        if (element.index >= this.signatureIndex && element.namespaceUri === NAMESPACES.ds) {
            this.addSignatureId(getAttribute(element, "Id"), element.index);
        }
    }

    /**
     * Whether an element of the signature has the Id, other than the one that the reference is to. Its KeyInfo and Objects count as well: with
     * `idAttributes` that don't have `Id`, nothing else notices one of them that has the ID of what is signed.
     */
    hasOther(id: string, reference: SignedReference): boolean {
        const index = this.signatureIds.get(id);
        return index !== undefined && !reference.covers(index, false);
    }

    /** The schema declares these as IDs, whatever `idAttributes` are. */
    private addSignatureId(id: string | undefined, index = -1): void {
        if (id === undefined) {
            return;
        }
        if (this.signatureIds.has(id)) {
            throw new XmlSignatureError(`Two elements of the signature can't have the same Id, "${id}"`);
        }
        this.signatureIds.set(id, index);
    }

    protected override addId(element: ElementNode): string {
        throw new XmlSignatureError(`The element ${element.localName} in the signature has no ID to refer to it by`);
    }
}

/** The two steps that require a crypto implementation, in order. */
export interface PreparedSignature<H, Result> {
    hashes: H[];
    signedInfo(digests: string[]): {
        data: Uint8Array<ArrayBuffer>;
        insert(value: string): Result;
    };
}

/** @internal Writes the elements of signatures. Holds no state of a single one. */
export class SignatureBuilder {
    readonly signatureAlgorithm: string;
    private readonly canonicalizationAlgorithm: string;
    readonly options: SigningOptions<unknown> & { readonly limits: Required<Limits> };
    /** The KeyValue and X509Data elements. */
    private readonly keyData: string;

    /** @param options as they were read, which may also have the key */
    constructor(options: SigningOptions<unknown>, algorithm: string, certificates: string[], keyValue?: JsonWebKey) {
        const { prefix, signedInfo, idAttributes, allowDtd, keyInfo } = options;
        const limits = allLimits(options.limits);
        // without the key and the certificates, which aren't needed again
        this.options = { prefix, signedInfo, idAttributes, allowDtd, limits, keyInfo: keyInfo && {} } satisfies Record<
            Exclude<keyof SigningOptions<unknown>, "signatureAlgorithm">,
            unknown
        >;
        this.signatureAlgorithm = algorithm;
        this.canonicalizationAlgorithm = signedInfo?.canonicalizationAlgorithm ?? CANONICALIZATION.EXCLUSIVE_C14N;
        // throws if it isn't a canonicalization
        canonicalizationMethod(this.canonicalizationAlgorithm);
        checkAddedAttributes(idAttributes ?? [], allowDtd);
        if (certificates.length > limits.maxCertificates) {
            throw new XmlSignatureError(`KeyInfo can't have more than ${limits.maxCertificates} certificates`);
        }
        const x509 = certificates.map(value => this.element("X509Certificate", {}, value));
        this.keyData =
            (keyValue ? writeKeyValue(keyValue, this.element.bind(this)) : "") + (x509.length > 0 ? this.element("X509Data", {}, x509.join("")) : "");
    }

    /** Parse once. The caller supplies the digests, then signs the canonical SignedInfo. */
    prepare<H extends Hash>(xml: string | Uint8Array, options: SignatureOptions, createHash: CreateHash<H>): PreparedSignature<H, string> {
        const { hashes, add } = collectHashes(createHash);
        const signing = new Signing(this, options, add, false);
        const source = readSource(xml, this.options);
        const document = new DocumentSigner(signing, options.location);
        parse(source, document);
        const signedInfo = signing.prepare(document.signatureParent, document, signature => document.insertions.splice(source.content, signature));
        return { hashes, signedInfo };
    }

    async prepareStream<H extends Hash>(
        source: StreamSource,
        options: SignatureOptions,
        createHash: CreateHash<H>
    ): Promise<PreparedSignature<H, AsyncGenerator<Uint8Array>>> {
        const { hashes, add } = collectHashes(createHash);
        const signing = new Signing(this, options, add, true);
        const document = new DocumentSigner(signing, options.location);
        await source.parse(document);
        const signedInfo = signing.prepare(document.signatureParent, document, signature =>
            document.insertions.spliceStream(source.read(signing.hasForgottenIds ? new IdCheck(signing) : undefined), signature)
        );
        return { hashes, signedInfo };
    }

    /** The KeyInfo and Object elements. */
    content({ keyInfo, objects = [] }: SignatureOptions): string {
        return this.keyInfo(keyInfo) + objects.map(object => this.object(object)).join("");
    }

    /**
     * The PrefixList for SignedInfo. Has the prefixes in XPath expressions, whose declarations exclusive canonicalization would leave out
     * (https://www.w3.org/TR/xml-exc-c14n/#sec-Limitations). The XPath transform doesn't need the prefix of the signature there, because
     * its element has that too.
     */
    private signedInfoPrefixes(references: readonly SignedReference[]): string[] {
        const prefixes = references.flatMap(({ omissions, transforms }) => {
            const hasFilter = transforms.some(transform => typeof transform === "object" && transform.algorithm === TRANSFORM.XPATH_FILTER);
            return omissions.prefixes.filter(prefix => hasFilter || prefix !== this.options.prefix);
        });
        return [...new Set([...(this.options.signedInfo?.inclusiveNamespaces ?? []), ...prefixes])];
    }

    signature(id: string | undefined, children: string): string {
        const xmlns = this.options.prefix ? `xmlns:${this.options.prefix}` : "xmlns";
        return this.element("Signature", { [xmlns]: NAMESPACES.ds, Id: id }, children);
    }

    signatureValue(value: string, id: string | undefined): string {
        return this.element("SignatureValue", { Id: id }, value);
    }

    signedInfo(references: readonly SignedReference[], digests: string[]): string {
        const inclusiveNamespaces = this.signedInfoPrefixes(references);
        return this.element(
            "SignedInfo",
            {},
            this.element(
                "CanonicalizationMethod",
                { Algorithm: this.canonicalizationAlgorithm },
                this.inclusiveNamespaces(this.canonicalizationAlgorithm, inclusiveNamespaces)
            ) +
                this.element("SignatureMethod", { Algorithm: this.signatureAlgorithm }) +
                references.map((reference, i) => this.reference(reference, digests[i])).join("")
        );
    }

    private reference(reference: SignedReference, digest: string): string {
        const { inclusiveNamespaces, id, type } = reference.options;
        const children = reference.transforms.map(transform =>
            typeof transform === "string"
                ? this.element("Transform", { Algorithm: transform }, this.inclusiveNamespaces(transform, inclusiveNamespaces))
                : this.element("Transform", { Algorithm: transform.algorithm }, this.xpath(transform))
        );
        return this.element(
            "Reference",
            { Id: id, Type: type, URI: reference.uri },
            (children.length > 0 ? this.element("Transforms", {}, children.join("")) : "") +
                this.element("DigestMethod", { Algorithm: reference.digestAlgorithm }) +
                this.element("DigestValue", {}, digest)
        );
    }

    private xpath({ algorithm, xpath, namespaces = {} }: XPathTransform): string {
        const { prefix } = this.options;
        const declared = new Map(Object.entries(namespaces));
        const declarations: Record<string, string> = {};
        for (const [name, uri] of declared) {
            if (!isNcName(name) || /^xml/i.test(name)) {
                throw new XmlSignatureError(`An XPath expression can't have the prefix "${name}"`);
            }
            declarations[`xmlns:${name}`] = uri;
        }
        if (algorithm === TRANSFORM.XPATH) {
            if (prefix && (declared.get(prefix) ?? NAMESPACES.ds) !== NAMESPACES.ds) {
                throw new XmlSignatureError(
                    `The prefix "${prefix}" is the one of the signature, so an XPath expression can't use it for another namespace`
                );
            }
            return this.element("XPath", declarations, escapeText(xpath));
        }
        let own = "filter";
        while (declared.has(own) || own === prefix) {
            own += "_";
        }
        return writeElement(`${own}:XPath`, { [`xmlns:${own}`]: NAMESPACES.xpathFilter, Filter: "subtract", ...declarations }, escapeText(xpath));
    }

    private keyInfo(keyInfo: SignatureOptions["keyInfo"]): string {
        if (!keyInfo && !this.options.keyInfo) {
            return "";
        }
        const content = this.keyData + (keyInfo?.xml ?? "");
        if (content === "") {
            throw new XmlSignatureError("keyInfo has nothing to put into the KeyInfo, which can't be empty");
        }
        return this.element("KeyInfo", { Id: keyInfo?.id }, content);
    }

    private object(object: string | ObjectOptions): string {
        const { xml, id, mimeType, encoding }: ObjectOptions = typeof object === "string" ? { xml: object } : object;
        return this.element("Object", { Id: id, MimeType: mimeType, Encoding: encoding }, xml);
    }

    private inclusiveNamespaces(algorithm: string, prefixes: readonly string[] = []): string {
        return isExclusive(algorithm) && prefixes.length > 0
            ? `<ec:InclusiveNamespaces xmlns:ec="${NAMESPACES.ec}" PrefixList="${escapeAttribute(prefixes.join(" "))}"/>`
            : "";
    }

    private element(name: string, attributes: Record<string, string | undefined>, content = ""): string {
        return writeElement(this.options.prefix ? `${this.options.prefix}:${name}` : name, attributes, content);
    }
}

function writeElement(name: string, attributes: Record<string, string | undefined>, content: string): string {
    let tag = `<${name}`;
    for (const [attribute, value] of Object.entries(attributes)) {
        if (value !== undefined) {
            if (attribute === "Id" && !isNcName(value)) {
                throw new XmlSignatureError(`"${value}" can't be the Id of ${name}: it has to be an XML name without a colon`);
            }
            tag += ` ${attribute}="${escapeAttribute(value)}"`;
        }
    }
    return content ? `${tag}>${content}</${name}>` : `${tag}/>`;
}
