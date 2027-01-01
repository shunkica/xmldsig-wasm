import { canonicalizationMethod, isExclusive } from "./algorithms.ts";
import { Budget, ITEM_SIZE } from "./budget.ts";
import { ByteBuffer, concat, decodeBase64, decodeUtf8, utf8 } from "./bytes.ts";
import { Canonicalizer, splitPrefixList } from "./c14n.ts";
import { XmlSignatureError } from "./errors.ts";
import type { Limits } from "./limits.ts";
import { PendingOutput } from "./output.ts";
import { getAttribute, namespacesInScope, parse, qualifiedName } from "./parse.ts";
import type { ElementNode, EventFilter, XmlSource, XmlVisitor } from "./parse.ts";
import { hasId } from "./select.ts";
import { writeAttributes } from "./serialize.ts";
import { NAMESPACES, TRANSFORM } from "./uris.ts";
import type { XmlParser } from "./xml-parser.ts";

/** Children of a Signature, in schema order. */
const SIGNATURE_CHILDREN = ["SignedInfo", "SignatureValue", "KeyInfo", "Object"];

/** A part of a signature that is kept in memory. */
export interface Fragment {
    readonly element: ElementNode;
    readonly children: Fragment[];
    /** Whether it has other child elements, which nobody reads. */
    hasOthers: boolean;
    /** Its own character data. */
    readonly text: ByteBuffer;
}

/** What can have children: also a Signature, which isn't recorded itself. */
type Parent = Pick<Fragment, "element" | "children">;

interface SignatureParts {
    readonly element: ElementNode;
    /** Only has the CanonicalizationMethod. Read the rest from what is signed, with `parseSignedInfo`. */
    readonly signedInfo: Fragment;
    /** As XML, in an element with the namespaces that are in scope, but without the xml:* attributes that it inherits. */
    readonly signedInfoXml: Uint8Array;
    readonly signatureValue: Fragment;
    readonly keyInfo: Fragment | undefined;
}

/** Which signature to verify: the only one, by its `Id`, or by 0-based index in document order. */
export type SignatureSelector = "only" | { id: string } | { index: number };

/**
 * The elements that are read of a KeyInfo. All others are ignored, such as certificate revocation lists. In SignedInfo, an unknown element is
 * an error instead.
 */
const READ_IN_KEY_INFO = new Set([
    "KeyName",
    "X509Data",
    "X509Certificate",
    "X509IssuerSerial",
    "X509IssuerName",
    "X509SerialNumber",
    "X509SubjectName",
    "X509SKI",
    "X509Digest",
    "SecurityTokenReference",
    "Reference",
    "KeyIdentifier",
    "KeyValue",
    "RSAKeyValue",
    "Modulus",
    "Exponent",
    "DSAKeyValue",
    "P",
    "Q",
    "G",
    "Y",
    "ECKeyValue",
    "NamedCurve",
    "PublicKey",
    "ECDSAKeyValue",
    "DomainParameters",
    "X",
    // only for errors that name them
    "RetrievalMethod",
    "KeyInfoReference",
    "DEREncodedKeyValue"
]);

/** Keeps elements with their content in memory. The parser has to report that content, except where `startElement` returns undefined. */
export class FragmentRecorder {
    /** From the outermost element being recorded to the current one. Without a fragment if nobody reads it. */
    private readonly open: { readonly fragment: Fragment | undefined; /** Whether all of its content is read. */ readonly isComplete: boolean }[] =
        [];
    private parser!: XmlParser;

    /** Call before the first event. */
    attach(parser: XmlParser): void {
        this.parser = parser;
    }

    /** The parent of the next element, if it is being recorded. */
    get parent(): ElementNode | undefined {
        return this.open.at(-1)?.fragment?.element;
    }

    /**
     * Call for the start of each element, unless it is skipped.
     *
     * @param into where to record it if it isn't read as a part of an element that is being recorded
     */
    startElement(element: ElementNode, into?: Fragment[]): Fragment | undefined {
        const parent = this.open.at(-1);
        if (!into && !parent) {
            return undefined;
        }
        const isRead = parent?.isComplete || READ_IN_KEY_INFO.has(element.localName);
        if (parent?.fragment && !isRead) {
            parent.fragment.hasOthers = true;
        }
        const siblings = (isRead ? parent?.fragment?.children : undefined) ?? into;
        const isComplete = parent?.isComplete || isNamed(element, "SignedInfo");
        const fragment = siblings && { element, children: [], hasOthers: false, text: new ByteBuffer() };
        if (fragment) {
            siblings.push(fragment);
            this.parser.keepElement();
        }
        this.open.push({ fragment, isComplete });
        return fragment;
    }

    /** Call instead of `startElement` for an element of which nothing is kept. */
    skipElement(): void {
        this.open.push({ fragment: undefined, isComplete: false });
    }

    /** Call for the end of each element. */
    endElement(): void {
        this.open.pop();
    }

    text(data: Uint8Array): void {
        const fragment = this.open.at(-1)?.fragment;
        if (fragment) {
            this.parser.budget.keep(data.length);
            fragment.text.add(data);
        }
    }
}

/** The BinarySecurityTokens of a document. */
export class SecurityTokens {
    /** By `wsu:Id`. */
    private readonly byId = new Map<string, Fragment[]>();
    private readonly certificates = new Map<Fragment, Uint8Array<ArrayBuffer> | undefined>();
    private readonly remainder: Remainder | undefined;

    /** @param remainder where `find` notes which one there has to be, for the passes that check the rest of the document */
    constructor(remainder?: Remainder) {
        this.remainder = remainder;
    }

    add(token: Fragment): void {
        const id = getAttribute(token.element, "Id", NAMESPACES.wsu);
        if (id === undefined) {
            return;
        }
        const sameId = this.byId.get(id);
        if (sameId) {
            sameId.push(token);
        } else {
            this.byId.set(id, [token]);
        }
    }

    has(id: string | undefined): boolean {
        return id !== undefined && this.byId.has(id);
    }

    /** The only one with the ID, or undefined if there is none. Throws if there are several. */
    find(id: string): Fragment | undefined {
        const found = this.byId.get(id) ?? [];
        if (this.remainder) {
            this.remainder.tokenId = id;
            this.remainder.hadToken = found.length > 0;
        }
        if (found.length > 1) {
            throw wrongTokenCount(id, found.length);
        }
        return found[0];
    }

    /** The only one with the ID, or undefined if there is none or several. Needs all of the document. */
    findSingle(id: string): Fragment | undefined {
        const found = this.byId.get(id) ?? [];
        return found.length === 1 ? found[0] : undefined;
    }

    /** The content of a token, or undefined if it isn't a certificate. It is only decoded once, however many signatures refer to it. */
    certificateIn(token: Fragment): Uint8Array<ArrayBuffer> | undefined {
        if (!this.certificates.has(token)) {
            const content = tryRead(token, base64Content);
            this.certificates.set(token, content && looksLikeCertificate(content) ? content : undefined);
        }
        return this.certificates.get(token);
    }
}

/**
 * Finds a signature and keeps its SignedInfo, SignatureValue and KeyInfo, and the BinarySecurityTokens of the document. Stops the
 * parser once everything needed was found; the `RemainderCheck` has to see the whole document then.
 */
export class SignatureFinder implements XmlVisitor {
    /** Set once the signature and the token have been looked for. */
    readonly remainder: Remainder;
    readonly filter: EventFilter = { elements: [], subtrees: ["Signature", "BinarySecurityToken"], attributes: [] };
    readonly tokens: SecurityTokens;
    /** After the signature, the IDs of the only tokens that can still matter: a large document can have any number of others. */
    private neededTokens: ReadonlySet<string | undefined> | undefined;
    private readonly parts: Fragment[] = [];
    private readonly selection: Selection;
    private signature: ElementNode | undefined;
    private parser: XmlParser | undefined;
    /** The ID of the canonicalizer that keeps SignedInfo. */
    private canonicalizer = 0;
    private hasSignedInfo = false;
    private readonly signedInfo: Uint8Array[] = [];
    private readonly sequence = new Sequence(SIGNATURE_CHILDREN);
    private readonly recorder = new FragmentRecorder();

    constructor(selector: SignatureSelector) {
        this.remainder = { selector, signatureIndex: -1, tokenId: undefined, hadToken: false };
        this.tokens = new SecurityTokens(this.remainder);
        this.selection = new Selection(selector);
    }

    attach(parser: XmlParser): void {
        this.parser = parser;
        this.recorder.attach(parser);
        this.canonicalizer = parser.addCanonicalizer("copy", true, [], chunk => {
            parser.budget.keep(chunk.length);
            this.signedInfo.push(new Uint8Array(chunk));
        });
    }

    /** Pays for what is done with the signature after the pass. */
    get budget(): Budget {
        return this.parser!.budget;
    }

    startElement(element: ElementNode): void {
        const isPart = element.parent === this.signature && isKept(element);
        if (element.parent === this.signature) {
            this.sequence.add(element);
        }
        if (isPart && isNamed(element, "SignedInfo") && !this.hasSignedInfo) {
            this.hasSignedInfo = true;
            this.parser!.beginCanonicalizer(this.canonicalizer);
        }
        const isToken =
            isNamed(element, "BinarySecurityToken", NAMESPACES.wsse) &&
            (!this.neededTokens || this.neededTokens.has(getAttribute(element, "Id", NAMESPACES.wsu)));
        const recorded = this.record(element, isToken ? [] : isPart ? this.parts : undefined);
        if (isToken) {
            this.tokens.add(recorded!);
        }
        if (isNamed(element, "Signature", NAMESPACES.ds) && this.selection.add(element) && !this.signature) {
            this.signature = element;
            this.parser!.keepElement();
        } else if (!recorded) {
            this.parser!.skipContent();
        }
    }

    endElement(element: ElementNode): void {
        this.recorder.endElement();
        if (element === this.signature) {
            this.endSignature();
        }
    }

    text(data: Uint8Array): void {
        this.recorder.text(data);
    }

    find(): SignatureParts {
        if (!this.signature) {
            throw new XmlSignatureError("The document doesn't contain the signature to verify", { code: "NO_SIGNATURE" });
        }
        this.selection.check();
        this.remainder.signatureIndex = this.signature.index;
        const namespaces = writeAttributes(namespacesInScope(this.signature), []);
        this.budget.keep(namespaces.length);
        const fragment = { element: this.signature, children: this.parts };
        const parts = {
            element: this.signature,
            signedInfo: onlyChild(fragment, "SignedInfo"),
            signedInfoXml: concat([utf8(`<in-scope${namespaces}>`), ...this.signedInfo, utf8("</in-scope>")]),
            signatureValue: onlyChild(fragment, "SignatureValue"),
            keyInfo: optionalChild(fragment, "KeyInfo")
        };
        this.sequence.check();
        return parts;
    }

    /** Keeps nothing of SignedInfo but the CanonicalizationMethod: the rest must only be read from the octets that are signed. */
    private record(element: ElementNode, into: Fragment[] | undefined): Fragment | undefined {
        const { parent } = this.recorder;
        if (!into && parent && isNamed(parent, "SignedInfo") && !isNamed(element, "CanonicalizationMethod")) {
            this.recorder.skipElement();
            return undefined;
        }
        return this.recorder.startElement(element, into);
    }

    /** Stops unless the rest of the document can have a token that matters to KeyInfo. */
    private endSignature(): void {
        const sources = this.parts.filter(({ element }) => isNamed(element, "KeyInfo")).map(certificateSources);
        // `certificateElements` ignores a token that isn't the only one with its ID, but only next to other certificates. Without them, that is
        // an error, which the `RemainderCheck` finds.
        const needsRest = sources.some(({ embedded, references }) =>
            embedded.length > 0 ? references.length === 1 : !references.every(reference => this.tokens.has(tokenIdOf(reference)))
        );
        if (needsRest) {
            this.neededTokens = new Set(sources.flatMap(({ references }) => references.map(tokenIdOf)));
        } else {
            this.parser!.stop();
        }
    }
}

class Selection {
    private readonly selector: SignatureSelector;
    private seen = 0;
    private count = 0;

    constructor(selector: SignatureSelector) {
        this.selector = selector;
    }

    /** @returns whether it is selected */
    add(signature: ElementNode): boolean {
        const isSelected = this.isSelected(signature);
        this.seen++;
        this.count += isSelected ? 1 : 0;
        return isSelected;
    }

    check(): void {
        if (this.count > 1) {
            throw new XmlSignatureError("The document contains more than one signature that could be the one to verify", {
                code: "SEVERAL_SIGNATURES"
            });
        }
    }

    private isSelected(signature: ElementNode): boolean {
        if (this.selector === "only") {
            return true;
        }
        return "index" in this.selector ? this.seen === this.selector.index : hasId(signature, this.selector.id, []);
    }
}

/** What the passes after the first one have to find again. A result keeps this in memory, so don't add content of the document. */
export interface Remainder {
    readonly selector: SignatureSelector;
    signatureIndex: number;
    /** The ID of the security token that KeyInfo refers to, if that matters. */
    tokenId: string | undefined;
    /** Whether there was one. */
    hadToken: boolean;
}

/**
 * Checks the whole document: that it has the signature that was found, and no other signature or security token that could be meant.
 */
export class RemainderCheck {
    /** Local names of the elements that it has to see. */
    static readonly ELEMENTS: readonly string[] = ["Signature", "BinarySecurityToken"];
    private readonly selection: Selection;
    private readonly signatureIndex: number;
    private readonly tokenId: string | undefined;
    private readonly hadToken: boolean;
    private hasSignature = false;
    private tokenCount = 0;

    constructor({ selector, signatureIndex, tokenId, hadToken }: Remainder) {
        this.selection = new Selection(selector);
        this.signatureIndex = signatureIndex;
        this.tokenId = tokenId;
        this.hadToken = hadToken;
    }

    startElement(element: ElementNode): void {
        if (isNamed(element, "Signature", NAMESPACES.ds)) {
            this.selection.add(element);
            this.hasSignature ||= element.index === this.signatureIndex;
        } else if (isToken(element, this.tokenId)) {
            this.tokenCount++;
        }
    }

    /** Call after the last event. */
    check(): void {
        if (!this.hasSignature || (!this.hadToken && this.tokenCount > 0)) {
            throw new XmlSignatureError("The document changed while it was being verified");
        }
        this.selection.check();
        if (this.tokenId !== undefined && this.hadToken && this.tokenCount !== 1) {
            throw wrongTokenCount(this.tokenId, this.tokenCount);
        }
    }
}

function isToken(element: ElementNode, id: string | undefined): boolean {
    return id !== undefined && isNamed(element, "BinarySecurityToken", NAMESPACES.wsse) && getAttribute(element, "Id", NAMESPACES.wsu) === id;
}

const wrongTokenCount = (id: string, count: number) =>
    new XmlSignatureError(`KeyInfo refers to the BinarySecurityToken "${id}", of which there are ${count}`);

function isKept(element: ElementNode): boolean {
    return ["SignedInfo", "SignatureValue", "KeyInfo"].some(name => isNamed(element, name));
}

export function isNamed(element: ElementNode, localName: string, namespaceUri: string = NAMESPACES.ds): boolean {
    return element.localName === localName && element.namespaceUri === namespaceUri;
}

/** A local name in the XMLDSig namespace, or with another one. */
type ChildName = string | readonly [localName: string, namespaceUri: string];

/** Checks that child elements are allowed by the schema and in its order, but not how many there are. */
class Sequence {
    private readonly names: readonly ChildName[];
    private position = 0;
    private misplaced: ElementNode | undefined;

    constructor(names: readonly ChildName[]) {
        this.names = names;
    }

    add(element: ElementNode): void {
        const position = this.names.findIndex(
            (name, i) => i >= this.position && (typeof name === "string" ? isNamed(element, name) : isNamed(element, ...name))
        );
        if (position === -1) {
            this.misplaced ??= element;
        } else {
            this.position = position;
        }
    }

    check(): void {
        if (this.misplaced) {
            throw new XmlSignatureError(`${qualifiedName(this.misplaced.parent!)} can't have the element ${qualifiedName(this.misplaced)} there`);
        }
    }
}

/** Throw if the child elements aren't these, in this order. */
export function checkSequence(fragment: Fragment, names: readonly ChildName[]): void {
    const sequence = new Sequence(names);
    for (const { element } of fragment.children) {
        sequence.add(element);
    }
    sequence.check();
}

export function childrenNamed(fragment: Parent, localName: string, namespaceUri?: string): Fragment[] {
    return fragment.children.filter(child => isNamed(child.element, localName, namespaceUri));
}

export function optionalChild(fragment: Parent, localName: string, namespaceUri?: string): Fragment | undefined {
    const found = childrenNamed(fragment, localName, namespaceUri);
    if (found.length > 1) {
        throw new XmlSignatureError(`${qualifiedName(fragment.element)} has more than one ${localName}`);
    }
    return found[0];
}

export function onlyChild(fragment: Parent, localName: string, namespaceUri?: string): Fragment {
    const child = optionalChild(fragment, localName, namespaceUri);
    if (!child) {
        throw new XmlSignatureError(`${qualifiedName(fragment.element)} has no ${localName}`);
    }
    return child;
}

/** The bytes of the text of an element. Throws if it has child elements. */
function textBytes(fragment: Fragment): Uint8Array {
    if (fragment.children.length > 0 || fragment.hasOthers) {
        throw new XmlSignatureError(`${qualifiedName(fragment.element)} has child elements instead of text`);
    }
    return fragment.text.bytes;
}

export const textContent = (fragment: Fragment): string => decodeUtf8(textBytes(fragment));

export function base64Content(fragment: Fragment): Uint8Array<ArrayBuffer> {
    const bytes = textBytes(fragment);
    // without white space; replace() of a string would take far more memory
    const characters = new Uint8Array(bytes.length);
    let length = 0;
    for (const byte of bytes) {
        if (byte !== 0x20 && byte !== 0x09 && byte !== 0x0d && byte !== 0x0a) {
            characters[length++] = byte;
        }
    }
    const text = decodeUtf8(characters.subarray(0, length));
    if (text === "" || text.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(text)) {
        throw new XmlSignatureError(`${qualifiedName(fragment.element)} is not valid base64`);
    }
    return decodeBase64(text);
}

/** Whether it begins like a certificate in DER, and not like a PkiPath, PKCS #7 or a Kerberos ticket, whatever its ValueType says. */
function looksLikeCertificate(bytes: Uint8Array): boolean {
    // the content of a SEQUENCE; its length takes one byte, or as many more as that one says
    const enter = (at: number) => (bytes[at] === 0x30 ? at + 2 + (bytes[at + 1] & 0x80 ? bytes[at + 1] & 0x7f : 0) : -1);
    // the version, or the serial number in version 1
    return [0xa0, 0x02].includes(bytes[enter(enter(0))]);
}

/** Work of an exception that is caught, and the memory if it is kept. */
export const EXCEPTION = 5000;

/** Undefined if an element isn't what it should be. */
export function tryRead<Content>(fragment: Fragment, read: (fragment: Fragment) => Content, budget?: Budget): Content | undefined {
    try {
        return read(fragment);
    } catch (error) {
        if (error instanceof XmlSignatureError) {
            budget?.spend(EXCEPTION);
            return undefined;
        }
        // only if there is a bug: whatever is wrong with an element is an XmlSignatureError
        /* node:coverage ignore next */
        throw error;
    }
}

export function getAlgorithm(method: Fragment): string {
    const algorithm = getAttribute(method.element, "Algorithm");
    if (algorithm === undefined) {
        throw new XmlSignatureError(`${method.element.localName} has no Algorithm`);
    }
    return algorithm;
}

/**
 * The PrefixList of a canonicalization or a transform. Throws if it has any other parameter. Some signers also write a PrefixList for
 * algorithms other than exclusive canonicalization, where it is ignored, or use the URI of the algorithm as its namespace.
 */
export function getInclusiveNamespaces(method: Fragment, budget: Budget): string[] {
    const algorithm = getAlgorithm(method);
    if (!Object.values<string>(TRANSFORM).includes(algorithm)) {
        // not supported, which is reported elsewhere
        return [];
    }
    const namespaceUri = childrenNamed(method, "InclusiveNamespaces", algorithm).length > 0 ? algorithm : NAMESPACES.ec;
    checkSequence(method, [["InclusiveNamespaces", namespaceUri]]);
    const parameter = optionalChild(method, "InclusiveNamespaces", namespaceUri);
    if (!parameter) {
        return [];
    }
    checkSequence(parameter, []);
    const list = isExclusive(algorithm) ? (getAttribute(parameter.element, "PrefixList") ?? "") : "";
    // the shortest prefix takes two characters with the space after it
    budget.keep((list.length / 2) * ITEM_SIZE);
    return splitPrefixList(list);
}

/**
 * The octets that are signed. They can be much larger than the document, because exclusive canonicalization can repeat a namespace for each
 * element.
 *
 * @param source has SignedInfo
 * @param parent of SignedInfo in the document
 */
export function canonicalizeSignedInfo(
    source: XmlSource,
    algorithm: string,
    inclusiveNamespaces: readonly string[],
    parent: ElementNode
): Uint8Array<ArrayBuffer> {
    // throws for the base64 transform
    canonicalizationMethod(algorithm);
    const output = new PendingOutput(new Budget(source.limits));
    const canonicalizer = new Canonicalizer(output.add, [{ algorithm, inclusiveNamespaces }]);
    let hasBegun = false;
    parse(source, {
        filter: { elements: ["SignedInfo"], subtrees: [], attributes: [] },
        attach: parser => canonicalizer.attach(parser, true),
        startElement(element) {
            if (!hasBegun && isNamed(element, "SignedInfo")) {
                hasBegun = true;
                canonicalizer.beginElement(element, parent);
            }
        }
    });
    return output.takeAll();
}

/** Reads SignedInfo from the octets that are signed. Don't read it from the document: anyone can change what canonicalization leaves out. */
export function parseSignedInfo(data: Uint8Array, budget: Budget): Fragment {
    const recorder = new FragmentRecorder();
    const found: Fragment[] = [];
    parse(
        { content: data, allowDtd: false, budget },
        {
            filter: { elements: [], subtrees: ["SignedInfo"], attributes: [] },
            attach: parser => recorder.attach(parser),
            startElement: element => void recorder.startElement(element, element.parent === null ? found : undefined),
            endElement: () => recorder.endElement(),
            text: bytes => recorder.text(bytes)
        }
    );
    return found[0];
}

/** Where a KeyInfo can have, describe or refer to certificates. */
export function certificateSources(keyInfo: Fragment) {
    const tokenReferences = childrenNamed(keyInfo, "SecurityTokenReference", NAMESPACES.wsse);
    const x509Data = [keyInfo, ...tokenReferences].flatMap(parent => childrenNamed(parent, "X509Data"));
    /** The certificates in X509Data, and in the KeyIdentifiers of a SecurityTokenReference. */
    const embedded = [
        ...x509Data.flatMap(data => childrenNamed(data, "X509Certificate")),
        ...tokenReferences.flatMap(tokenReference => keyIdentifiers(tokenReference, "X509v3"))
    ];
    /** To security tokens. */
    const references = tokenReferences.flatMap(tokenReference => childrenNamed(tokenReference, "Reference", NAMESPACES.wsse));
    return { tokenReferences, x509Data, embedded, references };
}

/** What a KeyInfo identifies certificates by, of each kind: one certificate can be identified in several ways. */
function identifierElements({ tokenReferences, x509Data }: ReturnType<typeof certificateSources>) {
    const inX509Data = (name: string, namespaceUri?: string) => x509Data.flatMap(data => childrenNamed(data, name, namespaceUri));
    const identifiers = (type: Parameters<typeof keyIdentifiers>[1]) =>
        tokenReferences.flatMap(tokenReference => keyIdentifiers(tokenReference, type));
    return {
        issuerSerials: inX509Data("X509IssuerSerial"),
        subjectNames: inX509Data("X509SubjectName"),
        subjectKeyIds: [...inX509Data("X509SKI"), ...identifiers("X509SubjectKeyIdentifier")],
        thumbprints: identifiers("ThumbprintSHA1"),
        digests: inX509Data("X509Digest", NAMESPACES.dsig11)
    };
}

/** No more of each kind than `limits.maxCertificates`. */
export type IdentifierElements = ReturnType<typeof identifierElements>;

/** The KeyIdentifiers with a type of the X.509 token profile, or of WS-Security 1.1. */
function keyIdentifiers(tokenReference: Fragment, type: "X509v3" | "X509SubjectKeyIdentifier" | "ThumbprintSHA1"): Fragment[] {
    return childrenNamed(tokenReference, "KeyIdentifier", NAMESPACES.wsse).filter(({ element }) =>
        getAttribute(element, "ValueType")?.endsWith(`#${type}`)
    );
}

/** The `wsu:Id` of the token that a Reference points to, or undefined for any other URI. */
function tokenIdOf({ element }: Fragment): string | undefined {
    const uri = getAttribute(element, "URI");
    return uri?.startsWith("#") ? uri.slice(1) : undefined;
}

/** The elements with the certificates that a KeyInfo leads to. */
interface CertificateElements {
    /** Those that it has itself, or else the token that it refers to. */
    readonly elements: readonly Fragment[];
    /** The token that it refers to although it has certificates itself, if it is clear which one is meant. */
    readonly additional: readonly Fragment[];
    readonly identifiers: IdentifierElements;
    /** Why there are none. */
    readonly problem?: XmlSignatureError;
}

/** Where a KeyInfo has or identifies certificates. Throws if there are too many, or too many of the `identifierElements`. */
export function limitedSources(keyInfo: Fragment, { maxCertificates }: Required<Limits>) {
    const sources = certificateSources(keyInfo);
    if (sources.embedded.length > maxCertificates) {
        throw new XmlSignatureError(`KeyInfo has more than ${maxCertificates} certificates`);
    }
    const identifiers = identifierElements(sources);
    if (Object.values(identifiers).some(({ length }) => length > maxCertificates)) {
        throw new XmlSignatureError(`KeyInfo identifies more than ${maxCertificates} certificates`);
    }
    return { ...sources, identifiers };
}

/**
 * Finds what `trustedCertificates` tries, and what `findKey` gets. Which certificate is trusted doesn't matter here. Throws if there are too many,
 * or too many of the `identifierElements`, or if several tokens could be meant and there is nothing else.
 */
export function certificateElements(keyInfo: Fragment, tokens: SecurityTokens, budget: Budget): CertificateElements {
    const { embedded, references, identifiers } = limitedSources(keyInfo, budget.limits);
    if (embedded.length > 0) {
        const token = embedded.length < budget.limits.maxCertificates ? clearToken(references, tokens) : undefined;
        return { elements: embedded, additional: token ? [token] : [], identifiers };
    }
    const token = onlyToken(keyInfo, tokens);
    return token instanceof XmlSignatureError
        ? { elements: [], additional: [], identifiers, problem: token }
        : { elements: token ? [token] : [], additional: [], identifiers };
}

/** The token that a KeyInfo without certificates refers to, or why it refers to none. */
function onlyToken(keyInfo: Fragment, tokens: SecurityTokens): Fragment | XmlSignatureError | undefined {
    const tokenReference = optionalChild(keyInfo, "SecurityTokenReference", NAMESPACES.wsse);
    if (!tokenReference) {
        return undefined;
    }
    const reference = optionalChild(tokenReference, "Reference", NAMESPACES.wsse);
    if (!reference) {
        return new XmlSignatureError(
            `${qualifiedName(tokenReference.element)} has neither a certificate nor a Reference to one; if it only identifies the certificate, look that up with findKey, and return it as the publicKey`
        );
    }
    const id = tokenIdOf(reference);
    if (id === undefined) {
        return new XmlSignatureError(`Unsupported URI in SecurityTokenReference: ${getAttribute(reference.element, "URI")}`);
    }
    return tokens.find(id) ?? wrongTokenCount(id, 0);
}

/** In base64. Real certificates have a few KB, and it must take little of what the budget has for all of them: this counts as 4 MB. */
const MAX_ADDITIONAL_TOKEN = 100_000;

/** The token that is meant next to certificates. They may be enough, so it is no error if that isn't clear, or if it isn't a certificate. */
function clearToken(references: readonly Fragment[], tokens: SecurityTokens): Fragment | undefined {
    const id = references.length === 1 ? tokenIdOf(references[0]) : undefined;
    const token = id === undefined ? undefined : tokens.findSingle(id);
    return token && token.text.bytes.length <= MAX_ADDITIONAL_TOKEN && tokens.certificateIn(token) ? token : undefined;
}

/** What can lead to a key, but isn't supported. */
const UNSUPPORTED = [
    ["RetrievalMethod", NAMESPACES.ds],
    ["KeyInfoReference", NAMESPACES.dsig11],
    ["DEREncodedKeyValue", NAMESPACES.dsig11]
] as const;

/** The error if KeyInfo has no usable key, which names the `UNSUPPORTED` elements that it has. @param wanted what it doesn't have */
export function noKeyIn(keyInfo: Fragment, wanted: string): XmlSignatureError {
    const unsupported = UNSUPPORTED.filter(([name, namespaceUri]) => childrenNamed(keyInfo, name, namespaceUri).length > 0);
    const names = unsupported.map(([localName]) => localName).join(" and ");
    return new XmlSignatureError(`KeyInfo has no ${wanted}${names && `, only ${names}, which this library doesn't support`}`);
}

/** Memory that OpenSSL can take for each base64 character of a certificate: up to 52 bytes for each byte of DER. */
export const CERTIFICATE_SIZE = 40;
