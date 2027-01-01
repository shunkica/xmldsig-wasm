import { XmlSignatureError } from "./errors.ts";
import { describeKeyInfo } from "./key-info.ts";
import type { KeyInfoDetails } from "./key-info.ts";
import { getAttribute, parse, readSource } from "./parse.ts";
import type { ElementNode, EventFilter, XmlVisitor } from "./parse.ts";
import { childrenNamed, EXCEPTION, FragmentRecorder, getAlgorithm, isNamed, onlyChild, optionalChild, SecurityTokens } from "./signature.ts";
import type { Fragment } from "./signature.ts";
import { NAMESPACES } from "./uris.ts";
import { keepPath, pathOf } from "./element-path.ts";
import type { ElementPath } from "./element-path.ts";
import type { Limits } from "./limits.ts";
import { listOptions } from "./snapshot.ts";
import type { XmlParser } from "./xml-parser.ts";

/** A signature in a document. **Nothing of this has been verified.** */
export interface SignatureInfo {
    /** For the option `signature: { index }` when verifying. */
    index: number;
    /** `Id` attribute of the Signature. */
    id: string | undefined;
    /** The names from the document element down to the Signature. */
    path: ElementPath;
    /** Undefined if SignedInfo is malformed. */
    signatureAlgorithm: string | undefined;
    /** What it claims to sign. Empty if SignedInfo is malformed. */
    references: { uri: string | undefined; type: string | undefined }[];
    /** Empty if there is an error. */
    keyInfo: KeyInfoDetails;
    /**
     * What is wrong if it is malformed, so that it has no algorithm, no references or no usable KeyInfo. Let `verifyXml` decide whether it is
     * valid: that ignores KeyInfo if it has a `publicKey` or `secret`, and checks more of the rest.
     */
    error: XmlSignatureError | undefined;
}

export interface ListOptions {
    /** Accept documents with a DTD. */
    allowDtd?: boolean;
    /** What is rejected as too much. Lower it as you like, but we don't recommend raising it. */
    limits?: Limits;
}

/**
 * List the signatures in a document, in document order. Use it to choose which one to verify, with its `index`. One that is malformed has an
 * `error`, and doesn't keep the others from being listed. Throws if the document is not well-formed.
 *
 * **Nothing is verified.** Take what you rely on from the result of `verifyXml`.
 */
export function listSignatures(xml: string | Uint8Array, options: ListOptions = {}): SignatureInfo[] {
    const settings = listOptions(options, "");
    const lister = new SignatureLister();
    parse(readSource(xml, settings), lister);
    return lister.list();
}

/** @internal Keeps the SignedInfo and KeyInfo of all signatures, and the BinarySecurityTokens. */
export class SignatureLister implements XmlVisitor {
    readonly filter: EventFilter = { elements: [], subtrees: ["Signature", "BinarySecurityToken"], attributes: [] };
    private readonly signatures = new Map<ElementNode, Fragment[]>();
    private readonly tokens = new SecurityTokens();
    private readonly recorder = new FragmentRecorder();
    private parser!: XmlParser;

    attach(parser: XmlParser): void {
        this.parser = parser;
        this.recorder.attach(parser);
    }

    startElement(element: ElementNode): void {
        const parts = element.parent && this.signatures.get(element.parent);
        const isPart = parts && (isNamed(element, "SignedInfo") || isNamed(element, "KeyInfo"));
        const isToken = isNamed(element, "BinarySecurityToken", NAMESPACES.wsse);
        const recorded = this.recorder.startElement(element, isToken ? [] : isPart ? parts : undefined);
        if (isToken) {
            this.tokens.add(recorded!);
        }
        if (isNamed(element, "Signature")) {
            this.signatures.set(element, recorded?.children ?? []);
            this.parser.keepElement();
            keepPath(element, this.parser.budget);
        } else if (!recorded) {
            this.parser.skipContent();
        }
    }

    endElement(): void {
        this.recorder.endElement();
    }

    text(data: Uint8Array): void {
        this.recorder.text(data);
    }

    list(): SignatureInfo[] {
        const { budget } = this.parser;
        return [...this.signatures].map(([element, children], index) => {
            const info: SignatureInfo = {
                index,
                id: getAttribute(element, "Id"),
                path: pathOf(element),
                signatureAlgorithm: undefined,
                references: [],
                keyInfo: describeKeyInfo(undefined, budget, this.tokens),
                error: undefined
            };
            try {
                Object.assign(info, readSignedInfo({ element, children }));
                info.keyInfo = describeKeyInfo(optionalChild({ element, children }, "KeyInfo"), budget, this.tokens);
            } catch (error) {
                // only if there is a bug: whatever is wrong with a signature is an XmlSignatureError
                /* node:coverage ignore next 3 */
                if (!(error instanceof XmlSignatureError)) {
                    throw error;
                }
                // these throw if the error was that the document is too complex, which is not about this signature
                budget.keep(EXCEPTION);
                budget.spend(EXCEPTION);
                info.error = error;
            }
            return info;
        });
    }
}

function readSignedInfo(signature: Pick<Fragment, "element" | "children">): Pick<SignatureInfo, "signatureAlgorithm" | "references"> {
    const signedInfo = onlyChild(signature, "SignedInfo");
    const references = childrenNamed(signedInfo, "Reference");
    if (references.length === 0) {
        throw new XmlSignatureError("SignedInfo has no Reference");
    }
    return {
        signatureAlgorithm: getAlgorithm(onlyChild(signedInfo, "SignatureMethod")),
        references: references.map(({ element }) => ({ uri: getAttribute(element, "URI"), type: getAttribute(element, "Type") }))
    };
}
