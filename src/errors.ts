/** Why a signature was rejected. There may be more of these in later versions. */
export type XmlSignatureErrorCode =
    /** The document has no signature, or none with the `id` or `index` that was asked for. */
    | "NO_SIGNATURE"
    /** Several signatures could be meant, so the option `signature` has to say which. */
    | "SEVERAL_SIGNATURES"
    /**
     * It has something that is only accepted with an option such as `allowSha1`, `allowRsa1024`, `allowDtd` or `allowXPath`, or for a Reference
     * without a URI, `references`. Or it is larger than `limits.maxSize`.
     */
    | "NOT_ALLOWED"
    /** What a reference covers was changed after it was signed. */
    | "DIGEST_MISMATCH"
    /** The signature wasn't made with the key, or SignedInfo was changed. */
    | "SIGNATURE_MISMATCH"
    /** The key that made the signature isn't trusted. Anything may be wrong with the content, which hasn't been compared. */
    | "UNTRUSTED_KEY"
    /**
     * The signing certificate, or the trusted CA that issued it, has expired or isn't valid yet. Nothing else is wrong: the signature and the
     * digests have been checked.
     */
    | "CERTIFICATE_PERIOD"
    /**
     * The signature doesn't cover what it has to. From `requireSigned`, it is valid. In a result, it doesn't cover all of `externalContent` or
     * `references`, and nothing else has been checked.
     */
    | "NOT_SIGNED";

/** Longer messages lose their middle, and keep this many characters of their end. */
const MAX_MESSAGE = 1000;
const MESSAGE_END = 200;

/**
 * Messages quote names and URIs from documents, and anyone can write those. They could have any length, or a line break and then what looks like
 * another entry of a log. So this shortens messages, and escapes line breaks and other characters that can't be seen.
 */
function printable(message: string): string {
    // twice, because escaping makes it longer
    return shortenAndEscape(shortenAndEscape(message));
}

function shortenAndEscape(message: string): string {
    const short = message.length > MAX_MESSAGE ? `${message.slice(0, MAX_MESSAGE - MESSAGE_END)} … ${message.slice(-MESSAGE_END)}` : message;
    return short.replace(
        /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu,
        character => `\\u{${character.codePointAt(0)!.toString(16)}}`
    );
}

/** The document, its signature or the signing options are not acceptable. */
export class XmlSignatureError extends Error {
    override name = "XmlSignatureError";
    /** Undefined for anything else, such as what isn't supported. */
    readonly code: XmlSignatureErrorCode | undefined;

    constructor(message: string, { code, ...options }: ErrorOptions & { code?: XmlSignatureErrorCode } = {}) {
        super(printable(message), options);
        this.code = code;
        readStack(this);
    }
}

/** @param message names the option */
export const notAllowed = (message: string): XmlSignatureError => new XmlSignatureError(message, { code: "NOT_ALLOWED" });

export const signatureMismatch = (message = "The signature value doesn't match SignedInfo and the key"): XmlSignatureError =>
    new XmlSignatureError(message, { code: "SIGNATURE_MISMATCH" });

/** The document is not well-formed. */
export class XmlParseError extends Error {
    override name = "XmlParseError";
    /** 1-based position of the error. */
    readonly line: number | undefined;
    readonly column: number | undefined;

    constructor(message: string, line?: number, column?: number) {
        super(printable(message));
        this.line = line;
        this.column = column;
    }
}

/** The same error, saying what it is about if that isn't the document. */
export function errorIn(name: string, error: unknown): unknown {
    if (error instanceof XmlParseError) {
        return new XmlParseError(`${name}: ${error.message}`, error.line, error.column);
    }
    return error instanceof XmlSignatureError ? new XmlSignatureError(`${name}: ${error.message}`, { code: error.code }) : error;
}

/** Read the stack of an error to release memory: until then, V8 keeps the objects whose methods were running, such as the parser. */
const readStack = (error: Error): unknown => Reflect.get(error, "stack");

export function toError(thrown: unknown): Error {
    const error = thrown instanceof Error ? thrown : new Error(String(thrown));
    readStack(error);
    return error;
}

/** An error prepared for `postMessage`, which drops its class and properties. */
export interface PackedError {
    readonly error: unknown;
    readonly type: keyof typeof TYPES | undefined;
    readonly properties: object;
    /** Of the `cause` of the error, which is still the same object after `postMessage`. */
    readonly cause: PackedError | undefined;
}

const TYPES = { XmlSignatureError, XmlParseError };

export function packError(error: unknown): PackedError {
    const type = error instanceof XmlSignatureError ? "XmlSignatureError" : error instanceof XmlParseError ? "XmlParseError" : undefined;
    const cause = error instanceof Error && error.cause !== undefined ? packError(error.cause) : undefined;
    return { error, type, properties: error instanceof Error ? { ...error } : {}, cause };
}

export function unpackError({ error, type, properties, cause }: PackedError): unknown {
    if (cause) {
        unpackError(cause);
    }
    if (type) {
        Object.setPrototypeOf(error, TYPES[type].prototype);
    }
    return error instanceof Error ? Object.assign(error, properties) : error;
}
