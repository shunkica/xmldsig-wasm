import type { CanonicalizeOptions } from "./canonicalize.ts";
import { toError, XmlSignatureError } from "./errors.ts";
import type { Limits } from "./limits.ts";
import type { ListOptions } from "./list.ts";
import { isNcName } from "./names.ts";
import { ANY_NAMESPACE, checkIdAttribute, isExternal } from "./select.ts";
import type { ElementSelector, ElementStep, IdAttribute, ReferenceTarget } from "./select.ts";
import type { ObjectOptions, ReferenceOptions, SignatureOptions, SigningOptions, XPathTransform } from "./sign.ts";
import type { SignatureSelector } from "./signature.ts";
import type { ElementName, ExpectedElement } from "./signed.ts";
import type { VerificationOptions, VerificationSettings } from "./verify.ts";

// Reads the options of all functions. Call these once, before anything else uses the options: they reject what can't be an option, and copy
// what the caller may change. Unlike structuredClone(), they read through proxies, accessors and inherited properties.

/**
 * Checks and copies the value of an option.
 *
 * @param name for errors, such as `references[0].target`. Empty for all of the options of a function
 * @param owner the object that has it
 */
export type Read = <Value>(value: Value, name: string, owner?: object) => Value;

/** How to read each option in an object. With `satisfies`, the compiler notices one that is missing. */
export type Table<Options> = Readonly<Record<KeyOf<Options>, Read>>;
type KeyOf<Value> = Value extends object ? keyof Value : never;

const wrong = (name: string, expected: string) => new TypeError(`${name} has to be ${expected}`);

/**
 * Takes a key, a secret or a certificate, which `useOption` checks later. Copies bytes, without the rest of the buffer that they are in. Anything
 * else, such as a KeyObject, can't change, except for the `raw` of an X509Certificate. So that isn't used after the options have been read.
 */
export const material =
    (expected: string): Read =>
    (value, name) => {
        if (typeof value !== "string" && (typeof value !== "object" || value === null)) {
            // undefined in a list is what a missing environment variable gives
            throw wrong(name, `${expected}, but is ${value === null ? "null" : typeof value}`);
        }
        // a Buffer stays one, but its own slice() doesn't copy
        return value instanceof Uint8Array ? (Uint8Array.prototype.slice.call(value) as typeof value) : value;
    };

/**
 * Has an option read by something that can't say which one it is, such as node:crypto or Web Crypto, and names it in the error.
 *
 * @param use can also return a promise
 */
export function useOption<Value, Result>(name: string, value: Value, use: (value: Value) => Result): Result {
    const fail = (error: unknown): never => {
        // about more than this option, such as a signatureAlgorithm that needs another kind of key
        if (error instanceof XmlSignatureError) {
            throw error;
        }
        const { message, name: type } = toError(error);
        // browsers can have an empty message
        throw new TypeError(`${name} can't be used: ${message || type}`, { cause: error });
    };
    try {
        const result = use(value);
        return result instanceof Promise ? (result.catch(fail) as Result) : result;
    } catch (error) {
        return fail(error);
    }
}

/** The same for each item of a list, which can give several. */
export const useEach = <Value, Result>(name: string, values: readonly Value[] | undefined, use: (value: Value) => Result[]): Result[] =>
    (values ?? []).flatMap((value, i) => useOption(`${name}[${i}]`, value, use));

const text: Read = (value, name) => {
    if (typeof value !== "string") {
        throw wrong(name, "a string");
    }
    return value;
};

const prefix: Read = (value, name) => {
    if (typeof value !== "string" || !isNcName(value) || /^xml/i.test(value)) {
        throw wrong(name, "a namespace prefix: an XML name without a colon that doesn't start with xml");
    }
    return value;
};

/** Only true or false: the string "false" would count as true. */
export const flag: Read = (value, name) => {
    if (typeof value !== "boolean") {
        throw wrong(name, "true or false");
    }
    return value;
};

const limit: Read = (value, name) => {
    if (value !== Infinity && (!Number.isInteger(value) || (value as number) < 1)) {
        throw wrong(name, "a whole number from 1, or Infinity");
    }
    return value;
};

export const date: Read = (value, name) => {
    if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
        throw wrong(name, "a valid Date");
    }
    return new Date(value) as typeof value;
};

/** Keeps the object that it is a method of. */
export const method: Read = (value, name, owner) => {
    if (typeof value !== "function") {
        throw wrong(name, "a function");
    }
    return value.bind(owner) as typeof value;
};

/** @param readFirst for the first item, if that is read in another way */
export const listOf =
    (read: Read, readFirst = read): Read =>
    (value, name) => {
        if (!Array.isArray(value)) {
            throw wrong(name, "an array");
        }
        return value.map((item, i) => (i === 0 ? readFirst : read)(item as unknown, `${name}[${i}]`)) as typeof value;
    };

/** For each option that belongs somewhere else, the end of an error that says where. */
type Elsewhere = Readonly<Record<string, string>>;

const allOf = (options: object, hint: string): Elsewhere => Object.fromEntries(Object.keys(options).map(name => [name, hint]));

/**
 * Reads an object with these options. One that is undefined counts as missing. A plain object can't have anything else of its own. What it
 * inherits is ignored, and so is what the instance of a class has, such as a smart card or a key store: that may be for its own use.
 */
export function object(table: Readonly<Record<string, Read>>, required: readonly string[] = [], elsewhere: Elsewhere = {}): Read {
    const names = Object.keys(table).join(", ");
    return (value, name) => {
        if (typeof value !== "object" || value === null || Array.isArray(value)) {
            throw name ? wrong(name, `an object with ${names}`) : new TypeError("The options have to be an object");
        }
        const options = value as Readonly<Record<string, unknown>>;
        const nameOf = (option: string) => (name ? `${name}.${option}` : option);
        for (const option of isPlain(options) ? Object.keys(options) : []) {
            if (!Object.hasOwn(table, option) && options[option] !== undefined) {
                throw new TypeError(
                    Object.hasOwn(elsewhere, option)
                        ? `The option ${nameOf(option)} ${elsewhere[option]}`
                        : `Unknown option ${nameOf(option)}: there are only ${names}`
                );
            }
        }
        const copy: Record<string, unknown> = {};
        for (const [option, read] of Object.entries(table)) {
            const found = option in options ? options[option] : undefined;
            if (found !== undefined) {
                copy[option] = read(found, nameOf(option), options);
            } else if (required.includes(option)) {
                throw new TypeError(`The option ${nameOf(option)} is missing`);
            }
        }
        return copy as typeof value;
    };
}

/** Whether it isn't an instance of a class, whose prototype has a constructor. So has that of any object, which is another one in each realm. */
function isPlain(value: object): boolean {
    let prototype = Object.getPrototypeOf(value) as object | null;
    // limited, because those of a proxy can go on forever
    for (let i = 0; i < 100; i++) {
        if (prototype === null) {
            return true;
        }
        const next = Object.getPrototypeOf(prototype) as object | null;
        if (next !== null && Object.hasOwn(prototype, "constructor")) {
            return false;
        }
        prototype = next;
    }
    return false;
}

/** One of these strings, or an object that has exactly one of the options in `kinds`. */
function choice(strings: readonly string[], table: Readonly<Record<string, Read>>, kinds: readonly string[]): Read {
    const readObject = object(table);
    const expected = [...strings.map(string => `"${string}"`), `an object with ${kinds.join(" or ")}`].join(", ");
    return (value, name) => {
        if (typeof value === "string" && strings.includes(value)) {
            return value;
        }
        if (typeof value !== "object" || value === null) {
            throw wrong(name, `one of ${expected}`);
        }
        const copy = readObject(value, name);
        if (kinds.filter(kind => Object.hasOwn(copy as object, kind)).length !== 1) {
            throw wrong(name, `one of ${expected}`);
        }
        return copy;
    };
}

/** What a `namespaceUri` can be. It is never left out, because any other element or attribute with the name would do then. */
const namespace =
    (expected: string, acceptsAny: boolean): Read =>
    (value, name) => {
        if (value === null || (typeof value === "string" && value !== "")) {
            return value;
        }
        if (acceptsAny && typeof value === "object" && (value as { any?: unknown }).any === true && Object.keys(value as object).length === 1) {
            return ANY_NAMESPACE as unknown as typeof value;
        }
        throw wrong(name, expected);
    };

/** For what the caller looks for in a document. */
const anyNamespace = namespace("the URI of a namespace, null for none, or ANY_NAMESPACE", true);
/** For what a signature has to cover, which another namespace would make something else. */
const oneNamespace = namespace("the URI of a namespace, or null for none", false);

/** Reads what has a `localName` and a `namespaceUri`. */
const named =
    (read: Read, readNamespace: Read): Read =>
    (value, name) => {
        const copy = read(value, name);
        if (typeof copy !== "object") {
            return copy;
        }
        const { localName, namespaceUri } = copy as Partial<ElementName>;
        if (localName !== undefined) {
            return { ...copy, namespaceUri: readNamespace(namespaceUri, `${name}.namespaceUri`) };
        }
        const other = ["namespaceUri", "index"].find(option => Object.hasOwn(copy as object, option));
        if (other !== undefined) {
            throw new TypeError(`${name}.${other} is only for a localName`);
        }
        return copy;
    };

/** Left to `named`, which also notices a missing one. */
const unread: Read = value => value;

const index: Read = (value, name) => {
    if (!Number.isInteger(value) || (value as number) < 0) {
        throw wrong(name, "a whole number, from 0");
    }
    return value;
};

const ELEMENT_STEP = { localName: text, namespaceUri: unread, index } satisfies Table<ElementStep>;
const firstStep = named(choice(["document"], { id: text, ...ELEMENT_STEP }, ["id", "localName"]), anyNamespace);
const nextStep = named(object(ELEMENT_STEP, ["localName"], { id: "is only for the first step of a path" }), anyNamespace);

const path: Read = (value, name) => {
    const steps = listOf(nextStep, firstStep)(value as unknown[], name);
    if (steps.length === 0 || (steps.length === 1 && steps[0] === "document")) {
        throw wrong(name, "an array with the steps to an element");
    }
    return steps as typeof value;
};

const ELEMENT_SELECTOR = { id: text, localName: text, namespaceUri: unread, path } satisfies Table<ElementSelector>;

function selector(...strings: string[]): Read {
    const read = named(choice(strings, ELEMENT_SELECTOR, ["id", "localName", "path"]), anyNamespace);
    return (value, name) => {
        const copy = read(value, name) as ElementSelector;
        // a path with one step is the same as that step, unless it has an index
        const isStep = typeof copy === "object" && "path" in copy && copy.path.length === 1 && !Object.hasOwn(copy.path[0] as object, "index");
        return (isStep ? copy.path[0] : copy) as typeof value;
    };
}

const elementSelector = selector("root");
const target = selector("document", "root");

const signatureSelector = choice(["only"], { id: text, index } satisfies Table<SignatureSelector>, ["id", "index"]);

const readIdAttribute = named(
    object({ localName: text, namespaceUri: unread, prefix: text } satisfies Table<IdAttribute>, ["localName"]),
    anyNamespace
);

const idAttribute: Read = (value, name) => {
    const copy = typeof value === "string" ? value : readIdAttribute(value, name);
    checkIdAttribute(copy as IdAttribute);
    return copy;
};

const readXPathTransform = object(
    {
        algorithm: text,
        xpath: text,
        // has any prefixes as properties
        namespaces: (value, name) => {
            if (typeof value !== "object" || value === null) {
                throw wrong(name, "an object with a namespace for each prefix");
            }
            return Object.fromEntries(
                Object.entries(value).map(([prefix, uri]) => [prefix, text(uri as unknown, `${name}.${prefix}`)])
            ) as typeof value;
        }
    } satisfies Table<XPathTransform>,
    ["algorithm", "xpath"]
);

const transform: Read = (value, name) => (typeof value === "string" ? value : readXPathTransform(value, name));

const referenceUri: Read = (value, name) => {
    if (value !== "" && value !== null) {
        throw wrong(name, '"" for an empty one, or null for none');
    }
    return value;
};

const reference = object(
    {
        target,
        uri: referenceUri,
        transforms: listOf(transform),
        digestAlgorithm: text,
        inclusiveNamespaces: listOf(text),
        id: text,
        type: text
    } satisfies Table<ReferenceOptions>,
    ["target"]
);

const readObjectOptions = object({ xml: text, id: text, mimeType: text, encoding: text } satisfies Table<ObjectOptions>, ["xml"]);

function oneOf(...strings: string[]): Read {
    const quoted = strings.map(string => `"${string}"`);
    const expected = `${quoted.slice(0, -1).join(", ")} or ${quoted.at(-1)}`;
    return (value, name) => {
        if (!strings.includes(value as string)) {
            throw wrong(name, expected);
        }
        return value;
    };
}

const position = oneOf("append", "prepend", "before", "after");
const x509DataItem = oneOf("certificate", "issuerSerial", "subjectKeyId", "subjectName");

const KEY_INFO_OF_SIGNER = {
    certificates: listOf(material("a certificate")),
    x509Data: listOf(x509DataItem),
    keyValue: flag
} satisfies Table<SigningOptions<unknown>["keyInfo"]>;
const KEY_INFO_OF_SIGNATURE = { id: text, xml: text } satisfies Table<SignatureOptions["keyInfo"]>;

const SIGNED_INFO = { canonicalizationAlgorithm: text, inclusiveNamespaces: listOf(text) } satisfies Table<SigningOptions<unknown>["signedInfo"]>;

/** For options next to `references` that belong into `signedInfo`. @param signedInfo what to call that in the error */
const outsideOf = (signedInfo: string) =>
    ({
        canonicalizationAlgorithm: `belongs to ${signedInfo}`,
        inclusiveNamespaces: `belongs to one of the references, or to ${signedInfo}`
    }) satisfies Record<keyof typeof SIGNED_INFO, string>;

const limits = object({
    maxSize: limit,
    maxReferences: limit,
    maxTransforms: limit,
    maxCertificates: limit,
    budget: flag
} satisfies Table<Limits>);

const OF_ONE_SIGNATURE = "is for one signature, so it can't be given to a Signer";
const OF_SIGNER = "can only be given to the Signer";

/** Of all kinds of keys. */
const SIGNING_KEY = {
    privateKey: material("a private key"),
    secret: material("a secret"),
    publicKey: material("a public key or a certificate"),
    sign: method,
    dsaEncoding: text
};

const SIGNING_OPTIONS = {
    signatureAlgorithm: text,
    signedInfo: object(SIGNED_INFO),
    prefix,
    keyInfo: object(KEY_INFO_OF_SIGNER, [], allOf(KEY_INFO_OF_SIGNATURE, OF_ONE_SIGNATURE)),
    idAttributes: listOf(idAttribute),
    allowDtd: flag,
    limits
} satisfies Table<SigningOptions<unknown>>;

const SIGNATURE_OPTIONS = {
    references: listOf(reference),
    location: object({ element: elementSelector, position } satisfies Table<SignatureOptions["location"]>, ["element", "position"]),
    id: text,
    signatureValueId: text,
    keyInfo: object(KEY_INFO_OF_SIGNATURE, [], allOf(KEY_INFO_OF_SIGNER, OF_SIGNER)),
    objects: listOf((value, name) => (typeof value === "string" ? value : readObjectOptions(value, name)))
} satisfies Table<SignatureOptions>;

const SIGNER_OPTIONS = { ...SIGNING_KEY, ...SIGNING_OPTIONS };

/** The options of a Signer. */
export const signerOptions = object(SIGNER_OPTIONS, [], { ...allOf(SIGNATURE_OPTIONS, OF_ONE_SIGNATURE), ...outsideOf("signedInfo") });

/** The options for one document. */
export const signatureOptions = object(SIGNATURE_OPTIONS, [], { ...allOf(SIGNER_OPTIONS, OF_SIGNER), ...outsideOf("signedInfo of the Signer") });

/** The options of a function that makes a single signature, which are both of the others in one object. */
export const signOptions = object(
    { ...SIGNER_OPTIONS, ...SIGNATURE_OPTIONS, keyInfo: object({ ...KEY_INFO_OF_SIGNER, ...KEY_INFO_OF_SIGNATURE }) },
    [],
    outsideOf("signedInfo")
);

/** Reads the options of a function that makes a single signature. @returns those of a Signer, and those for the document */
export function splitSignOptions<OfSigner extends SigningOptions<unknown>>(options: OfSigner & SignatureOptions): [OfSigner, SignatureOptions] {
    const { references, location, id, signatureValueId, objects, keyInfo, ...ofSigner } = signOptions(options, "");
    const { id: keyInfoId, xml, ...ofKey } = (keyInfo ?? {}) as NonNullable<SignatureOptions["keyInfo"] & SigningOptions<unknown>["keyInfo"]>;
    const ofSignature = { references, location, id, signatureValueId, objects, keyInfo: keyInfo && { id: keyInfoId, xml } };
    return [
        { ...ofSigner, keyInfo: keyInfo && ofKey } as unknown as OfSigner,
        ofSignature satisfies Record<keyof SignatureOptions, unknown> as SignatureOptions
    ];
}

const VERIFICATION_SETTINGS = {
    idAttributes: listOf(idAttribute),
    allowSha1: flag,
    allowSha1Certificates: flag,
    allowRsa1024: flag,
    allowDtd: flag,
    limits,
    allowXPath: flag
} satisfies Table<VerificationSettings>;

const externalContent: Read = (value, name) => {
    if (!(value instanceof Map)) {
        throw wrong(name, "a Map with the content for each URI");
    }
    const entries = [...(value as ReadonlyMap<unknown, unknown>)].map(([uri, content]) => {
        if (typeof uri !== "string" || !isExternal(uri)) {
            throw new TypeError(`${name} can only have URIs for something outside of the document, without a fragment, not ${JSON.stringify(uri)}`);
        }
        if (!(content instanceof Uint8Array)) {
            throw wrong(`${name}.get(${JSON.stringify(uri)})`, "a Uint8Array");
        }
        return [uri, new Uint8Array(content)] as const;
    });
    return new Map(entries) as unknown as typeof value;
};

const referenceTarget = object({ uri: referenceUri, target } satisfies Table<ReferenceTarget>, ["uri", "target"]);

const referenceTargets: Read = (value, name) => {
    const targets = listOf(referenceTarget)(value as unknown as ReferenceTarget[], name);
    if (new Set(targets.map(({ uri }) => uri)).size < targets.length) {
        throw new TypeError(`${name} can only have one for each uri`);
    }
    return targets as unknown as typeof value;
};

const VERIFICATION_OPTIONS = { signature: signatureSelector, references: referenceTargets, externalContent } satisfies Table<VerificationOptions>;

/** The options of a Verifier, except the key, which has rules of its own. */
export const verifierOptions = object(
    { ...VERIFICATION_SETTINGS, key: value => value },
    [],
    allOf(VERIFICATION_OPTIONS, "is for one document, so it can't be given to a Verifier")
);

/** The options for one document. */
export const verificationOptions = object(VERIFICATION_OPTIONS, [], allOf({ ...VERIFICATION_SETTINGS, key: 0 }, "can only be given to the Verifier"));

/** The options of a function that verifies a single signature, which are both of the others in one object. */
export const verifyOptions = object({ ...VERIFICATION_SETTINGS, ...VERIFICATION_OPTIONS, key: value => value });

/** Leaves externalContent to the Verifier, which copies it. */
const optionsToSplit = object({ ...VERIFICATION_SETTINGS, ...VERIFICATION_OPTIONS, externalContent: value => value, key: value => value });

/** Reads the options of a function that verifies a single signature. @returns those of a Verifier, and those for the document */
export function splitVerifyOptions<OfVerifier extends VerificationSettings>(
    options: OfVerifier & VerificationOptions
): [OfVerifier, VerificationOptions] {
    const { signature, references, externalContent, ...ofVerifier } = optionsToSplit(options, "");
    const ofDocument = { signature, references, externalContent } satisfies Record<keyof VerificationOptions, unknown>;
    return [ofVerifier as unknown as OfVerifier, ofDocument];
}

export const canonicalizeOptions = object(
    {
        algorithm: text,
        element: elementSelector,
        inclusiveNamespaces: listOf(text),
        idAttributes: listOf(idAttribute),
        allowDtd: flag,
        limits
    } satisfies Table<CanonicalizeOptions>,
    ["algorithm"]
);

export const listOptions = object({ allowDtd: flag, limits } satisfies Table<ListOptions>);

/** @param table those of an `ElementName`, and maybe others */
const elementName = (table: Readonly<Record<string, Read>>): Read => named(object(table, ["localName"]), oneNamespace);

const ELEMENT_NAME = { localName: text, namespaceUri: unread } satisfies Table<ElementName>;

/** What `requireSigned` takes. */
export const expectedElements = listOf(elementName({ ...ELEMENT_NAME, mayOmit: listOf(elementName(ELEMENT_NAME)) } satisfies Table<ExpectedElement>));

/** Throws for what can't be a document, such as a promise of one. */
export function checkDocument(xml: string | Uint8Array): void {
    if (typeof xml !== "string" && !(xml instanceof Uint8Array)) {
        throw new TypeError("The XML must be a string or a Uint8Array");
    }
}

/** A copy of the bytes of a document, or its string. */
export function snapshotDocument(xml: string | Uint8Array): string | Uint8Array {
    checkDocument(xml);
    return typeof xml === "string" ? xml : new Uint8Array(xml);
}

/** Calls the function now, so that it sees the options as they are, but only throws its error when the result is being read. */
export function throwWhenRead<Chunk>(createStream: () => AsyncGenerator<Chunk>): AsyncGenerator<Chunk> {
    try {
        return createStream();
    } catch (error) {
        return failingStream(error);
    }
}

// oxlint-disable-next-line eslint/require-yield
async function* failingStream(error: unknown): AsyncGenerator<never> {
    throw error;
}
