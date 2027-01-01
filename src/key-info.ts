import type { Budget } from "./budget.ts";
import { XmlSignatureError } from "./errors.ts";
import { readKeyValue } from "./key-value.ts";
import type { PublicJwk } from "./key-value.ts";
import { base64Content, certificateElements, childrenNamed, getAlgorithm, isNamed, onlyChild, textContent, tryRead } from "./signature.ts";
import type { Fragment, IdentifierElements, SecurityTokens } from "./signature.ts";
import { date, flag, listOf, material, method, object } from "./snapshot.ts";
import type { Read } from "./snapshot.ts";
import { NAMESPACES } from "./uris.ts";

/**
 * What a KeyInfo says about the key. **Anyone can write this**: only use it to find a key or certificate that you already trust. What is
 * missing or can't be read is left out. More certificates than `limits.maxCertificates` are an error, and so are more serial numbers, names or
 * anything else of one kind that identifies them. So are several tokens that it can refer to, unless it has certificates itself: then no token
 * is used.
 */
export interface KeyInfoDetails {
    /**
     * Those in DER that `trustedCertificates` tries: from X509Data, and from a SecurityTokenReference that has one or points to a
     * BinarySecurityToken, if that is a single certificate. Only a token is checked for that, so the others can be anything in base64.
     */
    certificates: Uint8Array<ArrayBuffer>[];
    keyNames: string[];
    /** The issuer as it was written, usually in the form of RFC 4514, and the serial number in decimal. */
    issuerSerials: { issuerName: string; serialNumber: string }[];
    subjectNames: string[];
    /** The SubjectKeyIdentifier extension of the certificate. */
    subjectKeyIds: Uint8Array<ArrayBuffer>[];
    /** SHA-1 of the certificate in DER, from a SecurityTokenReference. */
    thumbprints: Uint8Array<ArrayBuffer>[];
    /** Other hashes of the certificate in DER, from X509Digest. The algorithm is usually one of `DIGEST`. */
    digests: { algorithm: string; value: Uint8Array<ArrayBuffer> }[];
    /**
     * The public key in a KeyValue. Undefined if there is none, if it can't be read, and for a DSA key. It isn't checked, so importing it can
     * fail.
     */
    keyValue: PublicJwk | undefined;
}

/**
 * Finds the key for a signature.
 *
 * @param signatureAlgorithm one of `SIGNATURE`
 * @returns the key to verify it with, or undefined to reject the signature. Errors are passed on.
 */
export type FindKey<Key> = (keyInfo: KeyInfoDetails, signatureAlgorithm: string) => Key | undefined | Promise<Key | undefined>;

/** The ways in which the option `key` says who may have signed. It takes one, or both of `TRUSTED`. */
const KEY_SOURCES = ["findKey", "publicKey", "secret", "trustedCertificates", "trustedKeys", "acceptAnyCertificate"] as const;
const TRUSTED: readonly string[] = ["trustedCertificates", "trustedKeys"];

type KeyOption = (typeof KEY_SOURCES)[number] | keyof ValidityOptions;

/** When the certificates that `key` accepts have to be valid. */
export interface ValidityOptions {
    /** Whether the validity period of the signing certificate and of its CA is checked. Default: true. */
    checkValidity?: boolean;
    /**
     * The time at which both had to be valid. Default: now. Take it from your own records, such as when you received the document, and never
     * from the document: whoever has the key of an expired certificate can write any date into that.
     */
    validAt?: Date;
}

/**
 * One of the `Keys`, without the options that only the others have. Doesn't accept an X509Certificate either, which has a `publicKey` and a
 * `validTo`.
 */
export type OneKey<Keys> = Keys extends unknown ? Keys & { [Name in Exclude<KeyOption | "validTo", keyof Keys>]?: never } : never;

/** Who may have signed, said in one way: only `trustedCertificates` and `trustedKeys` can be combined. */
export type KeyOptions<PublicKeyInput, SecretInput, CertificateInput> = OneKey<
    /** This key, or that of this certificate, whose validity period is checked then. KeyInfo is ignored. */
    | ({ publicKey: PublicKeyInput } & ValidityOptions)
    /** This HMAC secret. KeyInfo is ignored. Whoever can verify such a signature can also make one. */
    | { secret: SecretInput }
    /**
     * The certificate in KeyInfo, if it is one of these, was issued directly by one of them, or has one of `trustedKeys`. Without a
     * certificate, the one of these that KeyInfo identifies by its serial number, SubjectKeyIdentifier or hash, or a KeyValue, if it is one
     * of `trustedKeys` or the key of one of these. Add certificates that are renewed, even if they keep their key.
     *
     * **Any of these that is marked as a CA can issue others, with any name.** `openssl req -x509` marks certificates that way by default.
     */
    | ({ trustedCertificates: readonly CertificateInput[]; trustedKeys?: readonly PublicKeyInput[] } & ValidityOptions)
    | ({ trustedCertificates?: readonly CertificateInput[]; trustedKeys: readonly PublicKeyInput[] } & ValidityOptions)
    /**
     * Any certificate in KeyInfo. Only shows that the document wasn't changed after it was signed, **not who signed it**. The certificate is
     * the `unverifiedCertificate` of the result.
     */
    | ({ acceptAnyCertificate: true } & ValidityOptions)
>;

/** Those, or `findKey`, which looks up one of them by what KeyInfo says. */
export type KeyOptionsOrLookup<Known> = Known | OneKey<{ findKey: FindKey<Known> }>;

/**
 * Throws unless `key` is an object that says in at most one way who may have signed, as `OneKey` has it for the compiler. An option
 * that is undefined counts as missing, and so does `acceptAnyCertificate: false`.
 */
function checkKeySource(key: unknown): void {
    if (typeof key !== "object" || key === null) {
        throw new TypeError("Verifying needs the option key, an object such as { trustedCertificates: [certificate] }");
    }
    // an X509Certificate also has a publicKey, but nothing would check its validity period
    if ("validTo" in key) {
        throw new TypeError("key can't be a certificate; use { trustedCertificates: [certificate] }, which also checks its validity period");
    }
    const options = key as Partial<Record<KeyOption, unknown>>;
    const [first, ...others] = KEY_SOURCES.filter(name => options[name] !== undefined && options[name] !== false);
    const other = others.find(name => !(TRUSTED.includes(first) && TRUSTED.includes(name)));
    if (other) {
        throw new TypeError(`key can't have both ${first} and ${other}: only trustedCertificates and trustedKeys can be combined`);
    }
    const { checkValidity, validAt } = options;
    const validity = validityOption(options);
    if (validity && first === "findKey") {
        throw new TypeError(`${validity} has to be in what findKey returns, not next to it`);
    }
    if (validity && first === "secret") {
        throw new TypeError(`${validity} has no effect with secret: only a certificate has a validity period`);
    }
    if (validAt !== undefined && checkValidity === false) {
        throw new TypeError("validAt has no effect if checkValidity is false");
    }
}

const validityOption = ({ checkValidity, validAt }: Partial<Record<keyof ValidityOptions, unknown>>) =>
    checkValidity !== undefined ? "checkValidity" : validAt !== undefined ? "validAt" : undefined;

/** Throws if there are any. Call for a `publicKey` that isn't a certificate, with which they have no effect. */
export function rejectValidityOptions(options: ValidityOptions): void {
    const validity = validityOption(options);
    if (validity) {
        throw new TypeError(`${validity} has no effect with publicKey, unless that is a certificate: a key alone has no validity period`);
    }
}

const keyOptions = object({
    findKey: method,
    publicKey: material("a public key or a certificate"),
    secret: material("a secret"),
    trustedCertificates: listOf(material("a certificate")),
    trustedKeys: listOf(material("a public key or a certificate")),
    acceptAnyCertificate: flag,
    checkValidity: flag,
    validAt: date
} satisfies Record<KeyOption, Read>);

/** Checks and copies the option `key`, or what `findKey` returned. */
export function readKeySource<Key extends object>(key: Key): Key {
    checkKeySource(key);
    return keyOptions(key, "key");
}

/** Without those that can't be read: a key can be found by the others. */
const readAll = <Content>(fragments: readonly Fragment[], read: (fragment: Fragment) => Content | undefined, budget: Budget): Content[] =>
    fragments.map(fragment => tryRead(fragment, read, budget)).filter(content => content !== undefined);

const text = (fragment: Fragment) => textContent(fragment).trim();

/** What a KeyInfo says about a certificate that it may not have. */
type CertificateIdentifiers = Pick<KeyInfoDetails, "issuerSerials" | "subjectKeyIds" | "thumbprints" | "digests">;

/** What can be looked for in a list of certificates. */
export function readIdentifiers({ issuerSerials, subjectKeyIds, thumbprints, digests }: IdentifierElements, budget: Budget): CertificateIdentifiers {
    const issuerSerial = (fragment: Fragment) => ({
        issuerName: text(onlyChild(fragment, "X509IssuerName")),
        serialNumber: text(onlyChild(fragment, "X509SerialNumber"))
    });
    const digest = (fragment: Fragment) => ({ algorithm: getAlgorithm(fragment), value: base64Content(fragment) });
    return {
        issuerSerials: readAll(issuerSerials, issuerSerial, budget),
        // X509SKI can be empty, for a certificate without the extension
        subjectKeyIds: readAll(subjectKeyIds, base64Content, budget),
        thumbprints: readAll(thumbprints, base64Content, budget),
        digests: readAll(digests, digest, budget)
    };
}

/** @param tokens of the document. KeyInfo can also refer to another kind of token, such as a UsernameToken or a SAML assertion. */
export function describeKeyInfo(keyInfo: Fragment | undefined, budget: Budget, tokens: SecurityTokens): KeyInfoDetails {
    if (!keyInfo) {
        return {
            certificates: [],
            keyNames: [],
            issuerSerials: [],
            subjectNames: [],
            subjectKeyIds: [],
            thumbprints: [],
            digests: [],
            keyValue: undefined
        };
    }
    const { elements, additional, identifiers } = certificateElements(keyInfo, tokens, budget);
    const certificate = (fragment: Fragment) =>
        isNamed(fragment.element, "BinarySecurityToken", NAMESPACES.wsse) ? tokens.certificateIn(fragment) : base64Content(fragment);
    const [keyValue] = childrenNamed(keyInfo, "KeyValue");
    return {
        certificates: readAll([...elements, ...additional], certificate, budget),
        keyNames: readAll(childrenNamed(keyInfo, "KeyName"), text, budget),
        subjectNames: readAll(identifiers.subjectNames, text, budget),
        ...readIdentifiers(identifiers, budget),
        keyValue: keyValue && tryRead(keyValue, readKeyValue, budget)
    };
}

/** Wraps an error of `findKey`, or of what it returned. Throw its `cause`. */
export class KeyLookupError extends Error {
    constructor(cause: unknown) {
        super("findKey failed", { cause });
    }
}

export const noKeyFound = (): XmlSignatureError => new XmlSignatureError("findKey has no key for the signature", { code: "UNTRUSTED_KEY" });
