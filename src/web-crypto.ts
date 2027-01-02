import { defaultEcAlgorithm, findAlgorithm, findScheme, hashSize, MIN_RSA_BITS, rejectOldAlgorithm } from "./algorithms.ts";
import type { SignatureMethod } from "./algorithms.ts";
import { Budget } from "./budget.ts";
import { concat, decodeBase64 } from "./bytes.ts";
import { XmlSignatureError } from "./errors.ts";
import type { ExternalKey as GenericExternalKey, NotExternal } from "./external-key.ts";
import { checkRsaKey, CURVES } from "./key-value.ts";
import type { PublicJwk } from "./key-value.ts";
import type { Limits } from "./limits.ts";
import { SIGNATURE } from "./uris.ts";
import { concatenatedNumbers, isOrdinaryKey } from "./x509.ts";
import type { CertificateSignature } from "./x509.ts";

/** How much may be buffered for a document, as a multiple of its size, in addition to what a Budget allows for any. */
const MAX_GROWTH = 4;

/**
 * Creates the hashes for a document. They buffer all of the data, because Web Crypto can't hash in parts, and throw if that is too much:
 * exclusive canonicalization can make a document hundreds of times larger.
 *
 * @param inputs the document, and the XML that goes into the signature or the files outside of the document
 */
export function webHashes(inputs: readonly (string | Uint8Array)[], limits: Limits | undefined): (name: string) => WebHash {
    const budget = new Budget(limits);
    budget.keep(-MAX_GROWTH * inputs.reduce((size, { length }) => size + length, 0));
    return name => webHash(name, budget);
}

export type WebHash = ReturnType<typeof webHash>;

function webHash(name: string, budget: Budget) {
    const chunks: Uint8Array[] = [];
    /** Returns everything so far, and releases it. */
    function take() {
        const data = concat(chunks);
        chunks.length = 0;
        budget.keep(-data.length);
        return data;
    }
    return {
        update(chunk: Uint8Array) {
            budget.keep(chunk.length);
            chunks.push(new Uint8Array(chunk));
        },
        take,
        async digest(data = take()) {
            return new Uint8Array(await crypto.subtle.digest(name, data));
        }
    };
}

/** Digests one after the other to save memory, because each needs two more copies of its content. */
export async function digestAll(hashes: readonly WebHash[]): Promise<Uint8Array[]> {
    const digests: Uint8Array[] = [];
    for (const hash of hashes) {
        digests.push(await hash.digest());
    }
    return digests;
}

/** The bytes of PEM, or a copy of those of DER. */
export function derBytes(input: string | Uint8Array, label: string): Uint8Array<ArrayBuffer> {
    if (input instanceof Uint8Array) {
        return new Uint8Array(input);
    }
    if (typeof input !== "string") {
        // new Uint8Array() is empty for an X509Certificate
        throw new TypeError(`Expected PEM with BEGIN ${label}, or DER in a Uint8Array`);
    }
    const match = new RegExp(`-----BEGIN ${label}-----([a-zA-Z0-9+/=\\s]+)-----END ${label}-----`).exec(input);
    if (!match) {
        throw new TypeError(`Expected PEM with BEGIN ${label}`);
    }
    return decodeBase64(match[1]);
}

/** An HMAC secret, as a CryptoKey or its bytes. */
export type SecretInput = CryptoKey | Uint8Array;

/** A public key, as a CryptoKey, PEM or SPKI in DER, or a certificate with it, as PEM. */
export type PublicKeyInput = CryptoKey | string | Uint8Array;

/** A private key that only something else can use, such as a smart card or a cloud service. */
export type ExternalKey = GenericExternalKey<PublicKeyInput>;

export type SigningKey =
    /** An RSA key of at least 2048 bits or an EC key, as a CryptoKey, PEM or PKCS #8 in DER. */
    | ({ privateKey: CryptoKey | string | Uint8Array } & NotExternal)
    /** For HMAC. Whoever can verify the signature can also make one. */
    | ({ secret: SecretInput } & NotExternal)
    | ExternalKey;

const RSA = "RSASSA-PKCS1-v1_5";

function algorithmName(uri: string): string {
    const { keyType, pss } = findScheme(uri);
    switch (keyType) {
        case "secret":
            return "HMAC";
        case "ec":
            return "ECDSA";
        case "rsa":
            return pss ? "RSA-PSS" : RSA;
        default:
            throw new XmlSignatureError(`Web Crypto does not support ${uri}`);
    }
}

export function defaultAlgorithm(key: CryptoKey): string {
    const { name } = key.algorithm;
    if (name === "ECDSA") {
        return defaultEcAlgorithm((key.algorithm as EcKeyAlgorithm).namedCurve);
    }
    // SHA-1 is never the default
    const bound = (key.algorithm as RsaHashedKeyAlgorithm).hash?.name;
    const hash = bound === undefined || bound === "SHA-1" ? "SHA-256" : bound;
    return findAlgorithm(name === "HMAC" ? "secret" : "rsa", hash, name === "RSA-PSS") ?? SIGNATURE.RSA_SHA256;
}

/** Web Crypto binds RSA and HMAC keys to a hash. */
export function matchesAlgorithm(uri: string, key: CryptoKey): boolean {
    const name = algorithmName(uri);
    return key.algorithm.name === name && (name === "ECDSA" || (key.algorithm as RsaHashedKeyAlgorithm).hash.name === findScheme(uri).hash);
}

/** @param isSigning whether the key, or the private key that belongs to it, is to sign */
export function operation(uri: string, key: CryptoKey, isSigning = false): Algorithm | RsaPssParams | EcdsaParams {
    if (!matchesAlgorithm(uri, key)) {
        throw new XmlSignatureError(`The key's algorithm does not match ${uri}`);
    }
    const { name } = key.algorithm;
    const { hash, keyType } = findScheme(uri);
    if (isSigning) {
        rejectOldAlgorithm(uri);
    }
    if (isSigning && keyType === "rsa" && (key.algorithm as RsaKeyAlgorithm).modulusLength < MIN_RSA_BITS) {
        throw new XmlSignatureError(`Signing needs an RSA key of at least ${MIN_RSA_BITS} bits`);
    }
    if (name === "RSA-PSS") {
        return { name, saltLength: hashSize(uri) };
    }
    return name === "ECDSA" ? { name, hash } : { name };
}

/** Size of r and of s in the signatures of an EC key, in bytes, or undefined for other keys. */
export function coordinateSize({ algorithm }: CryptoKey): number | undefined {
    return CURVES.find(({ name }) => name === (algorithm as EcKeyAlgorithm).namedCurve)?.size;
}

export function checkKey(key: CryptoKey, type: KeyType, usage: KeyUsage): CryptoKey {
    if (!(key instanceof CryptoKey) || key.type !== type || !key.usages.includes(usage)) {
        throw new TypeError(`Expected a ${type} CryptoKey with ${usage} usage`);
    }
    if (usage === "verify" && !Object.values(SIGNATURE).some(uri => uri !== SIGNATURE.DSA_SHA1 && matchesAlgorithm(uri, key))) {
        throw new TypeError("The verification key has no supported XML signature algorithm");
    }
    return key;
}

export function secretKey(input: SecretInput, usage: "sign" | "verify"): (uri: string) => Promise<CryptoKey> {
    if (!(input instanceof Uint8Array)) {
        const key = checkKey(input, "secret", usage);
        return async () => key;
    }
    if (input.length === 0) {
        throw new TypeError("The secret must not be empty");
    }
    const bytes = new Uint8Array(input);
    return cachedKey(uri => {
        if (algorithmName(uri) !== "HMAC") {
            throw new XmlSignatureError("A secret needs an HMAC signature algorithm");
        }
        return crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: findScheme(uri).hash }, false, [usage]);
    });
}

function cachedKey<Uri extends string | undefined>(importKey: (uri: Uri) => Promise<CryptoKey>) {
    const keys = new Map<Uri, Promise<CryptoKey>>();
    return (uri: Uri) => {
        let key = keys.get(uri);
        if (!key) {
            key = importKey(uri);
            keys.set(uri, key);
        }
        return key;
    };
}

/** A key that verifies signatures. It is imported once, when it is first needed. */
export interface VerificationKey {
    /** The key for an algorithm, or undefined if it can't be used with that. */
    readonly get: (uri: string) => Promise<CryptoKey | undefined>;
    /** Fails if the key can't be used at all. Gives a public key for any of its algorithms, and undefined for a secret. */
    readonly load: () => Promise<CryptoKey | undefined>;
}

/** The public key in an SPKI or a JWK. One for RSA works for all supported hashes and paddings. */
export function importedKey(source: Uint8Array<ArrayBuffer> | PublicJwk): VerificationKey {
    // extractable, because keys are compared
    const importKey = cachedKey((uri: string | undefined) => importAsymmetric(source, source instanceof Uint8Array ? "spki" : "jwk", uri, true));
    return {
        async get(uri) {
            const key = await importKey(undefined);
            if (matchesAlgorithm(uri, key)) {
                return key;
            }
            return key.algorithm.name === RSA && findScheme(uri).keyType === "rsa" ? importKey(uri) : undefined;
        },
        load: () => importKey(undefined)
    };
}

/** A CryptoKey that the caller has, which is for a single algorithm unless it is for ECDSA. */
export const givenKey = (key: CryptoKey): VerificationKey => ({
    get: async uri => (matchesAlgorithm(uri, key) ? key : undefined),
    load: async () => key
});

const exported = new WeakMap<CryptoKey, Promise<JsonWebKey>>();

/** Cached, because each document is compared with all trusted keys. */
function exportJwk(key: CryptoKey): Promise<JsonWebKey> {
    const jwk = exported.get(key) ?? crypto.subtle.exportKey("jwk", key);
    exported.set(key, jwk);
    return jwk;
}

/** Whether two public keys are the same, whatever algorithms they are for. Both have to be extractable. */
export async function isSamePublicKey(key: CryptoKey, other: CryptoKey): Promise<boolean> {
    const [own, others] = [await exportJwk(key), await exportJwk(other)];
    // members that the type of key doesn't have are undefined in both
    return (["kty", "n", "e", "crv", "x", "y"] as const).every(name => own[name] === others[name]);
}

export async function importAsymmetric(
    source: Uint8Array<ArrayBuffer> | PublicJwk,
    format: "spki" | "pkcs8" | "jwk",
    uri: string | undefined,
    extractable: boolean
): Promise<CryptoKey> {
    const unsupported = () => new TypeError(`Web Crypto can't import this as an RSA or EC key in ${format} format`);
    // Firefox imports a key for RSASSA-PSS like any other for RSA, and ignores what it is restricted to
    if (source instanceof Uint8Array && !isOrdinaryKey(source, format as "spki" | "pkcs8")) {
        throw unsupported();
    }
    if (source instanceof Uint8Array && format === "spki") {
        checkRsaKey(source);
    }
    const usage = format === "pkcs8" ? "sign" : "verify";
    // its overloads want to know which format goes with which source
    const importKey = (algorithm: RsaHashedImportParams | EcKeyImportParams) =>
        crypto.subtle.importKey(format as "spki", source as Uint8Array<ArrayBuffer>, algorithm, extractable, [usage]);
    const name = uri ? algorithmName(uri) : undefined;
    if (name === "HMAC") {
        throw new XmlSignatureError("An HMAC needs a secret");
    }
    if (name !== "ECDSA") {
        try {
            const hash = uri ? findScheme(uri).hash : "SHA-256";
            return await importKey({ name: name ?? RSA, hash });
        } catch (error) {
            if (name) {
                throw error;
            }
        }
    }
    // The curve is encoded in the key, but importKey also requires its name.
    for (const { name: namedCurve } of CURVES) {
        try {
            return await importKey({ name: "ECDSA", namedCurve });
        } catch (error) {
            // NotSupportedError: some browsers don't have all of the curves
            if (!(error instanceof DOMException && (error.name === "DataError" || error.name === "NotSupportedError"))) {
                throw error;
            }
        }
    }
    throw unsupported();
}

/** Whether a CA made the signature of a certificate. Throws if the signature can't be read, or the key can't be used. */
export async function isIssuedBy({ data, algorithm, saltLength, value }: CertificateSignature, { get }: VerificationKey): Promise<boolean> {
    const key = await get(algorithm);
    if (!key) {
        return false;
    }
    const size = coordinateSize(key);
    const signature = size === undefined ? value : concatenatedNumbers(value, size);
    const parameters = operation(algorithm, key);
    return crypto.subtle.verify(saltLength === undefined ? parameters : { ...parameters, saltLength }, key, signature, data);
}

/** Doesn't check the size of the key. */
export async function verifyValue(method: SignatureMethod, key: CryptoKey, data: Uint8Array<ArrayBuffer>, signature: Uint8Array<ArrayBuffer>) {
    const algorithm = operation(method.algorithm, key);
    if (method.hmacOutputLength !== undefined && method.hmacOutputLength !== hashSize(method.algorithm) * 8) {
        throw new XmlSignatureError("Web Crypto does not support truncated HMACs");
    }
    try {
        return await crypto.subtle.verify(algorithm, key, signature, data);
        // Node.js 22 throws if an RSA key is too small for the hash and the salt of RSA-PSS. Browsers and the later versions
        // that are supported return false, and never get here. Another certificate in KeyInfo may have the key.
        /* node:coverage ignore next 6 */
    } catch (error) {
        if (error instanceof DOMException && error.name === "OperationError") {
            return false;
        }
        throw error;
    }
}
