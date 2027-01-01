import { notAllowed, XmlSignatureError } from "./errors.ts";
import { CANONICALIZATION, DIGEST, SIGNATURE } from "./uris.ts";
import type { CanonicalizationUri } from "./uris.ts";

const DIGESTS = new Map<string, string>([
    [DIGEST.SHA1, "SHA-1"],
    [DIGEST.SHA256, "SHA-256"],
    [DIGEST.SHA384, "SHA-384"],
    [DIGEST.SHA512, "SHA-512"]
]);

interface SignatureScheme {
    readonly keyType: "rsa" | "ec" | "secret" | "dsa";
    readonly hash: string;
    /** RSASSA-PSS instead of PKCS #1 v1.5, with a salt as long as the hash. */
    readonly pss?: true;
    /** Only for old documents. */
    readonly onlyVerifies?: true;
}

const SIGNATURES = new Map<string, SignatureScheme>([
    [SIGNATURE.RSA_SHA1, { keyType: "rsa", hash: "SHA-1" }],
    [SIGNATURE.RSA_SHA256, { keyType: "rsa", hash: "SHA-256" }],
    [SIGNATURE.RSA_SHA384, { keyType: "rsa", hash: "SHA-384" }],
    [SIGNATURE.RSA_SHA512, { keyType: "rsa", hash: "SHA-512" }],
    [SIGNATURE.RSA_PSS_SHA256, { keyType: "rsa", hash: "SHA-256", pss: true }],
    [SIGNATURE.RSA_PSS_SHA384, { keyType: "rsa", hash: "SHA-384", pss: true }],
    [SIGNATURE.RSA_PSS_SHA512, { keyType: "rsa", hash: "SHA-512", pss: true }],
    [SIGNATURE.ECDSA_SHA1, { keyType: "ec", hash: "SHA-1", onlyVerifies: true }],
    [SIGNATURE.ECDSA_SHA256, { keyType: "ec", hash: "SHA-256" }],
    [SIGNATURE.ECDSA_SHA384, { keyType: "ec", hash: "SHA-384" }],
    [SIGNATURE.ECDSA_SHA512, { keyType: "ec", hash: "SHA-512" }],
    [SIGNATURE.DSA_SHA1, { keyType: "dsa", hash: "SHA-1", onlyVerifies: true }],
    [SIGNATURE.HMAC_SHA1, { keyType: "secret", hash: "SHA-1" }],
    [SIGNATURE.HMAC_SHA256, { keyType: "secret", hash: "SHA-256" }],
    [SIGNATURE.HMAC_SHA384, { keyType: "secret", hash: "SHA-384" }],
    [SIGNATURE.HMAC_SHA512, { keyType: "secret", hash: "SHA-512" }]
]);

/** Output of the hash functions, in bytes. */
const HASH_SIZES: Record<string, number> = { "SHA-1": 20, "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 };

interface CanonicalizationMethod {
    readonly version: "1.0" | "1.1" | "exclusive";
    readonly withComments: boolean;
}

const CANONICALIZATIONS = new Map<string, CanonicalizationMethod>([
    [CANONICALIZATION.C14N, { version: "1.0", withComments: false }],
    [CANONICALIZATION.C14N_WITH_COMMENTS, { version: "1.0", withComments: true }],
    [CANONICALIZATION.C14N_11, { version: "1.1", withComments: false }],
    [CANONICALIZATION.C14N_11_WITH_COMMENTS, { version: "1.1", withComments: true }],
    [CANONICALIZATION.EXCLUSIVE_C14N, { version: "exclusive", withComments: false }],
    [CANONICALIZATION.EXCLUSIVE_C14N_WITH_COMMENTS, { version: "exclusive", withComments: true }]
]);

/** Minimum for signing, and for verifying without `allowRsa1024` (https://www.w3.org/TR/xmldsig-core1/#sec-PKCS1). */
export const MIN_RSA_BITS = 2048;

/** Minimum for verifying with `allowRsa1024`. */
export const MIN_LEGACY_RSA_BITS = 1024;

export interface SignatureMethod {
    readonly algorithm: string;
    /** HMACOutputLength in bits, if the HMAC is truncated. */
    readonly hmacOutputLength?: number | undefined;
    /** Accept RSA keys of 1024 to 2047 bits. */
    readonly allowRsa1024?: boolean | undefined;
}

/** Reject an RSA key below the minimum size. @param bits size of the modulus */
export function rejectSmallKey({ algorithm, allowRsa1024 }: SignatureMethod, bits = 0): void {
    if (findScheme(algorithm).keyType === "rsa" && bits < (allowRsa1024 ? MIN_LEGACY_RSA_BITS : MIN_RSA_BITS)) {
        const message = `A signature by an RSA key of ${bits} bits is not accepted`;
        throw bits >= MIN_LEGACY_RSA_BITS ? notAllowed(`${message} unless allowRsa1024 is set`) : new XmlSignatureError(message);
    }
}

export function rejectSha1(algorithm: string): void {
    if ((DIGESTS.get(algorithm) ?? SIGNATURES.get(algorithm)?.hash) === "SHA-1") {
        throw notAllowed(`${algorithm} is not accepted; SHA-1 is broken and has to be allowed with allowSha1`);
    }
}

/** Undefined if the algorithm isn't supported. */
export const findDigestName = (algorithm: string): string | undefined => DIGESTS.get(algorithm);

export function digestName(algorithm: string): string {
    const name = findDigestName(algorithm);
    if (!name) {
        throw new XmlSignatureError(`Unsupported digest algorithm: ${algorithm}`);
    }
    return name;
}

export function findScheme(algorithm: string): SignatureScheme {
    const scheme = SIGNATURES.get(algorithm);
    if (!scheme) {
        throw new XmlSignatureError(`Unsupported signature algorithm: ${algorithm}`);
    }
    return scheme;
}

export function rejectOldAlgorithm(algorithm: string): void {
    if (findScheme(algorithm).onlyVerifies) {
        throw new XmlSignatureError(`${algorithm} is only supported for verifying`);
    }
}

/** Size of the hash that a signature algorithm uses, in bytes. */
export function hashSize(algorithm: string): number {
    return HASH_SIZES[findScheme(algorithm).hash];
}

/** The algorithm for a type of key with the given hash, or undefined if there is none. */
export function findAlgorithm(keyType: SignatureScheme["keyType"], hash: string, pss = false): string | undefined {
    for (const [algorithm, scheme] of SIGNATURES) {
        if (scheme.keyType === keyType && scheme.hash === hash && !!scheme.pss === pss) {
            return algorithm;
        }
    }
    return undefined;
}

/** The default algorithm for an EC key. @param curve name in node:crypto or Web Crypto */
export function defaultEcAlgorithm(curve: string | undefined): string {
    switch (curve) {
        case "P-384":
        case "secp384r1":
            return SIGNATURE.ECDSA_SHA384;
        case "P-521":
        case "secp521r1":
            return SIGNATURE.ECDSA_SHA512;
        default:
            return SIGNATURE.ECDSA_SHA256;
    }
}

export function isHmac(algorithm: string): boolean {
    return findScheme(algorithm).keyType === "secret";
}

export function isCanonicalization(algorithm: string): algorithm is CanonicalizationUri {
    return CANONICALIZATIONS.has(algorithm);
}

/** Whether an algorithm takes InclusiveNamespaces. */
export function isExclusive(algorithm: string): boolean {
    return CANONICALIZATIONS.get(algorithm)?.version === "exclusive";
}

export function canonicalizationMethod(algorithm: string): CanonicalizationMethod {
    const method = CANONICALIZATIONS.get(algorithm);
    if (!method) {
        throw new XmlSignatureError(`Unsupported canonicalization algorithm: ${algorithm}`);
    }
    return method;
}
