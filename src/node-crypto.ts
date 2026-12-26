import { constants, createECDH, createHash, createHmac, sign, timingSafeEqual, verify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { defaultEcAlgorithm, findScheme, hashSize, MIN_RSA_BITS, rejectOldAlgorithm } from "./algorithms.ts";
import type { SignatureMethod } from "./algorithms.ts";
import { XmlSignatureError } from "./errors.ts";
import { SIGNATURE } from "./uris.ts";

const PKCS1 = { padding: constants.RSA_PKCS1_PADDING };
const PSS = { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST };
/** r and s concatenated, not in DER. */
const R_AND_S = { dsaEncoding: "ieee-p1363" } as const;

/** The key types of node:crypto, and their names in messages. */
const KEY_TYPES = { rsa: "an RSA key", ec: "an EC key", dsa: "a DSA key", secret: "a secret" };

/** Also at least half of the hash (https://www.w3.org/TR/xmldsig-core1/#sec-SignatureMethod). */
const MIN_HMAC_BITS = 80;

/** The names of node:crypto that BoringSSL supports as well: sha1, sha256, sha384 and sha512. */
function nodeHashName(name: string): string {
    return name.toLowerCase().replace("-", "");
}

export function nodeHash(name: string) {
    return createHash(nodeHashName(name));
}

function keyType(key: KeyObject): string {
    return key.asymmetricKeyType ?? key.type;
}

/**
 * Why a key can't be used with an algorithm, or undefined if it can. node:crypto doesn't check all of this: it uses the key's own algorithm
 * or hash for MGF1, or a public key as the secret of an HMAC.
 */
export function keyProblem(algorithm: string, key: KeyObject): string | undefined {
    const scheme = findScheme(algorithm);
    const type = keyType(key);
    if (type === scheme.keyType || (type === "rsa-pss" && scheme.pss && allowsHash(key, algorithm))) {
        return undefined;
    }
    if (type !== "rsa-pss" || scheme.keyType !== "rsa") {
        return `${algorithm} needs ${KEY_TYPES[scheme.keyType]}, not ${type}`;
    }
    const { hashAlgorithm, mgf1HashAlgorithm, saltLength } = key.asymmetricKeyDetails!;
    const restrictions = hashAlgorithm ? ` with ${hashAlgorithm}, ${mgf1HashAlgorithm} for MGF1, and a salt of at least ${saltLength} bytes` : "";
    return `${algorithm} can't be used with this key, which is only for RSASSA-PSS${restrictions}`;
}

/** Whether the restrictions of an RSASSA-PSS key, if it has any, allow an algorithm: its hash, also for MGF1, and a salt as long as that. */
function allowsHash({ asymmetricKeyDetails = {} }: KeyObject, algorithm: string): boolean {
    const { hashAlgorithm, mgf1HashAlgorithm, saltLength = 0 } = asymmetricKeyDetails;
    const hash = nodeHashName(findScheme(algorithm).hash);
    return hashAlgorithm === undefined || (hashAlgorithm === hash && mgf1HashAlgorithm === hash && saltLength <= hashSize(algorithm));
}

function signatureScheme(algorithm: string, key: KeyObject) {
    const scheme = findScheme(algorithm);
    const problem = keyProblem(algorithm, key);
    if (problem !== undefined) {
        throw new XmlSignatureError(problem);
    }
    const options = scheme.keyType === "rsa" ? (scheme.pss ? PSS : PKCS1) : R_AND_S;
    return { keyType: scheme.keyType, hash: nodeHashName(scheme.hash), options };
}

export function defaultSignatureAlgorithm(key: KeyObject): string {
    switch (keyType(key)) {
        case "ec":
            return defaultEcAlgorithm(key.asymmetricKeyDetails?.namedCurve);
        case "secret":
            return SIGNATURE.HMAC_SHA256;
        case "rsa-pss": {
            const { RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512 } = SIGNATURE;
            const isUsable = (algorithm: string) => keyProblem(algorithm, key) === undefined;
            return [RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512].find(isUsable) ?? RSA_PSS_SHA256;
        }
        default:
            return SIGNATURE.RSA_SHA256;
    }
}

/** Throw if a key, or the private key that belongs to it, can't be used to sign with an algorithm. */
export function checkSigningAlgorithm(algorithm: string, key: KeyObject) {
    const scheme = signatureScheme(algorithm, key);
    rejectOldAlgorithm(algorithm);
    const bits = key.asymmetricKeyDetails?.modulusLength;
    if (scheme.keyType === "rsa" && (bits === undefined || bits < MIN_RSA_BITS)) {
        throw new XmlSignatureError(`Signing needs an RSA key of at least ${MIN_RSA_BITS} bits, not ${bits}`);
    }
    return scheme;
}

export function createSignature(algorithm: string, key: KeyObject, data: Uint8Array): Buffer {
    const { keyType, hash, options } = checkSigningAlgorithm(algorithm, key);
    return keyType === "secret" ? createHmac(hash, key).update(data).digest() : sign(hash, data, { key, ...options });
}

/** Size of r and of s in the signatures of an EC key, in bytes, or undefined for other keys. */
export function coordinateSize(key: KeyObject): number | undefined {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    // an uncompressed point has one byte before its coordinates
    return curve === undefined ? undefined : (createECDH(curve).generateKeys().length - 1) / 2;
}

export function isSignatureValid(method: SignatureMethod, key: KeyObject, data: Uint8Array, signature: Uint8Array): boolean {
    const { keyType, hash, options } = signatureScheme(method.algorithm, key);
    if (keyType === "secret") {
        const expected = truncate(createHmac(hash, key).update(data).digest(), method);
        return signature.length === expected.length && timingSafeEqual(signature, expected);
    }
    return verify(hash, data, { key, ...options }, signature);
}

/** Apply HMACOutputLength. Rejects short values (CVE-2009-0217). */
function truncate(hmac: Buffer, { algorithm, hmacOutputLength: bits = hmac.length * 8 }: SignatureMethod): Buffer {
    if (bits % 8 !== 0 || bits < Math.max(MIN_HMAC_BITS, hmac.length * 4) || bits > hmac.length * 8) {
        throw new XmlSignatureError(`An HMACOutputLength of ${bits} is not accepted for ${algorithm}`);
    }
    return hmac.subarray(0, bits / 8);
}
