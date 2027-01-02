import { createPrivateKey, createPublicKey, createSecretKey, KeyObject, X509Certificate } from "node:crypto";
import { decodeBase64, hasCertificate } from "./bytes.ts";
import { readPem, toCertificates } from "./certificates.ts";
import type { CertificateInput } from "./certificates.ts";
import type { KeyOptions, KeyOptionsOrLookup } from "./key-info.ts";
import { checkRsaKey, rsaKeyIn } from "./key-value.ts";
import { isSignatureValid, keyProblem, nodeHash } from "./node-crypto.ts";
import { readPublicKey } from "./node-key-value.ts";
import type { KeyReaders, KeyTools } from "./trust.ts";

/** A public key, or a certificate with it. */
export type PublicKeyInput = KeyObject | CertificateInput;

/** A private key, as a KeyObject, PEM or PKCS #8 in DER. */
export type PrivateKeyInput = KeyObject | string | Uint8Array;

/** An HMAC secret, as a KeyObject or its bytes. */
export type SecretInput = KeyObject | Uint8Array;

/** Who may have signed, said in one way: only `trustedCertificates` and `trustedKeys` can be combined. */
export type KnownKey = KeyOptions<PublicKeyInput, SecretInput, CertificateInput>;

/** That, or a function that looks it up by what KeyInfo says. `verifyXml` doesn't accept a promise from it, but the other functions do. */
export type KeySource = KeyOptionsOrLookup<KnownKey>;

export const keyReaders: KeyReaders<KeyObject, X509Certificate, PublicKeyInput, SecretInput, CertificateInput> = {
    readPublicKey(input) {
        const certificate = certificateOf(input);
        // findKey can return a certificate from KeyInfo
        return certificate ? { key: checkedKey(certificate.publicKey), certificate } : { key: checkedKey(toPublicKey(input)) };
    },
    readTrustedKeys: toPublicKeys,
    readSecret: toSecretKey,
    readCertificates: toCertificates
};

export const keyTools: KeyTools<KeyObject, X509Certificate> = {
    parseCertificate: bytes => new X509Certificate(bytes),
    keyOf: certificate => checkedKey(certificate.publicKey),
    readKeyValue: readPublicKey,
    verify: (method, key, data, signature) => keyProblem(method.algorithm, key) ?? isSignatureValid(method, key, data, signature),
    isSameKey: (key, trusted) => isSameKey(key, trusted),
    // every RSA key has a modulusLength; without one, it would be rejected as too small
    /* node:coverage ignore next 2 */
    rsaBits: ({ asymmetricKeyType, asymmetricKeyDetails }) =>
        asymmetricKeyType?.startsWith("rsa") ? (asymmetricKeyDetails?.modulusLength ?? 0) : undefined,
    isSignedBy: (certificate, key) => certificate.verify(key),
    der: derOf,
    hash: (name, data) => nodeHash(name).update(data).digest()
};

/** Cache of the certificates in DER, because encoding one takes longer than comparing it. */
const encoded = new WeakMap<X509Certificate, Uint8Array<ArrayBuffer>>();

/**
 * A certificate in DER. Not its `raw`, which is always the same Buffer: whoever has the certificate, also from a result, can change that. Nor
 * its own toString(), which a subclass can have for something else.
 */
export function derOf(certificate: X509Certificate): Uint8Array<ArrayBuffer> {
    let der = encoded.get(certificate);
    if (!der) {
        der = decodeBase64(X509Certificate.prototype.toString.call(certificate).replace(/-----[A-Z ]+-----/g, ""));
        encoded.set(certificate, der);
    }
    return der;
}

/** For a result: the certificate, or a new one if its `raw` was changed, which then wouldn't be what was verified. */
export function withOriginalBytes(certificate: X509Certificate): X509Certificate {
    const der = derOf(certificate);
    return certificate.raw.equals(der) ? certificate : new X509Certificate(der);
}

/**
 * The certificate that was given as a public key, if it is one. If PEM has both a certificate and a key, only the certificate counts. Throws
 * if it can't be read.
 */
function certificateOf(input: PublicKeyInput): X509Certificate | undefined {
    if (input instanceof KeyObject || input instanceof X509Certificate) {
        return input instanceof X509Certificate ? input : undefined;
    }
    const pem = readPem(input);
    if (pem !== undefined) {
        return hasCertificate(pem) ? new X509Certificate(pem) : undefined;
    }
    try {
        return new X509Certificate(input);
    } catch {
        // a public key in DER, or createPublicKey() says what is wrong
        return undefined;
    }
}

export function toPublicKey(input: PublicKeyInput): KeyObject {
    if (input instanceof KeyObject) {
        if (input.type === "secret") {
            throw new TypeError("A secret is not a public key");
        }
        return input.type === "private" ? createPublicKey(input) : input;
    }
    if (input instanceof X509Certificate) {
        return input.publicKey;
    }
    const publicKey = () => createPublicKey(readPem(input) ?? { key: Buffer.from(input as Uint8Array), format: "der", type: "spki" });
    return certificateOf(input)?.publicKey ?? publicKey();
}

/** The keys of all certificates in PEM, so that none of a bundle is left out, or the only key of anything else. */
function toPublicKeys(input: PublicKeyInput): KeyObject[] {
    const pem = input instanceof KeyObject || input instanceof X509Certificate ? undefined : readPem(input);
    const keys = pem !== undefined && hasCertificate(pem) ? toCertificates(pem).map(({ publicKey }) => publicKey) : [toPublicKey(input)];
    return keys.map(checkedKey);
}

/**
 * Whether two public keys are the same. Both have to be checked. equals() leaves an error in OpenSSL for keys of different types, or if only one
 * of them is on a curve that has a name, and the next createPrivateKey() would throw it.
 */
function isSameKey(key: KeyObject, other: KeyObject): boolean {
    const type = key.asymmetricKeyType;
    return type === other.asymmetricKeyType && (type !== "ec" || curveOf(key) === curveOf(other)) && key.equals(other);
}

/** The same for all curves without a name. */
const curveOf = (key: KeyObject) => key.asymmetricKeyDetails?.namedCurve;

/** Whether the key of a certificate verifies what the private key that belongs to this one signs with an algorithm, which it can be used for. */
export function belongsTo(key: KeyObject, certificate: X509Certificate, algorithm: string): boolean {
    let own: KeyObject;
    try {
        own = checkedKey(certificate.publicKey);
    } catch {
        // OpenSSL has read the other one, and can verify with it
        return false;
    }
    if (keyProblem(algorithm, own) !== undefined) {
        return false;
    }
    if (own.asymmetricKeyType === key.asymmetricKeyType) {
        return isSameKey(own, key);
    }
    // only one of them is restricted to RSASSA-PSS
    const [numbers, others] = [own, key].map(rsa => rsaKeyIn(new Uint8Array(rsa.export({ format: "der", type: "spki" }))));
    return numbers.n === others.n && numbers.e === others.e;
}

export function toPrivateKey(input: PrivateKeyInput): KeyObject {
    if (input instanceof KeyObject) {
        if (input.type !== "private") {
            throw new TypeError(`A ${input.type} key is not a private key${input.type === "secret" ? "; for HMAC, use the option secret" : ""}`);
        }
        return input;
    }
    return createPrivateKey(readPem(input) ?? { key: Buffer.from(input as Uint8Array), format: "der", type: "pkcs8" });
}

export function toSecretKey(input: SecretInput): KeyObject {
    const key = input instanceof Uint8Array ? createSecretKey(input) : input;
    if (!(key instanceof KeyObject) || key.type !== "secret" || key.symmetricKeySize === 0) {
        throw new TypeError("The secret must be the bytes of one, not empty, or a secret KeyObject");
    }
    return key;
}

/** Cache of the keys that can be used, because exporting one to find that out takes longer than comparing it. */
const checked = new WeakSet<KeyObject>();

/** Throws if a public key can't be used. Call before asking for the details of one that isn't from a private key, or verifying with it. */
export function checkedKey(key: KeyObject): KeyObject {
    if (!checked.has(key)) {
        const type = key.asymmetricKeyType;
        if (type === "ec") {
            // fails for the point at infinity, with which verify() crashes Node.js 22
            key.export({ type: "spki", format: "der" });
        } else if (type?.startsWith("rsa")) {
            checkRsaKey(new Uint8Array(key.export({ type: "spki", format: "der" })));
        }
        checked.add(key);
    }
    return key;
}
