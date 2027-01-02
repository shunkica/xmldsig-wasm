import { isHmac } from "./algorithms.ts";
import { hasCertificate } from "./bytes.ts";
import { signatureMismatch, toError, XmlSignatureError } from "./errors.ts";
import { KeyLookupError } from "./key-info.ts";
import type { KeyOptions, KeyOptionsOrLookup } from "./key-info.ts";
import { readKeyValue } from "./key-value.ts";
import { snapshotDocument, splitVerifyOptions, verificationOptions, verifierOptions } from "./snapshot.ts";
import { findSigner, loadKeys, readTrust, run } from "./trust.ts";
import type { KeyReaders, KeyTools, Trust } from "./trust.ts";
import type { SignatureUri } from "./uris.ts";
import { prepareVerification, withContent } from "./verify.ts";
import type { DocumentVerification, VerificationOptions, VerificationSettings, VerifiedReference } from "./verify.ts";
import { certificate, certificateOf, certificates, publicKeyBytes, signatureOf } from "./web-certificates.ts";
import type { CertificateInput, WebCertificate } from "./web-certificates.ts";
import {
    checkKey,
    digestAll,
    givenKey,
    importedKey,
    isIssuedBy,
    isSamePublicKey,
    matchesAlgorithm,
    secretKey,
    verifyValue,
    webHashes
} from "./web-crypto.ts";
import type { PublicKeyInput, SecretInput, VerificationKey, WebHash } from "./web-crypto.ts";
import { init } from "./web-parser.ts";

/** Who may have signed, said in one way: only `trustedCertificates` and `trustedKeys` can be combined. */
export type KnownKey = KeyOptions<PublicKeyInput, SecretInput, CertificateInput>;

/** That, or a function that looks it up by what KeyInfo says. */
export type KeySource = KeyOptionsOrLookup<KnownKey>;

/** Options of a `Verifier`, for all documents. */
export interface VerifierOptions extends VerificationSettings {
    key: KeySource;
}

export interface VerifyOptions extends VerifierOptions, VerificationOptions {}

/** All of the content at once, because Web Crypto can't digest in parts. */
type SignedContent = Promise<Uint8Array<ArrayBuffer>>;

export type VerifyResult =
    | {
          valid: true;
          /** What the signature covers. The rest of the document isn't protected by it. */
          references: VerifiedReference<SignedContent>[];
          /**
           * In DER: the signing certificate from KeyInfo, the trusted certificate that KeyInfo identifies or has the key of, or the one that
           * was given as the `publicKey`. Undefined if there is none that the option `key` trusts, but only its key.
           */
          certificate: Uint8Array | undefined;
          /** The one from KeyInfo with `acceptAnyCertificate`, otherwise undefined. **Anyone can make one with any name.** */
          unverifiedCertificate: Uint8Array | undefined;
          signatureAlgorithm: SignatureUri;
      }
    | { valid: false; error: Error };

/**
 * Verify a signature. **Check `valid` in the result**: anything wrong with the document or the signature is only reported there. Rejects for
 * unusable options, for errors of `findKey`, and if the WebAssembly module can't be loaded.
 *
 * For many documents with the same trusted keys, use a `Verifier`.
 */
export async function verifyXml(xml: string | Uint8Array, options: VerifyOptions): Promise<VerifyResult> {
    const [ofVerifier, ofDocument] = splitVerifyOptions(options);
    return new Verifier(ofVerifier).verifyXml(xml, ofDocument);
}

const keyReaders: KeyReaders<VerificationKey, WebCertificate, PublicKeyInput, SecretInput, CertificateInput> = {
    readPublicKey(input) {
        const certificate = certificateOf(input);
        return certificate ? { key: certificate.key, certificate } : { key: readPublicKey(input) };
    },
    readTrustedKeys(input) {
        // the keys of all certificates in PEM, so that none of a bundle is left out
        if (typeof input === "string" && hasCertificate(input)) {
            return certificates(input).map(({ key }) => key);
        }
        const key = readPublicKey(input);
        if (input instanceof CryptoKey && !input.extractable) {
            throw new TypeError("it has to be extractable, because the key in KeyInfo is compared with it");
        }
        return [key];
    },
    readSecret(input) {
        const getKey = secretKey(input, "verify");
        return {
            async get(uri) {
                if (!isHmac(uri)) {
                    throw signatureMismatch(`${uri} needs a public key, not a secret`);
                }
                const key = await getKey(uri);
                return matchesAlgorithm(uri, key) ? key : undefined;
            },
            load: async () => undefined
        };
    },
    readCertificates: certificates
};

const readPublicKey = (input: PublicKeyInput): VerificationKey =>
    typeof input === "string" || input instanceof Uint8Array ? importedKey(publicKeyBytes(input)) : givenKey(checkKey(input, "public", "verify"));

/** In DER, with a modulus and an exponent of 16384 bits, the most that Node.js verifies with. */
const MAX_KEY = 5000;

const keyTools: KeyTools<VerificationKey, WebCertificate> = {
    parseCertificate: certificate,
    keyOf({ spki, key }) {
        if (spki.length > MAX_KEY) {
            throw new TypeError("it is too large");
        }
        return key;
    },
    readKeyValue(element) {
        const jwk = readKeyValue(element);
        if (!jwk) {
            throw new XmlSignatureError("Web Crypto does not support DSA");
        }
        return importedKey(jwk);
    },
    load: key => key.load(),
    async verify(method, key, data, signature) {
        const usable = await key.get(method.algorithm);
        return usable ? verifyValue(method, usable, data, signature) : `The key's algorithm does not match ${method.algorithm}`;
    },
    async isSameKey(key, trusted, algorithm) {
        // a CryptoKey can be for another hash
        const usable = await trusted.get(algorithm);
        return usable !== undefined && isSamePublicKey((await key.load())!, usable);
    },
    rsaBits: async key => ((await key.load())?.algorithm as Partial<RsaKeyAlgorithm> | undefined)?.modulusLength,
    isSignedBy: async (certificate, key) => isIssuedBy(await signatureOf(certificate), key),
    // a copy of what was given, and results have copies of it
    der: ({ raw }) => raw,
    hash: async (name, data) => new Uint8Array(await crypto.subtle.digest(name, data))
};

type Prepared = DocumentVerification<WebHash>;

/** Verifies any number of documents, also concurrently, with the same trusted keys, which are only imported once. */
export class Verifier {
    private readonly options: VerificationSettings;
    private readonly trust: Trust<VerificationKey, WebCertificate>;

    /** Copies the options. Some unusable keys are only an error with the first document, because that imports them. */
    constructor(options: VerifierOptions) {
        const { key, ...settings } = verifierOptions(options, "");
        this.options = settings;
        this.trust = readTrust(key, keyReaders);
    }

    /** See the function `verifyXml`. */
    async verifyXml(xml: string | Uint8Array, options: VerificationOptions = {}): Promise<VerifyResult> {
        const document = snapshotDocument(xml);
        const settings = { ...this.options, ...verificationOptions(options, "") };
        await init();
        await run(loadKeys(this.trust, keyTools));
        try {
            const signed = prepareVerification(
                document,
                settings,
                webHashes([document, ...(settings.externalContent?.values() ?? [])], settings.limits)
            );
            const { certificate, unverifiedCertificate, problem } = await run(findSigner(this.trust, signed, this.options, keyTools));
            const check = signed.hashReferences();
            const verified = check(await digestAll(signed.hashes));
            // without the rest, which has the KeyInfo and all security tokens
            const { readContent } = signed;
            const references = verified.map((details, index) => withContent(details, async () => bufferContent(readContent, index)));
            if (problem) {
                throw problem;
            }
            return {
                valid: true,
                references,
                certificate: certificate?.raw.slice(),
                unverifiedCertificate: unverifiedCertificate?.raw.slice(),
                signatureAlgorithm: signed.method.algorithm as SignatureUri
            };
        } catch (error) {
            if (error instanceof KeyLookupError) {
                throw toError(error.cause);
            }
            return { valid: false, error: toError(error) };
        }
    }
}

async function bufferContent(readContent: Prepared["readContent"], index: number): SignedContent {
    const { hash, check } = readContent(index);
    const content = hash.take();
    check(await hash.digest(content));
    return content;
}
