import { base64 } from "./bytes.ts";
import { XmlSignatureError } from "./errors.ts";
import { checkSigningKey, signExternally } from "./external-key.ts";
import { rsaKeyIn } from "./key-value.ts";
import { certificatesOfKey, SignatureBuilder } from "./sign.ts";
import type { PreparedSignature, SignatureOptions, SigningOptions } from "./sign.ts";
import { signatureOptions, signerOptions, snapshotDocument, splitSignOptions, useEach, useOption } from "./snapshot.ts";
import { SIGNATURE } from "./uris.ts";
import { certificates, publicKeyBytes } from "./web-certificates.ts";
import type { CertificateInput, WebCertificate } from "./web-certificates.ts";
import {
    checkKey,
    coordinateSize,
    defaultAlgorithm,
    derBytes,
    digestAll,
    importAsymmetric,
    importedKey,
    operation,
    secretKey,
    verifyValue,
    webHashes
} from "./web-crypto.ts";
import type { SecretInput, SigningKey, WebHash } from "./web-crypto.ts";
import { init } from "./web-parser.ts";
import { isPssKeyFor } from "./x509.ts";

/** Options of a `Signer`, for all documents. */
export type SignerOptions = SigningKey & SigningOptions<CertificateInput>;
export type SignOptions = SignerOptions & SignatureOptions;

/**
 * Sign a document and return it with the signature inserted. For many documents with the same key, use a `Signer`.
 *
 * **A new signature breaks an earlier one** that covers the place where it goes, such as one of the whole document, which is the default. That
 * isn't an error. The README says how a document can have several.
 */
export async function signXml(xml: string | Uint8Array, options: SignOptions): Promise<string> {
    const [ofSigner, ofSignature] = splitSignOptions(options);
    return new Signer(ofSigner).signXml(xml, ofSignature);
}

/** Load the key to sign with, or the public key of an external one. */
function signingKey(options: SignerOptions): () => Promise<CryptoKey> {
    checkSigningKey(options);
    const name = "sign" in options ? "publicKey" : "secret" in options ? "secret" : "privateKey";
    const load = useOption(name, options, readSigningKey);
    return () => useOption(name, options, load);
}

function readSigningKey(options: SignerOptions): () => Promise<CryptoKey> {
    const { signatureAlgorithm, keyInfo } = options;
    const { privateKey, secret } = options as Partial<{ privateKey: CryptoKey | string | Uint8Array; secret: SecretInput }>;
    const extractable = !!keyInfo?.keyValue;
    const given = (key: CryptoKey) => {
        if (extractable && !key.extractable) {
            throw new TypeError("it has to be extractable for keyInfo.keyValue");
        }
        return async () => key;
    };
    if ("sign" in options) {
        const { publicKey } = options;
        if (typeof publicKey === "string" || publicKey instanceof Uint8Array) {
            const bytes = publicKeyBytes(publicKey);
            return () => importAsymmetric(bytes, "spki", signatureAlgorithm, extractable);
        }
        return given(checkKey(publicKey, "public", "verify"));
    }
    if (secret !== undefined) {
        if (keyInfo?.keyValue) {
            throw new XmlSignatureError("A secret can't be put into a KeyValue");
        }
        const getKey = secretKey(secret, "sign");
        return () => getKey(signatureAlgorithm ?? SIGNATURE.HMAC_SHA256);
    }
    if (typeof privateKey === "string" || privateKey instanceof Uint8Array) {
        const bytes = derBytes(privateKey, "PRIVATE KEY");
        return () => importAsymmetric(bytes, "pkcs8", signatureAlgorithm, extractable);
    }
    return given(checkKey(privateKey!, "private", "sign"));
}

/** The options of an external key, if there is one. */
function externalKey(options: SignerOptions) {
    return "sign" in options ? { sign: options.sign, dsaEncoding: options.dsaEncoding } : undefined;
}

async function setup(
    options: SigningOptions<unknown>,
    loadKey: () => Promise<CryptoKey>,
    external: ReturnType<typeof externalKey>,
    certificates: readonly WebCertificate[]
) {
    const key = await loadKey();
    const uri = options.signatureAlgorithm ?? defaultAlgorithm(key);
    const algorithm = operation(uri, key, true);
    const keyValue = options.keyInfo?.keyValue ? await crypto.subtle.exportKey("jwk", key) : undefined;
    const builder = new SignatureBuilder(
        options,
        uri,
        certificates.map(({ raw }) => raw),
        keyValue
    );
    // the key may not be extractable, so only a signature shows whether one of them belongs to it
    const { candidates, problem } = certificatesOfKey(certificates, options.keyInfo?.x509Data);
    let unchecked = key.type === "secret" ? [] : candidates;
    async function sign<Result>({ hashes, signedInfo }: PreparedSignature<WebHash, Result>): Promise<Result> {
        const { data, insert } = signedInfo((await digestAll(hashes)).map(base64));
        const value = external
            ? await signExternally(external, uri, data, coordinateSize(key), value => crypto.subtle.verify(algorithm, key, value, data))
            : new Uint8Array(await crypto.subtle.sign(algorithm, key, data));
        if (unchecked.length > 0 && !(await hasSigner(unchecked, uri, data, value))) {
            throw new XmlSignatureError(problem);
        }
        unchecked = [];
        return insert(base64(value));
    }
    return { builder, sign };
}

/** Whether the key of one of the certificates verifies a signature. */
async function hasSigner(
    certificates: readonly WebCertificate[],
    algorithm: string,
    data: Uint8Array<ArrayBuffer>,
    value: Uint8Array<ArrayBuffer>
): Promise<boolean> {
    for (const { key, spki } of certificates) {
        let usable: CryptoKey | undefined;
        try {
            // Web Crypto doesn't take a key that is only for RSASSA-PSS, but other verifiers do
            usable = await (isPssKeyFor(algorithm, spki) ? importedKey(rsaKeyIn(spki)) : key).get(algorithm);
        } catch {
            // Web Crypto has read the key that signs
            continue;
        }
        if (usable && (await verifyValue({ algorithm }, usable, data, value))) {
            return true;
        }
    }
    return false;
}

/** Signs any number of documents, also concurrently, with the same key, which is only imported once. */
export class Signer {
    private readonly prepare: () => ReturnType<typeof setup>;
    private ready?: ReturnType<typeof setup>;

    /**
     * Copies the options. Some unusable keys, and certificates that don't belong to the key, are only an error with the first document, because
     * that imports them.
     */
    constructor(given: SignerOptions) {
        const options = signerOptions(given, "");
        const loadKey = signingKey(options);
        const external = externalKey(options);
        const ofKeyInfo = useEach("keyInfo.certificates", options.keyInfo?.certificates, certificates);
        this.prepare = () => setup(options, loadKey, external, ofKeyInfo);
    }

    /** See the function `signXml`. */
    async signXml(xml: string | Uint8Array, options: SignatureOptions = {}): Promise<string> {
        const document = snapshotDocument(xml);
        const signature = signatureOptions(options, "");
        const { objects = [], keyInfo } = signature;
        const added = [keyInfo?.xml ?? "", ...objects.map(object => (typeof object === "string" ? object : object.xml))];
        const { builder, sign } = await this.load();
        return sign(builder.prepare(document, signature, webHashes([document, ...added], builder.options.limits)));
    }

    private async load() {
        await init();
        return (this.ready ??= this.prepare());
    }
}
