import type { Hash, KeyObject } from "node:crypto";
import { toCertificates } from "./certificates.ts";
import type { CertificateInput } from "./certificates.ts";
import { XmlSignatureError } from "./errors.ts";
import { checkSigningKey, signExternally } from "./external-key.ts";
import type { ExternalKey as GenericExternalKey, NotExternal } from "./external-key.ts";
import { belongsTo, checkedKey, derOf, toPrivateKey, toPublicKey, toSecretKey } from "./keys.ts";
import type { PrivateKeyInput, PublicKeyInput, SecretInput } from "./keys.ts";
import { asBuffer } from "./node-bytes.ts";
import { checkSigningAlgorithm, coordinateSize, createSignature, defaultSignatureAlgorithm, isSignatureValid, nodeHash } from "./node-crypto.ts";
import { certificatesOfKey, SignatureBuilder } from "./sign.ts";
import type { PreparedSignature, SignatureOptions, SigningOptions } from "./sign.ts";
import { signatureOptions, signerOptions, snapshotDocument, splitSignOptions, throwWhenRead, useEach, useOption } from "./snapshot.ts";
import { StreamSource } from "./stream.ts";
import type { XmlStream } from "./stream.ts";

export type SigningKey =
    /** An RSA key of at least 2048 bits, which can be one for RSASSA-PSS, or an EC key. */
    | ({ privateKey: PrivateKeyInput } & NotExternal)
    /** For HMAC. Whoever can verify the signature can also make one. */
    | ({ secret: SecretInput } & NotExternal);

/** A private key that only something else can use, such as a smart card, an HSM or a cloud service. */
export type ExternalKey = GenericExternalKey<PublicKeyInput>;

/** Options of a `Signer`, for all documents. */
export type SignerOptions = (SigningKey | ExternalKey) & SigningOptions<CertificateInput>;

export type SignOptions = SigningKey & SigningOptions<CertificateInput> & SignatureOptions;

/** Options of `signXmlAsync` and `signXmlStream`, which also accept an `ExternalKey`. */
export type AsyncSignOptions = SignerOptions & SignatureOptions;

/**
 * Sign a document and return it with the signature inserted. For many documents with the same key, use a `Signer`.
 *
 * **A new signature breaks an earlier one** that covers the place where it goes, such as one of the whole document, which is the default. That
 * isn't an error. The README says how a document can have several.
 */
export function signXml(xml: string | Uint8Array, options: SignOptions): string {
    const [ofSigner, ofSignature] = splitSignOptions(options);
    return new Signer(ofSigner).signXml(xml, ofSignature);
}

/** Like `signXml`, but also accepts an `ExternalKey`. Only its `sign` function is awaited: everything else still blocks the thread. */
export async function signXmlAsync(xml: string | Uint8Array, options: AsyncSignOptions): Promise<string> {
    const [ofSigner, ofSignature] = splitSignOptions(options);
    return new Signer(ofSigner).signXmlAsync(xml, ofSignature);
}

/**
 * Sign a document without holding it in memory. It is read twice. As with `signXml`, a new signature can break an earlier one.
 *
 * All errors, also in the options, are thrown while you read the result, possibly after the first chunk. Delete what you have written then.
 */
export function signXmlStream(xml: XmlStream, options: AsyncSignOptions): AsyncGenerator<Buffer> {
    return throwWhenRead(() => {
        const [ofSigner, ofSignature] = splitSignOptions(options);
        return new Signer(ofSigner).signXmlStream(xml, ofSignature);
    });
}

/** Signs any number of documents, also concurrently, with the same key, which is only read once. */
export class Signer {
    private readonly builder: SignatureBuilder;
    /** The public key, if there is an `external` one. */
    private readonly key: KeyObject;
    private readonly external: Omit<ExternalKey, "publicKey"> | undefined;

    /** Reads all of the options now. Throws if the key or a certificate is unusable. */
    constructor(given: SignerOptions) {
        const options = signerOptions(given, "");
        checkSigningKey(options);
        this.key = readSigningKey(options);
        this.external = "sign" in options ? { sign: options.sign, dsaEncoding: options.dsaEncoding } : undefined;
        const { keyValue, x509Data } = options.keyInfo ?? {};
        const certificates = useEach("keyInfo.certificates", options.keyInfo?.certificates, toCertificates);
        if (keyValue && this.key.type === "secret") {
            throw new XmlSignatureError("A secret can't be put into a KeyValue");
        }
        if (keyValue && this.key.asymmetricKeyType === "rsa-pss") {
            throw new XmlSignatureError("An RSASSA-PSS key can't be put into a KeyValue");
        }
        this.builder = new SignatureBuilder(
            options,
            options.signatureAlgorithm ?? defaultSignatureAlgorithm(this.key),
            certificates.map(derOf),
            keyValue ? toPublicKey(this.key).export({ format: "jwk" }) : undefined
        );
        // now, so that a key that can't sign is an error before a document is read, or the function of an external key is called
        checkSigningAlgorithm(this.builder.signatureAlgorithm, this.key);
        if (certificates.length > 0 && this.key.type !== "secret") {
            const publicKey = toPublicKey(this.key);
            const { candidates, problem } = certificatesOfKey(certificates, x509Data);
            if (!candidates.some(certificate => belongsTo(publicKey, certificate, this.builder.signatureAlgorithm))) {
                throw new XmlSignatureError(problem);
            }
        }
    }

    /** See the function `signXml`. */
    signXml(xml: string | Uint8Array, options: SignatureOptions = {}): string {
        if (this.external) {
            throw new TypeError("signXml can't wait for a sign function; use signXmlAsync");
        }
        const { data, insert } = digest(this.builder.prepare(xml, signatureOptions(options, ""), nodeHash));
        return insert(createSignature(this.builder.signatureAlgorithm, this.key, data).toString("base64"));
    }

    /** See the function `signXmlAsync`. */
    async signXmlAsync(xml: string | Uint8Array, options: SignatureOptions = {}): Promise<string> {
        return this.sign(this.builder.prepare(snapshotDocument(xml), signatureOptions(options, ""), nodeHash));
    }

    /** See the function `signXmlStream`. */
    signXmlStream(xml: XmlStream, options: SignatureOptions = {}): AsyncGenerator<Buffer> {
        return throwWhenRead(() => this.signStream(xml, signatureOptions(options, "")));
    }

    private async *signStream(xml: XmlStream, options: SignatureOptions): AsyncGenerator<Buffer> {
        const prepared = await this.builder.prepareStream(new StreamSource(xml, this.builder.options), options, nodeHash);
        for await (const chunk of await this.sign(prepared)) {
            yield asBuffer(chunk);
        }
    }

    private async sign<Result>(prepared: PreparedSignature<Hash, Result>): Promise<Result> {
        const { data, insert } = digest(prepared);
        const { external, key } = this;
        const { signatureAlgorithm: algorithm } = this.builder;
        const value = external
            ? await signExternally(external, algorithm, data, coordinateSize(key), value => isSignatureValid({ algorithm }, key, data, value))
            : createSignature(algorithm, key, data);
        return insert(asBuffer(value).toString("base64"));
    }
}

function digest<Result>({ hashes, signedInfo }: PreparedSignature<Hash, Result>) {
    return signedInfo(hashes.map(hash => hash.digest("base64")));
}

function readSigningKey(options: SigningKey | ExternalKey): KeyObject {
    const { privateKey, secret, publicKey } = options as Partial<{ privateKey: PrivateKeyInput; secret: SecretInput; publicKey: PublicKeyInput }>;
    if (secret !== undefined) {
        return useOption("secret", secret, toSecretKey);
    }
    if (privateKey !== undefined) {
        return useOption("privateKey", privateKey, toPrivateKey);
    }
    return useOption("publicKey", publicKey!, input => checkedKey(toPublicKey(input)));
}
