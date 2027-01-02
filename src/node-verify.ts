import type { Hash, KeyObject, X509Certificate } from "node:crypto";
import { Budget } from "./budget.ts";
import type { Limits } from "./limits.ts";
import { toError, XmlSignatureError } from "./errors.ts";
import { KeyLookupError } from "./key-info.ts";
import { keyReaders, keyTools, withOriginalBytes } from "./keys.ts";
import type { KeySource } from "./keys.ts";
import { asBuffer } from "./node-bytes.ts";
import { nodeHash } from "./node-crypto.ts";
import { PendingOutput } from "./output.ts";
import { checkDocument, snapshotDocument, splitVerifyOptions, verificationOptions, verifierOptions } from "./snapshot.ts";
import { StreamSource } from "./stream.ts";
import type { XmlStream } from "./stream.ts";
import { findSigner, readTrust, run, runNow } from "./trust.ts";
import type { Signer, Trust } from "./trust.ts";
import type { SignatureUri } from "./uris.ts";
import { prepareStreamVerification, prepareVerification, withContent } from "./verify.ts";
import type { DocumentVerification, StreamVerification, VerificationOptions, VerificationSettings, VerifiedReference } from "./verify.ts";

/** Options of a `Verifier`, for all documents. */
export interface VerifierOptions extends VerificationSettings {
    key: KeySource;
}

export interface VerifyOptions extends VerifierOptions, VerificationOptions {}

/**
 * @param Content what `getSignedContent` of the references returns: a Buffer for a document in memory, which is the default, and an
 *   `AsyncGenerator<Buffer>` for a stream. From a WorkerPool, a `Promise<Buffer>` for a document in memory
 */
export type VerifyResult<Content = Buffer> =
    | {
          valid: true;
          /** What the signature covers. The rest of the document isn't protected by it. */
          references: VerifiedReference<Content>[];
          /**
           * The signing certificate from KeyInfo, the trusted certificate that KeyInfo identifies or has the key of, or the one that was
           * given as the `publicKey`. Undefined if there is none that the option `key` trusts, but only its key. Other results can have the
           * same object, so don't write to its `raw`.
           */
          certificate: X509Certificate | undefined;
          /** The one from KeyInfo with `acceptAnyCertificate`, otherwise undefined. **Anyone can make one with any name.** */
          unverifiedCertificate: X509Certificate | undefined;
          signatureAlgorithm: SignatureUri;
      }
    | { valid: false; error: Error };

/**
 * Verify a signature. **Check `valid` in the result**: anything wrong with the document or the signature is only reported there. Throws for
 * unusable options, and errors of `findKey`.
 *
 * For many documents with the same trusted keys, use a `Verifier`.
 */
export function verifyXml(xml: string | Uint8Array, options: VerifyOptions): VerifyResult<Buffer> {
    const [ofVerifier, ofDocument] = splitVerifyOptions(options);
    return new Verifier(ofVerifier).verifyXml(xml, ofDocument);
}

/** Like `verifyXml`, but `findKey` can return a promise. Everything else still blocks the thread. */
export async function verifyXmlAsync(xml: string | Uint8Array, options: VerifyOptions): Promise<VerifyResult<Buffer>> {
    const [ofVerifier, ofDocument] = splitVerifyOptions(options);
    return new Verifier(ofVerifier).verifyXmlAsync(xml, ofDocument);
}

/**
 * Like `verifyXml`, but without holding the document in memory. It is read twice, and once more for each signed content that you read. Also
 * throws if the stream fails, or doesn't give the same document again.
 */
export async function verifyXmlStream(xml: XmlStream, options: VerifyOptions): Promise<VerifyResult<AsyncGenerator<Buffer>>> {
    const [ofVerifier, ofDocument] = splitVerifyOptions(options);
    return new Verifier(ofVerifier).verifyXmlStream(xml, ofDocument);
}

type Prepared = DocumentVerification<Hash> | StreamVerification<Hash>;

/** Verifies any number of documents, also concurrently, with the same trusted keys, which are only read once. */
export class Verifier {
    private readonly options: VerificationSettings;
    private readonly trust: Trust<KeyObject, X509Certificate>;

    /** Reads all of the options now. Throws if `key` is unusable. */
    constructor(options: VerifierOptions) {
        const { key, ...settings } = verifierOptions(options, "");
        this.options = settings;
        this.trust = readTrust(key, keyReaders);
    }

    /** See the function `verifyXml`. */
    verifyXml(xml: string | Uint8Array, options: VerificationOptions = {}): VerifyResult<Buffer> {
        checkDocument(xml);
        const settings = this.settings(options);
        try {
            const signed = prepareVerification(xml, settings, nodeHash);
            return finish(signed, runNow(this.findSigner(signed)));
        } catch (error) {
            return failure(error);
        }
    }

    /** See the function `verifyXmlAsync`. */
    async verifyXmlAsync(xml: string | Uint8Array, options: VerificationOptions = {}): Promise<VerifyResult<Buffer>> {
        const document = snapshotDocument(xml);
        const settings = this.settings(options);
        try {
            const signed = prepareVerification(document, settings, nodeHash);
            return finish(signed, await run(this.findSigner(signed)));
        } catch (error) {
            return failure(error);
        }
    }

    /** See the function `verifyXmlStream`. */
    async verifyXmlStream(xml: XmlStream, options: VerificationOptions = {}): Promise<VerifyResult<AsyncGenerator<Buffer>>> {
        const source = new StreamSource(xml, this.options);
        const settings = this.settings(options);
        try {
            const signed = await prepareStreamVerification(source, settings, nodeHash);
            const signer = await run(this.findSigner(signed));
            const check = await signed.hashReferences();
            // without the rest, as in `finish`
            const { readContent } = signed;
            const { limits } = this.options;
            const references = check(signed.hashes.map(hash => hash.digest())).map((details, index) =>
                withContent(details, () => streamContent(readContent, index, limits))
            );
            return accept(signed, signer, references);
        } catch (error) {
            // it says nothing about the document
            if (source.failure) {
                // oxlint-disable-next-line typescript/only-throw-error
                throw source.failure.error;
            }
            return failure(error);
        }
    }

    /** Copies the options, because reading the content uses them again later. */
    private settings(options: VerificationOptions): VerificationSettings & VerificationOptions {
        return { ...this.options, ...verificationOptions(options, "") };
    }

    private findSigner(signed: Prepared) {
        return findSigner(this.trust, signed, this.options, keyTools);
    }
}

function finish(signed: DocumentVerification<Hash>, signer: Signer<X509Certificate>): VerifyResult<Buffer> {
    const check = signed.hashReferences();
    // without the rest, which has the KeyInfo and all security tokens
    const { readContent } = signed;
    const references = check(signed.hashes.map(hash => hash.digest())).map((details, index) =>
        withContent(details, () => bufferContent(readContent, index))
    );
    return accept(signed, signer, references);
}

/** @param references whose digests have been checked */
function accept<Content>(
    { method }: Prepared,
    { certificate, unverifiedCertificate, problem }: Signer<X509Certificate>,
    references: VerifiedReference<Content>[]
): VerifyResult<Content> {
    if (problem) {
        throw problem;
    }
    return {
        valid: true,
        references,
        certificate: certificate && withOriginalBytes(certificate),
        // nobody else has it
        unverifiedCertificate,
        signatureAlgorithm: method.algorithm as SignatureUri
    };
}

function bufferContent(readContent: DocumentVerification<Hash>["readContent"], index: number): Buffer {
    const output = new PendingOutput();
    const { hash, check } = readContent(index, output.add);
    check(hash.digest());
    return asBuffer(output.takeAll());
}

async function* streamContent(
    readContent: StreamVerification<Hash>["readContent"],
    index: number,
    limits: Limits | undefined
): AsyncGenerator<Buffer> {
    const output = new PendingOutput(new Budget(limits));
    const { pieces, hash, check } = readContent(index, output.add);
    for await (const _ of pieces) {
        // not yield*, which would replace an error that the reader throws in here
        for (const chunk of output.take()) {
            yield asBuffer(chunk);
        }
    }
    for (const chunk of output.take()) {
        yield asBuffer(chunk);
    }
    check(hash.digest());
}

/** @internal A reference that another thread has verified. */
export interface ReferenceToRead {
    readonly settings: VerificationSettings & VerificationOptions;
    readonly index: number;
    /** The signed digest, which identifies the reference. The key isn't checked again. */
    readonly digest: Uint8Array;
}

/** @internal */
export function readVerifiedContent(xml: string | Uint8Array, { settings, index, digest }: ReferenceToRead): Buffer {
    const signed = prepareVerification(xml, settings, nodeHash);
    checkUnchanged(signed, index, digest);
    return bufferContent(signed.readContent, index);
}

/** @internal */
export async function* streamVerifiedContent(xml: XmlStream, { settings, index, digest }: ReferenceToRead): AsyncGenerator<Buffer> {
    const signed = await prepareStreamVerification(new StreamSource(xml, settings), settings, nodeHash);
    checkUnchanged(signed, index, digest);
    yield* streamContent(signed.readContent, index, settings.limits);
}

function checkUnchanged({ signedDigest }: Prepared, index: number, digest: Uint8Array): void {
    const found = signedDigest(index);
    if (!found || Buffer.compare(found, digest) !== 0) {
        throw new XmlSignatureError("The document was changed after it was verified", { code: "DIGEST_MISMATCH" });
    }
}

function failure(error: unknown): { valid: false; error: Error } {
    if (error instanceof KeyLookupError) {
        throw toError(error.cause);
    }
    return { valid: false, error: toError(error) };
}
