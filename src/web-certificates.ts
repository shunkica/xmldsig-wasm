import { decodeUtf8, hasCertificate, hex, splitCertificates } from "./bytes.ts";
import { DerSequence } from "./der.ts";
import type { CertificateFields } from "./trust.ts";
import { derBytes, importedKey } from "./web-crypto.ts";
import type { VerificationKey } from "./web-crypto.ts";
import { isCa, readCertificateSignature, readExtensions, readName, takeFields } from "./x509.ts";
import type { CertificateSignature } from "./x509.ts";

/** A PEM string or DER bytes. In a list, PEM can also have several, such as a chain. */
export type CertificateInput = string | Uint8Array;

/** The certificate that was given as a public key, if it is one, in PEM. That can also have a key, which doesn't count then. */
export const certificateOf = (input: unknown) => (typeof input === "string" && hasCertificate(input) ? certificate(input) : undefined);

/** The SubjectPublicKeyInfo of a public key as PEM or DER, or of a certificate as PEM. */
export const publicKeyBytes = (input: string | Uint8Array): Uint8Array<ArrayBuffer> => certificateOf(input)?.spki ?? derBytes(input, "PUBLIC KEY");

function readTime(validity: DerSequence): string {
    const tag = validity.tag;
    let text = decodeUtf8(validity.take(tag));
    if (tag === 0x17 && /^\d{12}Z$/.test(text)) {
        text = (Number(text.slice(0, 2)) < 50 ? "20" : "19") + text;
    } else if (tag !== 0x18 || !/^\d{14}Z$/.test(text)) {
        throw new TypeError("Invalid certificate date");
    }
    const [year, month, day, hour, minute, second] = [text.slice(0, 4), ...text.slice(4).match(/../g)!].map(Number);
    const date = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
    if (date.toISOString().replace(/\D/g, "").slice(0, 14) + "Z" !== text) {
        throw new TypeError("Invalid certificate date");
    }
    return date.toISOString();
}

/** A certificate as far as it is read here, with the same fields as an X509Certificate of node:crypto. */
export interface WebCertificate extends CertificateFields {
    readonly raw: Uint8Array<ArrayBuffer>;
    readonly spki: Uint8Array<ArrayBuffer>;
    readonly key: VerificationKey;
}

/** What doesn't matter unless the certificate is that of a CA, or issued by one, is never an error here. */
export function certificate(input: CertificateInput): WebCertificate {
    const raw = derBytes(input, "CERTIFICATE");
    const outer = new DerSequence(raw);
    const fields = outer.enter();
    const tbs = fields.enter();
    fields.take(0x30);
    fields.take(0x03);
    if (outer.tag !== undefined || fields.tag !== undefined) {
        throw new TypeError("Trailing data in X.509 certificate");
    }
    const { issuer, subject, spki, ...others } = takeFields(tbs);
    const validity = new DerSequence(others.validity);
    const [validFrom, validTo] = [readTime(validity), readTime(validity)];
    return { raw, spki, key: importedKey(spki), validFrom, validTo, subject: nameOf(subject), issuer: nameOf(issuer), ca: canIssue(tbs) };
}

const signatures = new WeakMap<WebCertificate, Promise<CertificateSignature>>();

/**
 * How a certificate was signed. Fails if that can't be read. Cached, also if it fails, because it is asked for each trusted CA with the name
 * of the issuer.
 */
export function signatureOf(certificate: WebCertificate): Promise<CertificateSignature> {
    let signature = signatures.get(certificate);
    if (!signature) {
        signature = (async () => readCertificateSignature(certificate.raw))();
        signatures.set(certificate, signature);
    }
    return signature;
}

/** A malformed name is only the same as the same bytes. */
function nameOf(name: Uint8Array<ArrayBuffer>): string {
    try {
        return readName(name);
    } catch {
        return `#${hex(name)}`;
    }
}

function canIssue(rest: DerSequence): boolean {
    try {
        return isCa(readExtensions(rest));
    } catch {
        return false;
    }
}

export const certificates = (input: CertificateInput) => (typeof input === "string" ? splitCertificates(input) : [input]).map(certificate);
