import { X509Certificate } from "node:crypto";
import { splitCertificates } from "./bytes.ts";

/** A certificate as an object, PEM or DER. In a list, PEM can also have several, such as a chain or a bundle of CAs. */
export type CertificateInput = X509Certificate | string | Uint8Array;

/** The PEM in a string or bytes, or undefined for DER. */
export function readPem(input: string | Uint8Array): string | undefined {
    const text = typeof input === "string" ? input : Buffer.from(input).toString("latin1");
    return typeof input === "string" || text.includes("-----BEGIN ") ? text : undefined;
}

export function toCertificates(input: CertificateInput): X509Certificate[] {
    if (input instanceof X509Certificate) {
        return [input];
    }
    const pem = readPem(input);
    return pem === undefined ? [new X509Certificate(input)] : splitCertificates(pem).map(certificate => new X509Certificate(certificate));
}
