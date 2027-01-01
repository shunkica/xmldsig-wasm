const encoder = new TextEncoder();
// Only the document reader strips a byte order mark. Inside XML, U+FEFF is data.
const decoder = new TextDecoder("utf-8", { ignoreBOM: true });

export function utf8(text: string): Uint8Array<ArrayBuffer> {
    return encoder.encode(text);
}

export function decodeUtf8(bytes: Uint8Array): string {
    return decoder.decode(bytes);
}

export function concat(chunks: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
    const bytes = new Uint8Array(chunks.reduce((size, chunk) => size + chunk.length, 0));
    let offset = 0;
    for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.length;
    }
    return bytes;
}

export const equalBytes = (bytes: Uint8Array, others: Uint8Array): boolean =>
    bytes.length === others.length && bytes.every((byte, i) => byte === others[i]);

/** A number without the zeros at the start. Keeps one for the number 0. */
export function withoutZeros(number: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
    const start = number.findIndex(byte => byte !== 0);
    return number.subarray(start === -1 ? number.length - 1 : start);
}

export const hex = (bytes: Uint8Array): string => Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");

export function base64(bytes: Uint8Array): string {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 8192) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
    }
    return btoa(binary);
}

export function decodeBase64(text: string): Uint8Array<ArrayBuffer> {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

/** The start of a certificate in PEM, also under the other names that OpenSSL reads. */
const CERTIFICATE_START = /-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----/g;

/** Whether PEM has a certificate. Unlike `test`, `search` always starts at the beginning. */
export const hasCertificate = (pem: string): boolean => pem.search(CERTIFICATE_START) !== -1;

/**
 * The certificates of a PEM bundle, each as PEM with what follows it, or the text itself if it doesn't have several. One that is incomplete is
 * also in the result, so that reading it fails instead of leaving it out.
 */
export function splitCertificates(pem: string): string[] {
    const starts = [...pem.matchAll(CERTIFICATE_START)].map(({ index }) => index);
    return starts.length > 1 ? starts.map((start, i) => pem.slice(start, starts[i + 1])) : [pem];
}

const EMPTY = new Uint8Array();

/** Joins pieces as they come. Many small ones would each take more memory than their bytes. */
export class ByteBuffer {
    private buffer = EMPTY;
    private length = 0;

    /** @param piece is copied */
    add(piece: Uint8Array): void {
        const length = this.length + piece.length;
        if (length > this.buffer.length) {
            const larger = new Uint8Array(Math.max(length, 2 * this.buffer.length));
            larger.set(this.bytes);
            this.buffer = larger;
        }
        this.buffer.set(piece, this.length);
        this.length = length;
    }

    get bytes(): Uint8Array {
        return this.buffer.subarray(0, this.length);
    }
}
