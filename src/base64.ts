import { decodeBase64 } from "./bytes.ts";
import { XmlSignatureError } from "./errors.ts";

const latin1 = new TextDecoder("latin1");

/** Streaming base64 decoder. Skips white space and rejects all other invalid characters. */
export class Base64Decoder {
    private readonly consume: (chunk: Uint8Array) => void;
    /** An incomplete group of four characters. */
    private rest = "";
    private isPadded = false;

    constructor(consume: (chunk: Uint8Array) => void) {
        this.consume = consume;
    }

    write(chunk: Uint8Array): void {
        const text = this.rest + latin1.decode(chunk).replace(/[ \t\r\n]+/g, "");
        const whole = text.length - (text.length % 4);
        this.rest = text.slice(whole);
        if (whole > 0) {
            this.decode(text.slice(0, whole));
        }
    }

    finish(): void {
        if (this.rest !== "") {
            throw new XmlSignatureError("What the base64 transform is applied to is not valid base64: it is incomplete");
        }
    }

    /** @param text complete groups of four characters, all in Latin-1 */
    private decode(text: string): void {
        const decoded = this.isPadded ? undefined : decodeGroups(text);
        if (!decoded) {
            throw new XmlSignatureError("What the base64 transform is applied to is not valid base64");
        }
        this.isPadded = text.endsWith("=");
        this.consume(decoded);
    }
}

/** @returns undefined if `text` is not valid */
function decodeGroups(text: string): Uint8Array | undefined {
    // atob() skips a form feed as white space
    if (text.includes("\f")) {
        return undefined;
    }
    try {
        return decodeBase64(text);
    } catch {
        return undefined;
    }
}
