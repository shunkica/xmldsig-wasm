/** Read a single definite-length DER field within its enclosing sequence. */
export class DerSequence {
    private readonly bytes: Uint8Array<ArrayBuffer>;
    private offset = 0;

    constructor(bytes: Uint8Array<ArrayBuffer>) {
        this.bytes = bytes;
    }

    get tag() {
        return this.bytes[this.offset];
    }

    take(tag: number, withHeader = false): Uint8Array<ArrayBuffer> {
        const start = this.offset;
        if (this.tag !== tag) {
            throw new TypeError("Unexpected field in DER");
        }
        let offset = start + 1;
        let size = this.bytes[offset++];
        if (size >= 0x80) {
            const count = size - 0x80;
            if (count === 0 || count > 4 || this.bytes[offset] === 0) {
                throw new TypeError("Invalid DER length");
            }
            size = 0;
            for (let i = 0; i < count; i++) {
                size = size * 256 + this.bytes[offset++];
            }
        }
        this.offset = offset + size;
        if (!(this.offset <= this.bytes.length)) {
            throw new TypeError("Incomplete DER");
        }
        return this.bytes.subarray(withHeader ? start : offset, this.offset);
    }

    /** The fields of the SEQUENCE that comes next. */
    enter(): DerSequence {
        return new DerSequence(this.take(0x30));
    }
}
