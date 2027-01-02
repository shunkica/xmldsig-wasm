import { findScheme } from "./algorithms.ts";
import { concat, withoutZeros } from "./bytes.ts";
import { DerSequence } from "./der.ts";
import { XmlSignatureError } from "./errors.ts";

export interface SignatureRequest {
    /** The URI of the signature algorithm, one of `SIGNATURE`. */
    algorithm: string;
    /** The hash function that it applies to the data: "SHA-1", "SHA-256", "SHA-384" or "SHA-512". */
    hash: string;
}

/** A private key that only something else can use, such as a smart card, an HSM or a cloud service. */
export interface ExternalKey<PublicKey> {
    /** The public key, or a certificate with it. Every signature is verified with it before it goes into a document. */
    publicKey: PublicKey;
    /**
     * Sign `data`, and return the signature value. The data isn't hashed yet: if a device or service wants the hash, compute it with
     * `request.hash`. For RSA-PSS, use a salt as long as the hash. Errors are passed on.
     */
    sign: (data: Uint8Array<ArrayBuffer>, request: SignatureRequest) => Uint8Array | Promise<Uint8Array>;
    /** How `sign` returns ECDSA signatures: r and s concatenated, which is the default, or in DER. */
    dsaEncoding?: "ieee-p1363" | "der";
}

/** What a key that isn't an `ExternalKey` can't have. So a whole key pair isn't accepted either. */
export interface NotExternal {
    publicKey?: never;
    dsaEncoding?: never;
}

/** Throws unless exactly one of `privateKey`, `secret` and `sign` is given, and the others only with `sign`. */
export function checkSigningKey(options: {
    privateKey?: unknown;
    secret?: unknown;
    sign?: unknown;
    publicKey?: unknown;
    dsaEncoding?: unknown;
}): void {
    const { privateKey, secret, sign, publicKey, dsaEncoding } = options;
    if ([privateKey, secret, sign].filter(key => key !== undefined).length !== 1) {
        throw new TypeError("Signing needs either a privateKey, a secret or a sign function");
    }
    if (sign !== undefined && (typeof sign !== "function" || publicKey === undefined)) {
        throw new TypeError("sign has to be a function, and needs the publicKey that belongs to it");
    }
    if (sign === undefined && (publicKey !== undefined || dsaEncoding !== undefined)) {
        throw new TypeError(`${publicKey === undefined ? "dsaEncoding" : "publicKey"} is only for a sign function`);
    }
    if (dsaEncoding !== undefined && dsaEncoding !== "ieee-p1363" && dsaEncoding !== "der") {
        throw new TypeError('dsaEncoding has to be "ieee-p1363" or "der"');
    }
}

/**
 * Have an external key sign.
 *
 * @param coordinateSize size of r and of s for ECDSA, in bytes
 * @param isValid verifies the signature value with the public key
 */
export async function signExternally(
    { sign, dsaEncoding }: Omit<ExternalKey<unknown>, "publicKey">,
    algorithm: string,
    data: Uint8Array<ArrayBuffer>,
    coordinateSize: number | undefined,
    isValid: (value: Uint8Array<ArrayBuffer>) => boolean | Promise<boolean>
): Promise<Uint8Array<ArrayBuffer>> {
    const returned: unknown = await sign(new Uint8Array(data), { algorithm, hash: findScheme(algorithm).hash });
    if (!(returned instanceof Uint8Array)) {
        throw new TypeError("sign has to return the signature value as a Uint8Array");
    }
    const bytes = new Uint8Array(returned);
    const value = dsaEncoding === "der" && coordinateSize !== undefined ? concatenated(bytes, coordinateSize) : bytes;
    if (!(await isValid(value))) {
        throw new XmlSignatureError(
            "The value that sign returned is not a signature of the data by the publicKey" +
                (coordinateSize !== undefined && dsaEncoding !== "der" && value[0] === 0x30 && value.length !== 2 * coordinateSize
                    ? '; it looks like DER, which needs dsaEncoding: "der"'
                    : "")
        );
    }
    return value;
}

/**
 * Convert an ECDSA signature from DER, a SEQUENCE of two INTEGERs, to r and s with leading zeros. Unlike `concatenatedNumbers` in src/x509.ts,
 * this also reads what isn't strictly DER: numbers with more zeros at the start than needed, or without the one that keeps them positive, and
 * lengths in the long form where the short one is enough. A device or service may write them, and the public key verifies the result anyway.
 */
function concatenated(der: Uint8Array<ArrayBuffer>, size: number): Uint8Array<ArrayBuffer> {
    try {
        const outer = new DerSequence(der);
        const integers = outer.enter();
        const numbers = [integers.take(0x02), integers.take(0x02)].map(withoutZeros);
        if (outer.tag === undefined && integers.tag === undefined && numbers.every(({ length }) => length <= size)) {
            return concat(numbers.flatMap(number => [new Uint8Array(size - number.length), number]));
        }
    } catch {
        // it isn't DER
    }
    throw new XmlSignatureError("The value that sign returned is not an ECDSA signature in DER");
}
