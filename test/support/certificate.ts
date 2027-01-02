import { constants, createECDH, createHash, createPrivateKey, privateEncrypt, sign, X509Certificate } from "node:crypto";
import type { KeyObject, SignKeyObjectInput } from "node:crypto";

export const der = (tag: number, ...content: Uint8Array[]): Buffer => {
    const { length } = Buffer.concat(content);
    const bytes = [length >> 16, (length >> 8) & 0xff, length & 0xff].slice(length < 0x100 ? 2 : length < 0x10000 ? 1 : 0);
    const size = length < 0x80 ? bytes : [0x80 + bytes.length, ...bytes];
    return Buffer.concat([Uint8Array.of(tag, ...size), ...content]);
};
/** @param oid its content in hexadecimal */
const algorithm = (oid: string, ...parameters: Uint8Array[]) => der(0x30, der(0x06, Buffer.from(oid, "hex")), ...parameters);
const NULL = der(0x05);

const MD5 = algorithm("2a864886f70d0205", NULL);
const SHA1 = algorithm("2b0e03021a", NULL);
const SHA256 = algorithm("608648016503040201", NULL);
const SHA512 = algorithm("608648016503040203", NULL);
/** RSASSA-PSS-params. @param saltLength undefined to leave it out, which means 20. @param more what follows it */
const pss = (
    hash: Uint8Array,
    saltLength: number | Uint8Array | undefined,
    { maskHash = hash, maskFunction = "2a864886f70d010108" } = {},
    ...more: Uint8Array[]
) => {
    const salt = typeof saltLength === "number" ? Uint8Array.of(saltLength) : saltLength;
    return der(0x30, der(0xa0, hash), der(0xa1, algorithm(maskFunction, maskHash)), ...(salt ? [der(0xa2, der(0x02, salt))] : []), ...more);
};

/** The algorithm in the certificate, the hash or what makes the signature, and options for RSASSA-PSS. */
type CertificateSignature = [
    algorithm: Buffer,
    hash: string | ((data: Uint8Array, key: KeyObject) => Buffer),
    options?: Omit<SignKeyObjectInput, "key">
];

const RSASSA_PSS = "2a864886f70d01010a";

/** @param parameters what the certificate says about it, which can be something else than what is done */
const pssSignature = (hash: string, saltLength: number, ...parameters: Uint8Array[]): CertificateSignature => [
    algorithm(RSASSA_PSS, ...parameters),
    hash,
    { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength }
];

/** RSASSA-PSS with SHA-256. @param claimed the salt length in the parameters, as the content of an INTEGER */
export const pssWithSalt = (saltLength: number, claimed: Uint8Array): CertificateSignature =>
    pssSignature("sha256", saltLength, pss(SHA256, claimed));

const HASHES = { md5: MD5, sha1: SHA1, sha256: SHA256 };

/**
 * RSASSA-PSS with any hash for the mask. node:crypto verifies that, but doesn't sign with MD5 for it.
 * @param mask undefined to leave it out, which means SHA-1
 */
export function pssWithMask(hash: keyof typeof HASHES, mask: keyof typeof HASHES | undefined): CertificateSignature {
    const salt = Buffer.alloc(16, 1);
    const parameters = mask
        ? pss(HASHES[hash], salt.length, { maskHash: HASHES[mask] })
        : der(0x30, der(0xa0, HASHES[hash]), der(0xa2, der(0x02, Uint8Array.of(salt.length))));
    return [algorithm(RSASSA_PSS, parameters), (data, key) => signPss(data, key, hash, mask ?? "sha1", salt)];
}

/** RFC 8017, sections 8.1.1 and 9.1.1, for a key whose size is a multiple of 8 bits. */
function signPss(data: Uint8Array, key: KeyObject, hash: string, maskHash: string, salt: Uint8Array): Buffer {
    const digest = (name: string, ...parts: Uint8Array[]) => createHash(name).update(Buffer.concat(parts)).digest();
    const size = key.asymmetricKeyDetails!.modulusLength! / 8;
    const seed = digest(hash, Buffer.alloc(8), digest(hash, data), salt);
    const block = Buffer.concat([Buffer.alloc(size - salt.length - seed.length - 2), Uint8Array.of(1), salt]);
    const mask = Buffer.concat(Array.from({ length: 16 }, (_, i) => digest(maskHash, seed, Uint8Array.of(0, 0, 0, i))));
    const masked = block.map((byte, i) => byte ^ mask[i]);
    masked[0] &= 0x7f;
    return privateEncrypt({ key, padding: constants.RSA_NO_PADDING }, Buffer.concat([masked, seed, Uint8Array.of(0xbc)]));
}

/** What a CA can sign a certificate with. */
export const CERTIFICATE_SIGNATURE = {
    RSA_MD5: [algorithm("2a864886f70d010104", NULL), "md5"],
    RSA_SHA1: [algorithm("2a864886f70d010105", NULL), "sha1"],
    RSA_SHA256: [algorithm("2a864886f70d01010b", NULL), "sha256"],
    RSA_SHA384: [algorithm("2a864886f70d01010c", NULL), "sha384"],
    RSA_SHA512: [algorithm("2a864886f70d01010d", NULL), "sha512"],
    /** SHA-1 is what leaving out the parameters means. */
    PSS_DEFAULT: pssSignature("sha1", 20, der(0x30)),
    PSS_SHA1: pssSignature("sha1", 20, pss(SHA1, 20)),
    PSS_SHA256: pssSignature("sha256", 32, pss(SHA256, 32)),
    PSS_SHA512: pssSignature("sha512", 64, pss(SHA512, 64)),
    /** Says that the mask is made with another hash than it is. */
    PSS_OTHER_MASK: pssSignature("sha256", 32, pss(SHA256, 32, { maskHash: SHA512 })),
    /** Says that the mask is made with something else than MGF1. */
    PSS_OTHER_MASK_FUNCTION: pssSignature("sha256", 32, pss(SHA256, 32, { maskFunction: "2a864886f70d010109" })),
    PSS_DEFAULT_SALT: pssSignature("sha256", 20, pss(SHA256, undefined)),
    /** Says that the signature ends in another way than it does. */
    PSS_OTHER_TRAILER: pssSignature("sha256", 32, pss(SHA256, 32, {}, der(0xa3, der(0x02, Uint8Array.of(2))))),
    PSS_MD5: pssSignature("md5", 16, pss(MD5, 16)),
    /** The tag of the parameters takes two bytes instead of one, which isn't DER. OpenSSL reads it anyway. */
    PSS_MD5_LONG_TAG: pssSignature("md5", 16, Buffer.of(0x3f, 0x10), pss(MD5, 16).subarray(1)),
    ECDSA_SHA1: [algorithm("2a8648ce3d0401"), "sha1"],
    ECDSA_SHA256: [algorithm("2a8648ce3d040302"), "sha256"],
    ECDSA_SHA384: [algorithm("2a8648ce3d040303"), "sha384"],
    ECDSA_SHA512: [algorithm("2a8648ce3d040304"), "sha512"]
} satisfies Record<string, CertificateSignature>;

interface CertificateDetails {
    /** Its key, or a SubjectPublicKeyInfo. */
    publicKey: KeyObject | Uint8Array;
    /** The common name, or that as a string type in DER. */
    subject?: string | Uint8Array;
    issuer?: string | Uint8Array;
    isCa?: boolean;
    /** The OIDs, in hexadecimal, and values of other extensions. */
    extensions?: readonly (readonly [oid: string, value: Uint8Array])[];
    serialNumber?: number;
    /** Says that a certificate of the issuer with this serial number has the key, in an AuthorityKeyIdentifier. */
    authority?: number;
    /** The content of the CRLDistributionPoints. */
    distributionPoints?: Uint8Array;
    validFrom?: string;
    validTo?: string;
    /** Default: none, which leaves the signature empty. */
    issuerKey?: KeyObject;
    signature?: keyof typeof CERTIFICATE_SIGNATURE | CertificateSignature;
    /** The other place for the algorithm, which isn't signed. Default: the same. */
    outerSignature?: keyof typeof CERTIFICATE_SIGNATURE;
    /** Changes what the issuer signs: the version, the serial number and so on. */
    changeFields?: (fields: Uint8Array[]) => Uint8Array[];
    /** Changes the content of the BIT STRING with the signature, which begins with the number of unused bits. */
    changeSignature?: (bits: Buffer) => Buffer;
}

export const createCertificate = (details: CertificateDetails): X509Certificate => new X509Certificate(certificateBytes(details));

/** In DER, also what OpenSSL can't read. */
export function certificateBytes({
    publicKey,
    subject = "",
    issuer = "",
    isCa = false,
    extensions: others = [],
    serialNumber = 1,
    authority,
    distributionPoints,
    validFrom = "20200101000000Z",
    validTo = "21000101000000Z",
    issuerKey,
    signature = "ECDSA_SHA256",
    outerSignature,
    changeFields = fields => fields,
    changeSignature = bits => bits
}: CertificateDetails): Buffer {
    const nameOf = (text: string | Uint8Array) => {
        const value = typeof text === "string" ? der(0x0c, Buffer.from(text)) : text;
        return der(0x30, ...(text ? [der(0x31, der(0x30, der(0x06, Buffer.from("550403", "hex")), value))] : []));
    };
    const time = (text: string) => der(0x18, Buffer.from(text));
    const extensionOf = (oid: string, value: Uint8Array) => der(0x30, der(0x06, Buffer.from(oid, "hex")), der(0x04, value));
    const extension = (oid: string, content: Uint8Array) => extensionOf(oid, der(0x30, content));
    const extensions = [
        ...(isCa ? [extension("551d13", der(0x01, Uint8Array.of(0xff)))] : []),
        ...(authority ? [extension("551d23", Buffer.concat([der(0xa1, der(0xa4, nameOf(issuer))), der(0x82, Uint8Array.of(authority))]))] : []),
        ...(distributionPoints ? [extension("551d1f", distributionPoints)] : []),
        ...others.map(([oid, value]) => extensionOf(oid, value))
    ];
    const [signatureAlgorithm, hash, options]: CertificateSignature = typeof signature === "string" ? CERTIFICATE_SIGNATURE[signature] : signature;
    const outerAlgorithm = outerSignature ? CERTIFICATE_SIGNATURE[outerSignature][0] : signatureAlgorithm;
    const fields = [
        der(0xa0, der(0x02, Uint8Array.of(2))),
        der(0x02, Uint8Array.of(serialNumber)),
        signatureAlgorithm,
        nameOf(issuer),
        der(0x30, time(validFrom), time(validTo)),
        nameOf(subject),
        publicKey instanceof Uint8Array ? publicKey : publicKey.export({ format: "der", type: "spki" }),
        ...(extensions.length > 0 ? [der(0xa3, der(0x30, ...extensions))] : [])
    ];
    const tbs = der(0x30, ...changeFields(fields));
    const makeValue = typeof hash === "string" ? (key: KeyObject) => sign(hash, tbs, { key, ...options }) : (key: KeyObject) => hash(tbs, key);
    const value = issuerKey ? makeValue(issuerKey) : Buffer.alloc(0);
    return der(0x30, tbs, outerAlgorithm, der(0x03, changeSignature(Buffer.concat([Uint8Array.of(0), value]))));
}

/** A certificate with any type of key, and an empty signature. */
export const certificateWith = (publicKey: KeyObject | Uint8Array): X509Certificate => createCertificate({ publicKey });

/** In decimal, as in an X509SerialNumber. */
export const serialOf = ({ serialNumber }: X509Certificate): string => BigInt(`0x${serialNumber}`).toString();

/** The SubjectPublicKeyInfo of an SM2 key, which Node.js can read, but doesn't name the type of. */
export const SM2_KEY = Buffer.from(
    "3059301306072a8648ce3d020106082a811ccf5501822d03420004770c4d80277671fc3ccf886ada69b65c2e049c0a59b6d77587e6d25ef1feb9b8d3cb5e339ff3efc0d115c9883732dc21551d65ed6bce22613489286c2a313f9a",
    "hex"
);

/** The SubjectPublicKeyInfo of a GOST R 34.10-2012 key, which OpenSSL can't read. */
export const UNKNOWN_KEY = der(0x30, algorithm("2a85030701010101"), der(0x03, Buffer.alloc(65)));

/** The SubjectPublicKeyInfo of a key for P-256 that is the point at infinity, which no private key has. */
export const INFINITE_KEY = der(0x30, algorithm("2a8648ce3d0201", der(0x06, Buffer.from("2a8648ce3d030107", "hex"))), der(0x03, Buffer.of(0, 0)));

/** P-256 with all of its parameters instead of its name. @param generator any of its points, uncompressed */
function p256(generator: Uint8Array): Buffer {
    const hex = (digits: string) => Buffer.from(digits, "hex");
    const positive = (digits: string) => der(0x02, hex(`00${digits}`));
    const one = der(0x02, Uint8Array.of(1));
    return der(
        0x30,
        one,
        algorithm("2a8648ce3d0101", positive("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")),
        der(
            0x30,
            der(0x04, hex("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc")),
            der(0x04, hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"))
        ),
        der(0x04, generator),
        positive("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
        one
    );
}

/** The point of P-256 for a private key. */
function pointOf(privateKey: Uint8Array): Buffer {
    const ecdh = createECDH("prime256v1");
    ecdh.setPrivateKey(privateKey);
    return ecdh.getPublicKey();
}

const ONE = Buffer.alloc(32).fill(1, 31);

const EC_KEY = "2a8648ce3d0201";

/** The SubjectPublicKeyInfo of a key for P-256, whose parameters it has instead of the name. */
export const withParameters = (publicKey: KeyObject): Buffer => {
    const point = publicKey.export({ format: "der", type: "spki" }).subarray(-65);
    return der(0x30, algorithm(EC_KEY, p256(pointOf(ONE))), der(0x03, Uint8Array.of(0), point));
};

/** A key for P-256 with another generator, which is also the public key: then the private key is 1. @returns with the SubjectPublicKeyInfo */
export function keyWithOwnGenerator(): { publicKey: Buffer; privateKey: KeyObject } {
    const point = pointOf(Buffer.alloc(32, 7));
    const parameters = algorithm(EC_KEY, p256(point));
    const bits = der(0x03, Uint8Array.of(0), point);
    const key = der(0x04, der(0x30, der(0x02, Uint8Array.of(1)), der(0x04, ONE), der(0xa1, bits)));
    return {
        publicKey: der(0x30, parameters, bits),
        privateKey: createPrivateKey({ key: der(0x30, der(0x02, Uint8Array.of(0)), parameters, key), format: "der", type: "pkcs8" })
    };
}

/** The SubjectPublicKeyInfo of an RSA key that nobody has the private key of. The sizes are in bytes. */
export const rsaKey = (type: "rsa" | "rsa-pss", exponentSize: number, modulusSize = 256): Buffer => {
    const integer = (size: number) => der(0x02, Buffer.alloc(size, 0x55));
    const oid = type === "rsa" ? "2a864886f70d010101" : RSASSA_PSS;
    return der(
        0x30,
        algorithm(oid, ...(type === "rsa" ? [NULL] : [])),
        der(0x03, Uint8Array.of(0), der(0x30, integer(modulusSize), integer(exponentSize)))
    );
};

/** The SubjectPublicKeyInfo of an RSA key, but only for RSASSA-PSS. @param parameters none to allow any hash */
export const pssKey = (publicKey: KeyObject, ...parameters: Uint8Array[]): Buffer =>
    der(0x30, algorithm(RSASSA_PSS, ...parameters), der(0x03, Uint8Array.of(0), publicKey.export({ format: "der", type: "pkcs1" })));

/** The SubjectPublicKeyInfo of an RSA key, but only for RSASSA-PSS with SHA-512 and a salt of at least this size. */
export const onlyForPss = (publicKey: KeyObject, saltLength = 64): Buffer => pssKey(publicKey, pss(SHA512, saltLength));
