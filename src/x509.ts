import { findScheme, hashSize } from "./algorithms.ts";
import { concat, decodeUtf8, equalBytes, hex } from "./bytes.ts";
import { DerSequence } from "./der.ts";
import { SIGNATURE } from "./uris.ts";
import type { SignatureUri } from "./uris.ts";

/** The content of an OID, in hexadecimal. Throws if it is malformed, like OpenSSL. */
export function takeOid(sequence: DerSequence): string {
    const oid = sequence.take(0x06);
    // each number ends with a byte below 0x80, and doesn't begin with 0x80
    const isPadded = oid.some((byte, i) => byte === 0x80 && (i === 0 || oid[i - 1] < 0x80));
    if (oid.length === 0 || oid.at(-1)! >= 0x80 || isPadded) {
        throw new TypeError("Unexpected OID in DER");
    }
    return hex(oid);
}

/** Throws if there is more than what was read. */
export function end(sequence: DerSequence): void {
    if (sequence.tag !== undefined) {
        throw new TypeError("Unexpected data in DER");
    }
}

/** The content of the only field. */
export function onlyField(bytes: Uint8Array<ArrayBuffer>, tag: number): Uint8Array<ArrayBuffer> {
    const fields = new DerSequence(bytes);
    const content = fields.take(tag);
    end(fields);
    return content;
}

/** The digits of a number that isn't negative, none for 0. Throws unless it has less than 128 bytes and is encoded in the only way of DER. */
export function takeNumber(sequence: DerSequence): Uint8Array<ArrayBuffer> {
    const [, size, ...digits] = sequence.take(0x02, true);
    const isPadded = digits[0] === 0 && digits.length > 1 && digits[1] < 0x80;
    if (size !== digits.length || size === 0 || digits[0] >= 0x80 || isPadded) {
        throw new TypeError("Unexpected number in DER");
    }
    return Uint8Array.from(digits[0] === 0 ? digits.slice(1) : digits);
}

const SHA1 = "2b0e03021a";

/** Broken hashes, by the OID of the hash or of a signature algorithm with it. */
const BROKEN = new Map([
    ["2a864886f70d010102", "MD2"], // md2WithRSAEncryption
    ["2a864886f70d010103", "MD4"], // md4WithRSAEncryption
    ["2a864886f70d010104", "MD5"], // md5WithRSAEncryption
    ["2b0e030203", "MD5"], // md5WithRSA of OIW
    ["2a864886f70d010105", "SHA-1"], // sha1WithRSAEncryption
    ["2b0e03021d", "SHA-1"], // sha1WithRSA of OIW
    ["2b0e03021b", "SHA-1"], // dsaWithSHA1 of OIW
    ["2a8648ce380403", "SHA-1"], // dsa-with-SHA1
    ["2a8648ce3d0401", "SHA-1"], // ecdsa-with-SHA1
    ["2a864886f70d0202", "MD2"],
    ["2a864886f70d0204", "MD4"],
    ["2a864886f70d0205", "MD5"],
    [SHA1, "SHA-1"]
]);

export const RSASSA_PSS = "2a864886f70d01010a";

/** What an ordinary key is for: rsaEncryption and id-ecPublicKey. */
const KEY_TYPES = ["2a864886f70d010101", "2a8648ce3d0201"];

/** Whether a key is an ordinary one for RSA or EC. One that is only for RSASSA-PSS isn't, and neither is one that can't be read. */
export function isOrdinaryKey(key: Uint8Array<ArrayBuffer>, format: "spki" | "pkcs8"): boolean {
    try {
        const fields = new DerSequence(key).enter();
        if (format === "pkcs8") {
            fields.take(0x02); // version
        }
        return KEY_TYPES.includes(takeOid(fields.enter()));
    } catch {
        return false;
    }
}

/** Whether a key is only for RSASSA-PSS, and allows an algorithm with a salt as long as its hash. */
export function isPssKeyFor(algorithm: string, spki: Uint8Array<ArrayBuffer>): boolean {
    try {
        const identifier = new DerSequence(spki).enter().enter();
        if (takeOid(identifier) !== RSASSA_PSS) {
            return false;
        }
        if (identifier.tag === undefined) {
            return findScheme(algorithm).pss === true;
        }
        const allowed = readPssParameters(identifier.take(0x30));
        return allowed.algorithm === algorithm && allowed.saltLength <= hashSize(algorithm);
    } catch {
        return false;
    }
}

const MGF1 = "2a864886f70d010108";

/**
 * The broken hashes that a certificate is signed with, also that for the mask of RSASSA-PSS. Throws if they can't be read. (An X509Certificate
 * only has the signature algorithm since Node.js 24.9.)
 */
export function brokenHashes(certificate: Uint8Array): string[] {
    const fields = new DerSequence(new Uint8Array(certificate)).enter();
    fields.take(0x30); // the certificate without its signature
    const algorithm = fields.enter();
    const oid = takeOid(algorithm);
    if (oid !== RSASSA_PSS) {
        return namesOfBroken(oid);
    }
    // RSASSA-PSS-params (RFC 4055, section 3.1): without a hash, or one for the mask, it is SHA-1
    const parameters = algorithm.enter();
    const hasHash = ![undefined, 0xa1, 0xa2, 0xa3].includes(parameters.tag);
    const hash = hasHash ? takeOid(new DerSequence(parameters.take(0xa0)).enter()) : SHA1;
    const hasMask = ![undefined, 0xa2, 0xa3].includes(parameters.tag);
    return namesOfBroken(hash, hasMask ? readMaskHash(new DerSequence(parameters.take(0xa1)).take(0x30)) : SHA1);
}

const namesOfBroken = (...oids: string[]) => oids.flatMap(oid => BROKEN.get(oid) ?? []);

/** The hash of a MaskGenAlgorithm. Throws if that isn't MGF1. */
function readMaskHash(mask: Uint8Array<ArrayBuffer>): string {
    const fields = new DerSequence(mask);
    if (takeOid(fields) !== MGF1) {
        throw new TypeError("Unsupported parameters of RSASSA-PSS");
    }
    return takeOid(fields.enter());
}

/** A part of a Name, such as the country. */
interface NameAttribute {
    readonly oid: string;
    /** The value in DER, with its header. */
    readonly value: Uint8Array<ArrayBuffer>;
}

/** Usually each has a set of its own. Throws if the Name is malformed. */
function readAttributes(name: Uint8Array<ArrayBuffer>): NameAttribute[][] {
    const sets = new DerSequence(name);
    const all: NameAttribute[][] = [];
    while (sets.tag !== undefined) {
        const set = new DerSequence(sets.take(0x31));
        const attributes: NameAttribute[] = [];
        do {
            const attribute = set.enter();
            const oid = takeOid(attribute);
            attributes.push({ oid, value: attribute.take(attribute.tag, true) });
            end(attribute);
        } while (set.tag !== undefined);
        all.push(attributes);
    }
    return all;
}

/** A Name, in a form that is the same for the same text in another type of string, as with the names of node:crypto. Throws if it is malformed. */
export const readName = (name: Uint8Array<ArrayBuffer>): string =>
    readAttributes(name)
        .flat()
        .map(({ oid, value }) => `${oid}=${readText(value) ?? readOther(value)}`)
        .join(",");

/** The attributes that RFC 4514 has names for. */
const ATTRIBUTE_NAMES = new Map([
    ["550403", "CN"],
    ["550406", "C"],
    ["550407", "L"],
    ["550408", "ST"],
    ["550409", "STREET"],
    ["55040a", "O"],
    ["55040b", "OU"],
    ["0992268993f22c640101", "UID"],
    ["0992268993f22c640119", "DC"]
]);

/**
 * A Name as text, for an X509IssuerName or X509SubjectName: RFC 4514 with the changes of the standard
 * (https://www.w3.org/TR/xmldsig-core1/#dname-encrules). Can be empty. Throws if it is malformed.
 */
export const writeName = (name: Uint8Array<ArrayBuffer>): string =>
    readAttributes(name)
        .reverse()
        .map(attributes => attributes.map(writeAttribute).join("+"))
        .join(",");

function writeAttribute({ oid, value }: NameAttribute): string {
    const name = ATTRIBUTE_NAMES.get(oid);
    const text = name === undefined ? undefined : readText(value);
    // also if it isn't valid text, or can't be in XML
    return text === undefined || /[\uFFFD-\uFFFF\p{Cs}]/u.test(text) ? `${name ?? dotted(oid)}=#${hex(value)}` : `${name}=${escapeValue(text)}`;
}

const escapeValue = (text: string): string =>
    text
        .replace(/["+,;<>\\]/g, "\\$&")
        // oxlint-disable-next-line no-control-regex
        .replace(/[\0-\x1f]/g, char => `\\${hex(Uint8Array.of(char.charCodeAt(0)))}`)
        .replace(/ $/, "\\20")
        .replace(/^[ #]/, "\\$&");

/** An OID as numbers with dots. */
function dotted(oid: string): string {
    const numbers = [0n];
    for (const byte of oid.match(/../g)!.map(digits => parseInt(digits, 16))) {
        numbers.push(numbers.pop()! * 128n + BigInt(byte & 0x7f));
        if (byte < 0x80) {
            numbers.push(0n);
        }
    }
    // the first one stands for two
    const [both, ...others] = numbers.slice(0, -1);
    const first = both < 80n ? both / 40n : 2n;
    return [first, both - first * 40n, ...others].join(".");
}

/** Undefined if it isn't a string. @param value in DER */
function readText(value: Uint8Array<ArrayBuffer>): string | undefined {
    const [tag] = value;
    const bytes = onlyField(value, tag);
    switch (tag) {
        case 0x0c: // UTF8String
            return decodeUtf8(bytes);
        case 0x12: // NumericString
        case 0x13: // PrintableString
        case 0x14: // TeletexString
        case 0x16: // IA5String
        case 0x1a: // VisibleString
            // OpenSSL reads all of them as Latin-1 too
            return Array.from(bytes, byte => String.fromCharCode(byte)).join("");
        case 0x1e: // BMPString
            return Array.from({ length: bytes.length / 2 }, (_, i) => String.fromCharCode(bytes[2 * i] * 256 + bytes[2 * i + 1])).join("");
        default:
            return undefined;
    }
}

function readOther(value: Uint8Array<ArrayBuffer>): string {
    const [tag] = value;
    if (tag >= 0x40) {
        throw new TypeError("Unexpected type of a name in DER");
    }
    return `#${hex(onlyField(value, tag))}`;
}

/** The OIDs and values of the extensions. @param rest what follows the key in a certificate */
export function readExtensions(rest: DerSequence): [oid: string, value: Uint8Array<ArrayBuffer>][] {
    for (const uniqueIdentifier of [0x81, 0x82]) {
        if (rest.tag === uniqueIdentifier) {
            rest.take(uniqueIdentifier);
        }
    }
    const list = new DerSequence(rest.tag === undefined ? new Uint8Array() : onlyField(rest.take(0xa3), 0x30));
    end(rest);
    const extensions: [string, Uint8Array<ArrayBuffer>][] = [];
    while (list.tag !== undefined) {
        const extension = list.enter();
        const oid = takeOid(extension);
        takeOptionalBoolean(extension); // whether it is critical
        extensions.push([oid, extension.take(0x04)]);
        end(extension);
    }
    return extensions;
}

const SUBJECT_KEY_IDENTIFIER = "551d0e";
const BASIC_CONSTRAINTS = "551d13";
const KEY_USAGE = "551d0f";
/** Of a proxy certificate (RFC 3820), which can't be that of a CA. */
const PROXY_CERT_INFO = "2b0601050507010e";
/** What the other extensions begin with that OpenSSL reads before it says that a certificate is that of a CA. */
const OTHERS = new Map([
    [SUBJECT_KEY_IDENTIFIER, 0x04],
    ["551d11", 0x30], // SubjectAltName
    ["551d1e", 0x30], // NameConstraints
    ["551d1f", 0x30], // CRLDistributionPoints
    ["551d23", 0x30], // AuthorityKeyIdentifier
    ["551d25", 0x30], // ExtendedKeyUsage
    ["2b06010505070107", 0x30], // IPAddrBlocks (RFC 3779)
    ["2b06010505070108", 0x30], // ASIdentifiers (RFC 3779)
    ["6086480186f8420101", 0x03] // the certificate type of Netscape
]);

/**
 * Whether a certificate says that it can issue others. As strict as OpenSSL or stricter, except for what is inside of the `OTHERS`. Throws if an
 * extension is malformed.
 */
export function isCa(extensions: [oid: string, value: Uint8Array<ArrayBuffer>][]): boolean {
    const values = new Map(extensions);
    for (const [oid, tag] of OTHERS) {
        const value = values.get(oid);
        if (value) {
            onlyField(value, tag);
        }
    }
    const [constraints, keyUsage] = [values.get(BASIC_CONSTRAINTS), values.get(KEY_USAGE)];
    const isUnique = values.size === extensions.length;
    if (!isUnique || values.has(PROXY_CERT_INFO)) {
        return false;
    }
    return constraints !== undefined && hasCaFlag(constraints) && (keyUsage === undefined || canSignCertificates(keyUsage));
}

/** False if there is none, which is the default. */
function takeOptionalBoolean(sequence: DerSequence): boolean {
    if (sequence.tag !== 0x01) {
        return false;
    }
    const value = sequence.take(0x01);
    if (value.length !== 1 || (value[0] !== 0 && value[0] !== 0xff)) {
        throw new TypeError("Unexpected BOOLEAN in DER");
    }
    return value[0] === 0xff;
}

function hasCaFlag(basicConstraints: Uint8Array<ArrayBuffer>): boolean {
    const fields = new DerSequence(onlyField(basicConstraints, 0x30));
    const isCa = takeOptionalBoolean(fields);
    if (fields.tag !== undefined) {
        takeNumber(fields); // how many intermediate CAs may follow: none have to
    }
    end(fields);
    return isCa;
}

function canSignCertificates(keyUsage: Uint8Array<ArrayBuffer>): boolean {
    const [unused, ...bits] = onlyField(keyUsage, 0x03);
    // DER has zeros for the unused bits at the end
    const isValid = unused < 8 && bits.length > 0 && (bits.at(-1)! & ((1 << unused) - 1)) === 0;
    return isValid && (bits[0] & 0x04) !== 0;
}

/** What a KeyInfo can say about a certificate instead of having it, other than a hash. */
export interface CertificateIds {
    /** In decimal. */
    readonly serialNumber: string;
    /** For `writeName`. */
    readonly issuer: Uint8Array<ArrayBuffer>;
    readonly subject: Uint8Array<ArrayBuffer>;
    /** The SubjectKeyIdentifier, undefined without that extension, or if the extensions can't be read. */
    readonly subjectKeyId: Uint8Array<ArrayBuffer> | undefined;
}

/** The fields of a certificate without its signature, up to the key. What follows can be taken after that. */
export function takeFields(certificate: DerSequence) {
    return {
        version: certificate.tag === 0xa0 ? certificate.take(0xa0) : undefined,
        serialNumber: certificate.take(0x02),
        algorithm: certificate.take(0x30),
        issuer: certificate.take(0x30),
        validity: certificate.take(0x30),
        subject: certificate.take(0x30),
        spki: certificate.take(0x30, true)
    };
}

/** Throws if they can't be read. OpenSSL also reads some encodings that aren't DER. */
export function readCertificateIds(certificate: Uint8Array): CertificateIds {
    const fields = new DerSequence(new Uint8Array(certificate)).enter().enter();
    const { serialNumber, issuer, subject } = takeFields(fields);
    return {
        // some CAs have used negative ones
        serialNumber: BigInt.asIntN(8 * serialNumber.length, BigInt(`0x${hex(serialNumber)}`)).toString(),
        issuer,
        subject,
        subjectKeyId: readSubjectKeyId(fields)
    };
}

function readSubjectKeyId(rest: DerSequence): Uint8Array<ArrayBuffer> | undefined {
    try {
        const value = new Map(readExtensions(rest)).get(SUBJECT_KEY_IDENTIFIER);
        const identifier = value && onlyField(value, 0x04);
        // an X509SKI can't be empty
        return identifier?.length ? identifier : undefined;
    } catch {
        return undefined;
    }
}

/** How a CA signed a certificate. */
export interface CertificateSignature {
    /** What was signed. */
    readonly data: Uint8Array<ArrayBuffer>;
    readonly algorithm: SignatureUri;
    /** For RSASSA-PSS, in bytes. */
    readonly saltLength?: number;
    readonly value: Uint8Array<ArrayBuffer>;
}

/** The hash functions that Web Crypto has for RSASSA-PSS, with their algorithms. */
const PSS_ALGORITHMS = new Map<string, SignatureUri>([
    ["608648016503040201", SIGNATURE.RSA_PSS_SHA256],
    ["608648016503040202", SIGNATURE.RSA_PSS_SHA384],
    ["608648016503040203", SIGNATURE.RSA_PSS_SHA512]
]);

/** The algorithms with which a CA can sign that have no parameters. */
const ALGORITHMS = new Map<string, SignatureUri>([
    ["2a864886f70d010105", SIGNATURE.RSA_SHA1],
    ["2a864886f70d01010b", SIGNATURE.RSA_SHA256],
    ["2a864886f70d01010c", SIGNATURE.RSA_SHA384],
    ["2a864886f70d01010d", SIGNATURE.RSA_SHA512],
    ["2a8648ce3d0401", SIGNATURE.ECDSA_SHA1],
    ["2a8648ce3d040302", SIGNATURE.ECDSA_SHA256],
    ["2a8648ce3d040303", SIGNATURE.ECDSA_SHA384],
    ["2a8648ce3d040304", SIGNATURE.ECDSA_SHA512]
]);

/** Throws if anything about the signature is unknown, or if what was signed isn't clearly a certificate: a CA may also sign other things. */
export function readCertificateSignature(certificate: Uint8Array<ArrayBuffer>): CertificateSignature {
    const fields = new DerSequence(onlyField(certificate, 0x30));
    const data = fields.take(0x30, true);
    const algorithm = fields.take(0x30);
    const [unusedBits, ...value] = fields.take(0x03);
    end(fields);
    // the certificate has its algorithm twice, but only the first one is signed
    if (unusedBits !== 0 || !equalBytes(readSignedAlgorithm(data), algorithm)) {
        throw new TypeError("Unexpected signature of a certificate");
    }
    return { data, value: Uint8Array.from(value), ...readSignatureAlgorithm(algorithm) };
}

function readSignedAlgorithm(data: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
    const fields = new DerSequence(onlyField(data, 0x30));
    const { version: given, serialNumber, algorithm, issuer, subject } = takeFields(fields);
    const version = given ? onlyField(given, 0x02) : [0];
    if (version.length !== 1 || version[0] > 2 || serialNumber.length === 0) {
        throw new TypeError("Unexpected number in a certificate");
    }
    [issuer, subject].forEach(readName);
    readExtensions(fields);
    return algorithm;
}

function readSignatureAlgorithm(identifier: Uint8Array<ArrayBuffer>): Pick<CertificateSignature, "algorithm" | "saltLength"> {
    const fields = new DerSequence(identifier);
    if (takeOid(fields) === RSASSA_PSS) {
        const parameters = fields.take(0x30);
        end(fields);
        return readPssParameters(parameters);
    }
    return { algorithm: known(ALGORITHMS, readOid(identifier)) };
}

/**
 * RSASSA-PSS-params (RFC 4055, section 3.1). Throws if the hash or the mask is left out, which stands for SHA-1, or if the mask has another
 * hash, which Web Crypto doesn't support.
 */
function readPssParameters(parameters: Uint8Array<ArrayBuffer>): Required<Pick<CertificateSignature, "algorithm" | "saltLength">> {
    const fields = new DerSequence(parameters);
    const hash = readOid(onlyField(fields.take(0xa0), 0x30));
    const mask = new DerSequence(onlyField(fields.take(0xa1), 0x30));
    const isMgf1 = takeOid(mask) === MGF1;
    const maskHash = readOid(mask.take(0x30));
    end(mask);
    const saltLength = fields.tag === 0xa2 ? readSmallNumber(fields.take(0xa2)) : 20;
    const trailer = fields.tag === 0xa3 ? readSmallNumber(fields.take(0xa3)) : 1;
    end(fields);
    if (!isMgf1 || maskHash !== hash || trailer !== 1) {
        throw new TypeError("Unsupported parameters of RSASSA-PSS");
    }
    return { algorithm: known(PSS_ALGORITHMS, hash), saltLength };
}

function readSmallNumber(bytes: Uint8Array<ArrayBuffer>): number {
    const fields = new DerSequence(bytes);
    const digits = takeNumber(fields);
    end(fields);
    if (digits.length > 2) {
        throw new TypeError("Unexpected number in DER");
    }
    return digits.reduce((number, digit) => number * 256 + digit, 0);
}

/** The OID of an AlgorithmIdentifier that has no parameters, or NULL. */
function readOid(identifier: Uint8Array<ArrayBuffer>): string {
    const fields = new DerSequence(identifier);
    const oid = takeOid(fields);
    if (fields.tag !== undefined && fields.take(0x05).length > 0) {
        throw new TypeError("Unexpected NULL in DER");
    }
    end(fields);
    return oid;
}

function known(algorithms: Map<string, SignatureUri>, oid: string): SignatureUri {
    const algorithm = algorithms.get(oid);
    if (!algorithm) {
        throw new TypeError("Unsupported signature algorithm of a certificate");
    }
    return algorithm;
}

/**
 * The r and s of the ECDSA signature of a certificate, one after the other as Web Crypto wants them. Throws unless it is strictly in DER, like
 * OpenSSL. `concatenated` in src/external-key.ts reads more than that, so it isn't used here.
 *
 * @param size of each, in bytes
 */
export function concatenatedNumbers(signature: Uint8Array<ArrayBuffer>, size: number): Uint8Array<ArrayBuffer> {
    const content = onlyField(signature, 0x30);
    const fields = new DerSequence(content);
    const numbers = [takeNumber(fields), takeNumber(fields)];
    end(fields);
    const headerSize = content.length < 0x80 ? 2 : 3;
    if (signature.length !== headerSize + content.length || numbers.some(({ length }) => length > size)) {
        throw new TypeError("Unexpected ECDSA signature");
    }
    return concat(numbers.flatMap(number => [new Uint8Array(size - number.length), number]));
}
