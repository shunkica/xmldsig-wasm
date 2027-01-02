import { base64, concat, decodeBase64, withoutZeros } from "./bytes.ts";
import { DerSequence } from "./der.ts";
import { XmlSignatureError } from "./errors.ts";
import { getAttribute, qualifiedName } from "./parse.ts";
import { base64Content, onlyChild, optionalChild } from "./signature.ts";
import type { Fragment } from "./signature.ts";
import { NAMESPACES } from "./uris.ts";

/**
 * A public key as a JSON Web Key: `n` and `e` for RSA, or `crv`, `x` and `y` for EC. Can't be an interface, which `createPublicKey` of
 * node:crypto doesn't accept.
 */
export type PublicJwk = {
    kty: "RSA" | "EC";
    n?: string;
    e?: string;
    /** "P-256", "P-384" or "P-521". */
    crv?: string;
    x?: string;
    y?: string;
};

/** Supported curves (https://www.w3.org/TR/xmldsig-core1/#sec-ECKeyValue), with the size of a coordinate in bytes. */
export const CURVES = [
    { uri: "urn:oid:1.2.840.10045.3.1.7", name: "P-256", size: 32 },
    { uri: "urn:oid:1.3.132.0.34", name: "P-384", size: 48 },
    { uri: "urn:oid:1.3.132.0.35", name: "P-521", size: 66 }
];

/** First byte of an uncompressed point. */
const UNCOMPRESSED = 0x04;

function base64Url(bytes: Uint8Array): string {
    return base64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/** Of a number in a key, in bytes: 16384 bits, the most that OpenSSL verifies with. */
const MAX_INTEGER = 2048;

/** An unsigned integer in its shortest encoding, as JWK and DER need it. */
export function integerContent(fragment: Fragment): Uint8Array {
    const digits = withoutZeros(base64Content(fragment));
    if (digits.length > MAX_INTEGER) {
        throw new XmlSignatureError(`${qualifiedName(fragment.element)} is too large for a key`);
    }
    return digits;
}

/**
 * The key in the SubjectPublicKeyInfo of one for RSA, without what it is restricted to if it is only for RSASSA-PSS. Throws if a number in it is
 * too large.
 */
export function rsaKeyIn(spki: Uint8Array<ArrayBuffer>): PublicJwk {
    const fields = new DerSequence(spki).enter();
    fields.take(0x30);
    // the BIT STRING begins with the number of unused bits
    const numbers = new DerSequence(fields.take(0x03).subarray(1)).enter();
    const [n, e] = [numbers.take(0x02), numbers.take(0x02)].map(number => {
        const digits = withoutZeros(number);
        if (digits.length > MAX_INTEGER) {
            throw new TypeError("it is too large");
        }
        return base64Url(digits);
    });
    return { kty: "RSA", n, e };
}

/**
 * Throws if a number in the SubjectPublicKeyInfo of an RSA key is too large. Call before node:crypto is asked for the details of the key, or Web
 * Crypto imports it: that takes more than quadratic time for a long exponent, and Node.js 24 and 26.12 leave an error in OpenSSL if a number has
 * more than 2048 bytes, which the next createPrivateKey() throws.
 */
export function checkRsaKey(spki: Uint8Array<ArrayBuffer>): void {
    // a shorter one can't have such a number
    if (spki.length > MAX_INTEGER) {
        rsaKeyIn(spki);
    }
}

/** Read the public JWK, or undefined for a DSAKeyValue. */
export function readKeyValue(keyValue: Fragment): PublicJwk | undefined {
    const rsa = optionalChild(keyValue, "RSAKeyValue");
    if (rsa) {
        const [n, e] = ["Modulus", "Exponent"].map(name => base64Url(integerContent(onlyChild(rsa, name))));
        return { kty: "RSA", n, e };
    }
    const ec = optionalChild(keyValue, "ECKeyValue", NAMESPACES.dsig11);
    if (ec) {
        return readEcKey(ec);
    }
    const ecdsa = optionalChild(keyValue, "ECDSAKeyValue", NAMESPACES.dsigMore);
    if (ecdsa) {
        return readEcdsaKey(ecdsa);
    }
    if (optionalChild(keyValue, "DSAKeyValue")) {
        return undefined;
    }
    throw new XmlSignatureError("KeyValue has no RSAKeyValue, ECKeyValue, ECDSAKeyValue or DSAKeyValue");
}

function readCurve(parent: Fragment, namespaceUri: string) {
    const uri = getAttribute(onlyChild(parent, "NamedCurve", namespaceUri).element, "URI");
    const curve = CURVES.find(curve => curve.uri === uri);
    if (!curve) {
        throw new XmlSignatureError(`Unsupported curve in ${parent.element.localName}: ${uri}`);
    }
    return curve;
}

/**
 * An ECDSAKeyValue with the names of the one in RFC 4050, but the coordinates in base64 instead of as decimal numbers in attributes.
 */
function readEcdsaKey(ecdsa: Fragment): PublicJwk {
    const namespaceUri = NAMESPACES.dsigMore;
    const publicKey = onlyChild(ecdsa, "PublicKey", namespaceUri);
    const [x, y] = ["X", "Y"].map(name => onlyChild(publicKey, name, namespaceUri));
    if (getAttribute(x.element, "Value") !== undefined) {
        throw new XmlSignatureError("The ECDSAKeyValue of RFC 4050, with decimal numbers, is not supported");
    }
    const curve = readCurve(onlyChild(ecdsa, "DomainParameters", namespaceUri), namespaceUri);
    const coordinate = (fragment: Fragment) => {
        const digits = integerContent(fragment);
        if (digits.length > curve.size) {
            throw new XmlSignatureError(`A coordinate in ECDSAKeyValue is too long for ${curve.name}`);
        }
        return base64Url(concat([new Uint8Array(curve.size - digits.length), digits]));
    };
    return { kty: "EC", crv: curve.name, x: coordinate(x), y: coordinate(y) };
}

function readEcKey(ec: Fragment): PublicJwk {
    const curve = readCurve(ec, NAMESPACES.dsig11);
    const point = base64Content(onlyChild(ec, "PublicKey", NAMESPACES.dsig11));
    if (point[0] !== UNCOMPRESSED || point.length !== 1 + 2 * curve.size) {
        throw new XmlSignatureError(`The PublicKey in ECKeyValue is not an uncompressed point of ${curve.name}`);
    }
    const [x, y] = [point.subarray(1, 1 + curve.size), point.subarray(1 + curve.size)].map(base64Url);
    return { kty: "EC", crv: curve.name, x, y };
}

type ElementWriter = (name: string, attributes: Record<string, string | undefined>, content?: string) => string;

/** Write the KeyValue of an RSA or EC key. @param element writes an element of the signature */
export function writeKeyValue({ kty, n, e, crv, x, y }: Partial<Record<keyof PublicJwk, string>>, element: ElementWriter): string {
    const binary = (value: string | undefined) => decodeBase64(value!.replaceAll("-", "+").replaceAll("_", "/"));
    if (kty === "RSA") {
        const modulus = element("Modulus", {}, base64(binary(n)));
        const exponent = element("Exponent", {}, base64(binary(e)));
        return element("KeyValue", {}, element("RSAKeyValue", {}, modulus + exponent));
    }
    const curve = CURVES.find(({ name }) => name === crv);
    if (!curve) {
        throw new XmlSignatureError(`A KeyValue can't be written for the curve ${crv}`);
    }
    const point = base64(concat([Uint8Array.of(UNCOMPRESSED), binary(x), binary(y)]));
    return element(
        "KeyValue",
        {},
        `<dsig11:ECKeyValue xmlns:dsig11="${NAMESPACES.dsig11}"><dsig11:NamedCurve URI="${curve.uri}"/><dsig11:PublicKey>${point}</dsig11:PublicKey></dsig11:ECKeyValue>`
    );
}
