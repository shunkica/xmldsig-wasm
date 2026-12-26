import { createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { toError, XmlSignatureError } from "./errors.ts";
import { integerContent, readKeyValue } from "./key-value.ts";
import { qualifiedName } from "./parse.ts";
import { onlyChild } from "./signature.ts";
import type { Fragment } from "./signature.ts";

export function readPublicKey(fragment: Fragment): KeyObject {
    const key = readKeyValue(fragment);
    const spki = key ? undefined : dsaKeyInfo(onlyChild(fragment, "DSAKeyValue"));
    try {
        return createPublicKey(key ? { key, format: "jwk" } : { key: spki!, format: "der", type: "spki" });
    } catch (error) {
        // such as a point that isn't on the curve
        throw new XmlSignatureError(`${qualifiedName(fragment.element)} is not a valid key: ${toError(error).message}`);
    }
}

/** The SubjectPublicKeyInfo of a DSA key (RFC 3279, section 2.3.2), for which there is no JWK. */
function dsaKeyInfo(dsa: Fragment): Buffer {
    const [p, q, g, y] = ["P", "Q", "G", "Y"].map(name => derInteger(integerContent(onlyChild(dsa, name))));
    const algorithm = der(0x30, DSA_OID, der(0x30, p, q, g));
    return der(0x30, algorithm, der(0x03, Buffer.of(0), y));
}

/** 1.2.840.10040.4.1 */
const DSA_OID = Buffer.from("06072a8648ce380401", "hex");

function der(tag: number, ...content: Uint8Array[]): Buffer {
    const body = Buffer.concat(content);
    if (body.length < 0x80) {
        return Buffer.concat([Buffer.of(tag, body.length), body]);
    }
    const digits = body.length.toString(16);
    const length = Buffer.from(digits.padStart(digits.length + (digits.length % 2), "0"), "hex");
    return Buffer.concat([Buffer.of(tag, 0x80 | length.length), length, body]);
}

function derInteger(digits: Uint8Array): Buffer {
    // DER only allows a leading zero where it is needed to keep the number positive
    return digits[0] & 0x80 ? der(0x02, Buffer.of(0), digits) : der(0x02, digits);
}
