// SHA-1, small RSA keys, and keys of another type than the algorithm needs.
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { DIGEST, listSignatures, SIGNATURE, signXml, signXmlAsync, verifyXml, XmlSignatureError } from "../../src/index.ts";
import { handMade } from "../support/by-hand.ts";
import { createCertificate } from "../support/certificate.ts";
import { assertInvalid, withOtherSignedInfo } from "../support/documents.ts";
import {
    enveloped,
    fixture,
    pemOf,
    publicPem,
    rootReferences as references,
    secret,
    signerCertificate,
    signerKey,
    trusted,
    verify,
    idAttributes
} from "../support/helpers.ts";
import { checkBoth, signedWithSmallKey, trusts, UNTRUSTED } from "../support/issuing.ts";
import type { Case } from "../support/issuing.ts";

const ecKey = fixture("ec.key.pem");
const ecCertificate = fixture("ec.crt.pem");

describe("SHA-1", () => {
    test("rejects SHA-1 unless it is allowed", () => {
        const sha1Signature = signXml('<r Id="1"/>', { ...enveloped, signatureAlgorithm: SIGNATURE.RSA_SHA1 });
        const sha1Digest = signXml('<r Id="1"/>', {
            ...enveloped,
            references: [{ ...enveloped.references[0], digestAlgorithm: DIGEST.SHA1 }]
        });
        for (const signed of [sha1Signature, sha1Digest]) {
            assertInvalid(signed, /SHA-1 is broken/);
            assert.ok(verifyXml(signed, { ...trusted, allowSha1: true }).valid);
        }
    });

    test("verifies ECDSA with SHA-1 only if SHA-1 is allowed", async () => {
        const xml = fixture("interop-ecdsa-sha1.xml");
        const publicKey = pemOf(createPublicKey({ key: listSignatures(xml)[0].keyInfo.keyValue!, format: "jwk" }));
        const allowed = { allowSha1: true };
        const isBroken = /ecdsa-sha1 is not accepted; SHA-1 is broken and has to be allowed with allowSha1/;
        await checkBoth(
            [{ publicKey }, { trustedKeys: [publicKey] }].flatMap((key): Case[] => [
                ["allowed", xml, key, "valid", allowed],
                ["changed SignedInfo", withOtherSignedInfo(xml), key, /signature value doesn't match/, allowed],
                ["not allowed", xml, key, isBroken]
            ])
        );
    });

    test("doesn't sign with ECDSA or DSA with SHA-1, which are only for verifying", async () => {
        // @ts-expect-error
        assert.throws(() => signXml("<r/>", { privateKey: ecKey, references, signatureAlgorithm: SIGNATURE.ECDSA_SHA1 }), XmlSignatureError);
        const options = { privateKey: ecKey, references, signatureAlgorithm: SIGNATURE.ECDSA_SHA1 as never };
        assert.throws(() => signXml("<r/>", options), /ecdsa-sha1 is only supported for verifying/);
        await assert.rejects(web.signXml("<r/>", options), /ecdsa-sha1 is only supported for verifying/);
        const external = { ...options, privateKey: undefined as never, sign: () => assert.fail("was called"), publicKey: ecCertificate };
        await assert.rejects(signXmlAsync("<r/>", external), /ecdsa-sha1 is only supported for verifying/);
        await assert.rejects(web.signXml("<r/>", external), /ecdsa-sha1 is only supported for verifying/);
        const dsa = createPrivateKey(fixture("dsa-1024.key.pem"));
        assert.throws(
            () => signXml("<r/>", { privateKey: dsa, references, signatureAlgorithm: SIGNATURE.DSA_SHA1 as never }),
            /dsa-sha1 is only supported for verifying/
        );
    });
});

describe("small RSA keys", () => {
    const small = fixture("rsa-1024.key.pem");

    test("only signs with RSA keys of at least 2048 bits", async () => {
        const options = { privateKey: small, references };
        assert.throws(() => signXml("<r/>", options), /an RSA key of at least 2048 bits, not 1024/);
        await assert.rejects(web.signXml("<r/>", options), /an RSA key of at least 2048 bits/);
    });

    test("only accepts signatures by small RSA keys if that is allowed", async () => {
        const casesOf = (privateKey: KeyObject, byDefault: string, ifAllowed: string): Case[] => {
            const key = { publicKey: pemOf(createPublicKey(privateKey)) };
            const signed = handMade({ algorithm: SIGNATURE.RSA_SHA256, makeValue: data => sign("sha256", data, privateKey) });
            return [
                ["by default", signed, key, byDefault],
                ["not allowed", signed, key, byDefault, { allowRsa1024: false }],
                ["allowed", signed, key, ifAllowed, { allowRsa1024: true }],
                // more important than the size of the key
                ["changed", withOtherSignedInfo(signed), key, /signature value doesn't match/]
            ];
        };
        const tiny = generateKeyPairSync("rsa", { modulusLength: 1023 }).privateKey;
        const smallKey = createPrivateKey(small);
        const certificate = createCertificate({ publicKey: createPublicKey(smallKey), subject: "small" });
        const withCertificate = signedWithSmallKey(smallKey, certificate);
        const tooSmall = "undefined: A signature by an RSA key of 1023 bits is not accepted";
        await checkBoth([
            ...casesOf(smallKey, "NOT_ALLOWED: A signature by an RSA key of 1024 bits is not accepted unless allowRsa1024 is set", "valid"),
            ...casesOf(tiny, tooSmall, tooSmall),
            ["a trusted certificate", withCertificate, trusts(certificate), /^NOT_ALLOWED: .* 1024 bits/],
            // more important than the size of the key
            ["a certificate that isn't trusted", withCertificate, trusts(signerCertificate), UNTRUSTED]
        ]);
    });
});

describe("types of keys", () => {
    test("only verifies with the type of key that the algorithm needs", () => {
        const rsa = signXml("<r/>", { privateKey: signerKey, references, idAttributes });
        for (const [xml, key, message] of [
            [rsa, { secret }, /needs an RSA key, not secret/],
            [rsa, { publicKey: ecCertificate }, /needs an RSA key, not ec/],
            [fixture("interop-ecdsa-sha256.xml"), { publicKey: signerCertificate }, /needs an EC key, not rsa/]
        ] as const) {
            assert.match(verify(xml, key) as string, message);
        }
    });

    test("doesn't use a public key as the secret of an HMAC", () => {
        const forged = signXml("<r/>", { secret: Buffer.from(publicPem), references, keyInfo: { certificates: [signerCertificate] }, idAttributes });
        for (const key of [
            { publicKey: signerCertificate },
            { publicKey: publicPem },
            { trustedCertificates: [signerCertificate] },
            { trustedKeys: [publicPem] }
        ]) {
            assert.match(verify(forged, key) as string, /needs a secret, not rsa/);
        }
    });

    test("only signs with the type of key that the algorithm needs", () => {
        assert.throws(() => signXml("<r/>", { privateKey: ecKey, references, signatureAlgorithm: SIGNATURE.RSA_SHA256 }), {
            name: "XmlSignatureError",
            message: /needs an RSA key, not ec/,
            code: undefined
        });
    });
});
