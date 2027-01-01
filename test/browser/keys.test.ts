// The keys and certificates that the browser entry takes: CryptoKeys, and what Web Crypto can import.
import assert from "node:assert/strict";
import { generateKeyPairSync, KeyObject } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { SIGNATURE, signXml, verifyXml, XmlSignatureError } from "../../src/index.ts";
import { defaultAlgorithm, operation } from "../../src/web-crypto.ts";
import { certificateWith } from "../support/certificate.ts";
import {
    enveloped,
    fixture,
    pemOf,
    privateKey,
    replace,
    rootReferences as references,
    secret,
    signerCertificate,
    signerKey,
    signerPem,
    idAttributes
} from "../support/helpers.ts";
import { x509Data } from "../support/key-info.ts";

const withKeyValue = signXml("<r/>", { ...enveloped, keyInfo: { keyValue: true } });

/** A key for HMACs that can't be extracted, and only does one of the two. */
const importSecret = (hash: string, usage: "sign" | "verify") => crypto.subtle.importKey("raw", secret, { name: "HMAC", hash }, false, [usage]);

const importPublicKey = (algorithm: RsaHashedImportParams) =>
    crypto.subtle.importKey("spki", signerCertificate.publicKey.export({ format: "der", type: "spki" }), algorithm, true, ["verify"]);

describe("signing with a CryptoKey", () => {
    test("signs with the hash that a CryptoKey is for, or that suits its curve", async () => {
        const rsa = { modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1) };
        for (const [algorithm, uri] of [
            [{ ...rsa, name: "RSASSA-PKCS1-v1_5", hash: "SHA-384" }, SIGNATURE.RSA_SHA384],
            [{ ...rsa, name: "RSA-PSS", hash: "SHA-512" }, SIGNATURE.RSA_PSS_SHA512],
            [{ name: "ECDSA", namedCurve: "P-256" }, SIGNATURE.ECDSA_SHA256],
            [{ name: "ECDSA", namedCurve: "P-384" }, SIGNATURE.ECDSA_SHA384],
            [{ name: "ECDSA", namedCurve: "P-521" }, SIGNATURE.ECDSA_SHA512]
        ] as const) {
            // the private key doesn't have to be extractable
            const { privateKey, publicKey } = (await crypto.subtle.generateKey(algorithm, false, ["sign", "verify"])) as CryptoKeyPair;
            const signed = await web.signXml("<r/>", { privateKey, references, idAttributes });
            assert.ok(signed.includes(`<SignatureMethod Algorithm="${uri}"/>`), uri);
            assert.ok((await web.verifyXml(signed, { key: { publicKey }, idAttributes })).valid, uri);
            assert.ok(verifyXml(signed, { key: { publicKey: KeyObject.from(publicKey) }, idAttributes }).valid, uri);
        }
        for (const [hash, uri] of [
            ["SHA-256", SIGNATURE.HMAC_SHA256],
            ["SHA-384", SIGNATURE.HMAC_SHA384],
            ["SHA-512", SIGNATURE.HMAC_SHA512]
        ] as const) {
            const signed = await web.signXml("<r/>", { secret: await importSecret(hash, "sign"), references, idAttributes });
            assert.ok(signed.includes(`<SignatureMethod Algorithm="${uri}"/>`), uri);
            assert.ok((await web.verifyXml(signed, { key: { secret: await importSecret(hash, "verify") }, idAttributes })).valid, uri);
            assert.ok(verifyXml(signed, { key: { secret }, idAttributes }).valid, uri);
        }
    });

    test("rejects a key for a hash that signatures don't have", async () => {
        // not in all versions of Node.js yet
        const key = { type: "secret", algorithm: { name: "HMAC", hash: { name: "SHA3-256" } } } as unknown as CryptoKey;
        const uri = defaultAlgorithm(key);
        assert.throws(() => operation(uri, key, true), new XmlSignatureError(`The key's algorithm does not match ${uri}`));
    });

    test("rejects a key that doesn't fit the algorithm, or can't be written into a KeyValue", async () => {
        const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"]);
        const { RSA_SHA256, HMAC_SHA1, HMAC_SHA256 } = SIGNATURE;
        const ecKey = fixture("ec.key.pem");
        for (const [options, error] of [
            [{ privateKey, signatureAlgorithm: RSA_SHA256 }, /does not match/],
            [{ secret: await importSecret("SHA-256", "sign"), signatureAlgorithm: HMAC_SHA1 }, /does not match/],
            // SHA-1 is never the default
            [{ secret: await importSecret("SHA-1", "sign") }, /does not match/],
            [{ secret, signatureAlgorithm: RSA_SHA256 }, /^XmlSignatureError: A secret needs an HMAC signature algorithm$/],
            [{ privateKey: publicKey }, /private CryptoKey/],
            [{ secret: await importSecret("SHA-256", "verify") }, /secret CryptoKey with sign usage/],
            [{ privateKey, keyInfo: { keyValue: true } }, /^TypeError: privateKey .* extractable/],
            [{ secret, keyInfo: { keyValue: true } }, /secret/],
            [{ privateKey: ecKey, signatureAlgorithm: RSA_SHA256 }, /^TypeError: privateKey can't be used: /],
            // not about the key alone
            [
                { privateKey: signerKey, signatureAlgorithm: HMAC_SHA256 },
                { name: "XmlSignatureError", message: "An HMAC needs a secret" }
            ]
        ] as [web.SigningKey, RegExp | object][]) {
            await assert.rejects(web.signXml("<r/>", { references, ...options }), error);
        }
    });
});

describe("verifying with a CryptoKey", () => {
    test("rejects a CryptoKey for an algorithm that signatures don't have", async () => {
        const { publicKey } = (await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"])) as CryptoKeyPair;
        const error = new TypeError("key.publicKey can't be used: The verification key has no supported XML signature algorithm");
        assert.throws(() => new web.Verifier({ key: { publicKey } }), error);
    });

    test("says that a CryptoKey is for another algorithm", async () => {
        const hmac = signXml("<r/>", { secret, references, signatureAlgorithm: SIGNATURE.HMAC_SHA512, idAttributes });
        const forPss = await importPublicKey({ name: "RSA-PSS", hash: "SHA-256" });
        for (const [xml, key, algorithm] of [
            [hmac, { secret: await importSecret("SHA-256", "verify") }, SIGNATURE.HMAC_SHA512],
            [hmac, { publicKey: forPss }, SIGNATURE.HMAC_SHA512],
            [withKeyValue, { publicKey: forPss }, SIGNATURE.RSA_SHA256]
        ] as const) {
            const result = await web.verifyXml(xml, { key, idAttributes });
            assert.ok(!result.valid && result.error instanceof XmlSignatureError);
            assert.equal(result.error.code, "SIGNATURE_MISMATCH");
            assert.equal(result.error.message, `The key's algorithm does not match ${algorithm}`);
        }
    });

    test("tries the compatible CryptoKey when the same RSA public key is bound to different hashes", async () => {
        const keys = await Promise.all(["SHA-256", "SHA-512"].map(hash => importPublicKey({ name: "RSASSA-PKCS1-v1_5", hash })));
        const signed = signXml("<r/>", {
            privateKey,
            references,
            keyInfo: { keyValue: true },
            signatureAlgorithm: SIGNATURE.RSA_SHA512,
            idAttributes
        });
        for (const trustedKeys of [keys, keys.toReversed()]) {
            assert.ok((await web.verifyXml(signed, { key: { trustedKeys }, idAttributes })).valid);
        }
        assert.ok(!(await web.verifyXml(signed, { key: { trustedKeys: [keys[0]] }, idAttributes })).valid);
    });

    test("only takes CryptoKeys as trustedKeys that others can be compared with", async () => {
        const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
        const signed = await web.signXml("<r/>", { privateKey, references, keyInfo: { keyValue: true }, idAttributes });
        assert.ok((await web.verifyXml(signed, { key: { trustedKeys: [publicKey] }, idAttributes })).valid);
        const jwk = await crypto.subtle.exportKey("jwk", publicKey);
        const hidden = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
        assert.ok((await web.verifyXml(signed, { key: { publicKey: hidden }, idAttributes })).valid);
        const message = /^TypeError: key\.trustedKeys\[1\] can't be used: it has to be extractable/;
        assert.throws(() => new web.Verifier({ key: { trustedKeys: [publicKey, hidden] } }), message);
    });
});

describe("keys that Web Crypto can't use", () => {
    const secp256k1 = generateKeyPairSync("ec", { namedCurve: "secp256k1" });

    test("rejects an unusable publicKey or trustedKeys, whatever the document and the other keys are", async () => {
        const unsupported = pemOf(secp256k1.publicKey);
        for (const [key, name] of [
            [{ publicKey: unsupported }, "publicKey"],
            [{ trustedKeys: [signerPem, unsupported] }, "trustedKeys[1]"]
        ] as const) {
            const error = new TypeError(`key.${name} can't be used: Web Crypto can't import this as an RSA or EC key in spki format`);
            // which has no signature
            await assert.rejects(new web.Verifier({ key }).verifyXml("<r/>"), error);
            await assert.rejects(web.verifyXml(withKeyValue, { key: { findKey: () => key } }), error);
        }
    });

    test("says so about a KeyValue, and about DSA", async () => {
        const point = generateKeyPairSync("ec", { namedCurve: "P-256" });
        const signed = signXml("<r/>", { privateKey: point.privateKey, references, keyInfo: { keyValue: true }, idAttributes });
        // both coordinates are 0, which isn't on the curve
        const elsewhere = Buffer.concat([Uint8Array.of(4), Buffer.alloc(64)]).toString("base64");
        const invalid = replace(signed, /(?<=<dsig11:PublicKey>)[^<]*/, elsewhere);
        const dsa = fixture("interop-dsa-sha1.xml");
        for (const [xml, key, message] of [
            [invalid, { trustedKeys: [pemOf(point.publicKey)] }, /: KeyValue is not a valid key: Web Crypto can't import /],
            [dsa, { trustedKeys: [signerPem] }, /Web Crypto does not support DSA$/],
            [dsa, { publicKey: signerPem }, /Web Crypto does not support http:\/\/www\.w3\.org\/2000\/09\/xmldsig#dsa-sha1$/]
        ] as const) {
            const result = await web.verifyXml(xml, { key, allowSha1: true });
            assert.match(String(!result.valid && result.error), message);
        }
    });

    test("tries the other curves if a browser doesn't have one, but not after another error", async context => {
        const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-384" });
        const signed = signXml("<r/>", { privateKey, references, idAttributes });
        const importKey = crypto.subtle.importKey.bind(crypto.subtle) as (...args: unknown[]) => Promise<CryptoKey>;
        for (const [name, expected] of [
            ["NotSupportedError", "valid"],
            ["OperationError", "TypeError: key.publicKey can't be used: no P-256"]
        ]) {
            const { mock } = context.mock.method(crypto.subtle, "importKey", async (...args: unknown[]) => {
                if ((args[2] as Partial<EcKeyImportParams>).namedCurve === "P-256") {
                    throw new DOMException("no P-256", name);
                }
                return importKey(...args);
            });
            const result = web.verifyXml(signed, { key: { publicKey: pemOf(publicKey) }, idAttributes });
            assert.equal(await result.then(({ valid }) => (valid ? "valid" : "invalid"), String), expected);
            mock.restore();
        }
    });

    test("ignores trusted certificates with such a key, unless the signer has one", async () => {
        const certificates = [
            secp256k1.publicKey,
            generateKeyPairSync("ec", { namedCurve: "brainpoolP256r1" }).publicKey,
            generateKeyPairSync("ed25519").publicKey,
            generateKeyPairSync("rsa-pss", { modulusLength: 2048 }).publicKey
        ].map(publicKey => certificateWith(publicKey));
        // each of their keys is compared with the KeyValue
        const trustedCertificates = [...certificates.map(({ raw }) => raw), signerPem];
        assert.ok((await web.verifyXml(withKeyValue, { key: { trustedCertificates }, idAttributes })).valid);

        const [own] = certificates;
        const signed = signXml("<r/>", { privateKey: secp256k1.privateKey, references, keyInfo: { certificates: [own] }, idAttributes });
        assert.ok(verifyXml(signed, { key: { trustedCertificates: [own] }, idAttributes }).valid);
        const result = await web.verifyXml(signed, { key: { trustedCertificates: [signerPem, own.raw] }, idAttributes });
        assert.match(String(!result.valid && result.error), /X509Certificate has a key that isn't supported: Web Crypto can't import /);
    });

    test("ignores a certificate whose key is too small for RSA-PSS if another one made the signature", async () => {
        // the Web Crypto of Node.js 22 throws for such a key: 512 bits have no room for the hash and the salt
        const small = generateKeyPairSync("rsa", { modulusLength: 512 }).publicKey;
        const certificates = [certificateWith(small), signerCertificate].map(({ raw }) => new Uint8Array(raw));
        const key = { trustedCertificates: [signerPem] };
        for (const signatureAlgorithm of [SIGNATURE.RSA_PSS_SHA256, SIGNATURE.RSA_PSS_SHA384, SIGNATURE.RSA_PSS_SHA512]) {
            const signWith = (keyInfo: web.SignOptions["keyInfo"]) =>
                web.signXml("<r/>", { privateKey: signerKey, signatureAlgorithm, references, keyInfo, idAttributes });
            for (const inAnyOrder of [certificates, certificates.toReversed()]) {
                const signed = await signWith({ certificates: inAnyOrder });
                const result = await web.verifyXml(signed, { key, idAttributes });
                assert.ok(result.valid, result.valid ? "" : result.error.message);
                assert.ok(verifyXml(signed, { key, idAttributes }).valid);
            }
            const signed = await signWith({ xml: x509Data(certificateWith(small)) });
            for (const result of [
                verifyXml(signed, { key: { acceptAnyCertificate: true }, idAttributes }),
                await web.verifyXml(signed, { key: { acceptAnyCertificate: true }, idAttributes })
            ]) {
                assert.equal(!result.valid && (result.error as XmlSignatureError).code, "SIGNATURE_MISMATCH");
            }
        }
    });
});
