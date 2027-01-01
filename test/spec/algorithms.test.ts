// XMLDSig 1.1, sections 6.2 to 6.4: digests, HMACs and signature algorithms. RSASSA-PSS is from RFC 9231.
import assert from "node:assert/strict";
import { constants, createHash, createHmac, createPrivateKey, createSecretKey, generateKeyPairSync, privateEncrypt, sign } from "node:crypto";
import { describe, test } from "node:test";
import { DIGEST, NAMESPACES, SIGNATURE, signXml, signXmlAsync } from "../../src/index.ts";
import { handMade } from "../support/by-hand.ts";
import { certificateWith } from "../support/certificate.ts";
import { withOtherSignedInfo } from "../support/documents.ts";
import { fixture, rootReferences as references, secret, signerCertificate, signerKey, signerPem, verify, idAttributes } from "../support/helpers.ts";
import { checkBoth } from "../support/issuing.ts";
import type { Case } from "../support/issuing.ts";

const ecKey = fixture("ec.key.pem");
const ecCertificate = fixture("ec.crt.pem");
const [p384, p521, secp256k1] = ["p384", "p521", "secp256k1"].map(curve => createPrivateKey(fixture(`ec-${curve}.key.pem`)));

const pssPadding = (saltLength: number) => ({ padding: constants.RSA_PKCS1_PSS_PADDING, saltLength });

const changedValue = (xml: string) => xml.replace(/<SignatureValue>(.)/, (_, first) => `<SignatureValue>${first === "A" ? "B" : "A"}`);

describe("all algorithms", () => {
    test("verifies ECDSA and HMAC signatures that this library didn't make", async () => {
        const cases = (
            [
                ["ecdsa-sha256", { publicKey: ecCertificate }, {}],
                ["hmac-sha256", { secret }, {}],
                ["hmac-sha1", { secret }, { allowSha1: true }]
            ] as const
        ).flatMap(([name, key, options]): Case[] => {
            const xml = fixture(`interop-${name}.xml`);
            return [
                [name, xml, key, "valid", options],
                [`${name}, changed value`, changedValue(xml), key, /signature value doesn't match/, options]
            ];
        });
        await checkBoth([
            ...cases,
            ["another secret", fixture("interop-hmac-sha256.xml"), { secret: Uint8Array.of(1) }, /signature value doesn't match/]
        ]);
    });

    test("supports every algorithm it lists", () => {
        const { RSA_SHA1, RSA_SHA256, RSA_SHA384, RSA_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512 } = SIGNATURE;
        const { HMAC_SHA1, HMAC_SHA256, HMAC_SHA384, HMAC_SHA512 } = SIGNATURE;
        // those for ECDSA are below, with each curve
        for (const [signingKey, key, algorithms] of [
            [
                { privateKey: signerKey },
                { publicKey: signerCertificate },
                [RSA_SHA1, RSA_SHA256, RSA_SHA384, RSA_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512]
            ],
            [{ secret }, { secret }, [HMAC_SHA1, HMAC_SHA256, HMAC_SHA384, HMAC_SHA512]]
        ] as const) {
            for (const signatureAlgorithm of algorithms) {
                for (const digestAlgorithm of Object.values(DIGEST)) {
                    const signed = signXml("<r/>", {
                        ...signingKey,
                        signatureAlgorithm,
                        references: [{ ...references[0], digestAlgorithm }],
                        idAttributes
                    });
                    assert.ok(signed.includes(`<SignatureMethod Algorithm="${signatureAlgorithm}"/>`));
                    assert.ok(signed.includes(`<DigestMethod Algorithm="${digestAlgorithm}"/>`));
                    assert.deepEqual(verify(signed, key, { allowSha1: true }), ["r"], `${signatureAlgorithm} ${digestAlgorithm}`);
                }
            }
        }
    });

    test("chooses the signature algorithm by the key", () => {
        for (const [key, algorithm, verifyWith] of [
            [{ privateKey: signerKey }, SIGNATURE.RSA_SHA256, { publicKey: signerCertificate }],
            [{ privateKey: ecKey }, SIGNATURE.ECDSA_SHA256, { publicKey: ecCertificate }],
            [{ privateKey: p384 }, SIGNATURE.ECDSA_SHA384, { publicKey: p384 }],
            [{ privateKey: p521 }, SIGNATURE.ECDSA_SHA512, { publicKey: p521 }],
            [{ privateKey: secp256k1 }, SIGNATURE.ECDSA_SHA256, { publicKey: secp256k1 }],
            [{ secret }, SIGNATURE.HMAC_SHA256, { secret: createSecretKey(secret) }]
        ] as const) {
            const signed = signXml("<r/>", { ...key, references, idAttributes });
            assert.ok(signed.includes(`<SignatureMethod Algorithm="${algorithm}"/>`));
            assert.deepEqual(verify(signed, verifyWith), ["r"]);
        }
    });
});

describe("HMAC (section 6.3.1)", () => {
    /** With an HMACOutputLength, and only the first bytes of the HMAC. */
    const truncated = (algorithm: string, length: string, bytes: number) =>
        handMade({
            algorithm,
            parameters: `<HMACOutputLength>${length}</HMACOutputLength>`,
            makeValue: data =>
                createHmac(/sha\d+$/.exec(algorithm)![0], secret)
                    .update(data)
                    .digest()
                    .subarray(0, bytes)
        });

    test("limits how much of an HMAC may be left out", () => {
        const options = { allowSha1: true };
        for (const [algorithm, bits] of [
            [SIGNATURE.HMAC_SHA256, 256],
            [SIGNATURE.HMAC_SHA256, 128],
            [SIGNATURE.HMAC_SHA384, 384],
            [SIGNATURE.HMAC_SHA384, 192],
            [SIGNATURE.HMAC_SHA512, 512],
            [SIGNATURE.HMAC_SHA512, 256],
            [SIGNATURE.HMAC_SHA1, 160],
            [SIGNATURE.HMAC_SHA1, 80]
        ] as const) {
            assert.deepEqual(verify(truncated(algorithm, String(bits), bits / 8), { secret }, options), ["r/a"], `${algorithm} ${bits}`);
            assert.match(verify(truncated(algorithm, String(bits), bits / 8 - 1), { secret }, options) as string, /signature value doesn't match/);
        }
        for (const [algorithm, bits] of [
            [SIGNATURE.HMAC_SHA256, 120],
            [SIGNATURE.HMAC_SHA256, 132],
            [SIGNATURE.HMAC_SHA256, 264],
            [SIGNATURE.HMAC_SHA384, 184],
            [SIGNATURE.HMAC_SHA512, 248],
            [SIGNATURE.HMAC_SHA512, 520],
            [SIGNATURE.HMAC_SHA1, 72],
            [SIGNATURE.HMAC_SHA1, 8],
            [SIGNATURE.HMAC_SHA1, 0],
            [SIGNATURE.HMAC_SHA1, -160]
        ] as const) {
            const signed = truncated(algorithm, String(bits), Math.max(1, bits / 8));
            assert.match(verify(signed, { secret }, options) as string, new RegExp(`HMACOutputLength of ${bits} is not accepted`), algorithm);
        }
    });

    test("reads HMACOutputLength as an integer, and only for HMAC", () => {
        const withLength = (length: string) => verify(truncated(SIGNATURE.HMAC_SHA256, length, 16), { secret });
        for (const length of ["+128", "0128"]) {
            assert.deepEqual(withLength(length), ["r/a"], length);
        }
        for (const length of ["", "0x80", "0b10000000", "1.28e2", "128.0", "1_28", "1 28", "Infinity", "١٢٨"]) {
            assert.match(withLength(length) as string, /HMACOutputLength of NaN is not accepted/, length);
        }
        const withRsa = handMade({
            algorithm: SIGNATURE.RSA_SHA256,
            parameters: "<HMACOutputLength>128</HMACOutputLength>",
            makeValue: data => sign("sha256", data, signerKey)
        });
        assert.match(verify(withRsa, { publicKey: signerCertificate }) as string, /SignatureMethod can't have the element HMACOutputLength there/);
    });
});

describe("DSA (section 6.4.1)", () => {
    test("verifies DSA signatures that this library didn't make", () => {
        const xml = fixture("interop-dsa-sha1.xml");
        const key = { publicKey: fixture("dsa.pub.pem") };
        const options = { allowSha1: true };
        assert.deepEqual(verify(xml, key, options), ["r/a"]);
        assert.match(verify(changedValue(xml), key, options) as string, /signature value doesn't match/);
        assert.match(verify(xml, key) as string, /SHA-1 is broken/);
    });
});

describe("RSA (section 6.4.2)", () => {
    test("only accepts the padding of RSA that the algorithm says", () => {
        const verifyValue = (algorithm: string, makeValue: (data: Buffer) => Buffer) =>
            verify(handMade({ algorithm, makeValue }), { publicKey: signerCertificate });
        const padded =
            (hash: string, start: string, end = "") =>
            (data: Buffer) =>
                privateEncrypt(
                    { key: signerKey, padding: constants.RSA_PKCS1_PADDING },
                    Buffer.concat([Buffer.from(start, "hex"), createHash(hash).update(data).digest(), Buffer.from(end, "hex")])
                );
        const pss = (saltLength: number) => (data: Buffer) => sign("sha256", data, { key: signerKey, ...pssPadding(saltLength) });
        const pkcs1 = (data: Buffer) => sign("sha256", data, signerKey);
        const OID = "0609608648016503040201";

        assert.deepEqual(verifyValue(SIGNATURE.RSA_SHA256, padded("sha256", `3031300d${OID}05000420`)), ["r/a"]);
        assert.deepEqual(verifyValue(SIGNATURE.RSA_PSS_SHA256, pss(32)), ["r/a"]);
        for (const [name, algorithm, makeValue] of [
            ["only the hash", SIGNATURE.RSA_SHA256, padded("sha256", "")],
            ["something after the hash", SIGNATURE.RSA_SHA256, padded("sha256", `3031300d${OID}05000420`, "00")],
            ["without the NULL for the parameters of SHA-256", SIGNATURE.RSA_SHA256, padded("sha256", `302f300b${OID}0420`)],
            ["another hash algorithm", SIGNATURE.RSA_SHA256, (data: Buffer) => sign("sha1", data, signerKey)],
            ["a shorter hash than the algorithm says", SIGNATURE.RSA_SHA512, padded("sha256", `3031300d${OID}05000420`)],
            ["zeros", SIGNATURE.RSA_SHA256, () => Buffer.alloc(256)],
            ["too short", SIGNATURE.RSA_SHA256, () => Buffer.alloc(1, 1)],
            ["too long", SIGNATURE.RSA_SHA256, (data: Buffer) => Buffer.concat([pkcs1(data), Buffer.alloc(1)])],
            ["a zero before it", SIGNATURE.RSA_SHA256, (data: Buffer) => Buffer.concat([Buffer.alloc(1), pkcs1(data)])],
            ["PSS instead of PKCS #1", SIGNATURE.RSA_SHA256, pss(32)],
            ["PKCS #1 instead of PSS", SIGNATURE.RSA_PSS_SHA256, pkcs1],
            ["PSS without a salt", SIGNATURE.RSA_PSS_SHA256, pss(0)],
            ["PSS with a salt of another length", SIGNATURE.RSA_PSS_SHA256, pss(20)]
        ] as const) {
            assert.match(verifyValue(algorithm, makeValue) as string, /signature value doesn't match/, name);
        }
    });
});

describe("ECDSA (section 6.4.3)", () => {
    test("signs with ECDSA on any curve with any hash", () => {
        for (const privateKey of [createPrivateKey(ecKey), p384, p521, secp256k1]) {
            for (const signatureAlgorithm of [SIGNATURE.ECDSA_SHA256, SIGNATURE.ECDSA_SHA384, SIGNATURE.ECDSA_SHA512]) {
                const signed = signXml("<r/>", { privateKey, references, signatureAlgorithm, idAttributes });
                assert.ok(signed.includes(`<SignatureMethod Algorithm="${signatureAlgorithm}"/>`));
                assert.deepEqual(verify(signed, { publicKey: privateKey }), ["r"], signatureAlgorithm);
                const other = signatureAlgorithm === SIGNATURE.ECDSA_SHA256 ? SIGNATURE.ECDSA_SHA384 : SIGNATURE.ECDSA_SHA256;
                assert.match(verify(signed.replace(signatureAlgorithm, other), { publicKey: privateKey }) as string, /signature value doesn't match/);
            }
        }
    });

    test("only accepts ECDSA signatures with r and s as long as the curve says", () => {
        const zero = Buffer.alloc(1);
        for (const [namedCurve, privateKey, size] of [
            ["P-256", createPrivateKey(ecKey), 32],
            ["P-384", p384, 48],
            ["P-521", p521, 66]
        ] as const) {
            const verifyValue = (makeValue: (data: Buffer) => Buffer) =>
                verify(handMade({ algorithm: SIGNATURE.ECDSA_SHA256, makeValue }), { publicKey: privateKey });
            const concatenated = (data: Buffer) => sign("sha256", data, { key: privateKey, dsaEncoding: "ieee-p1363" });
            const zeros = Buffer.alloc(size);
            assert.deepEqual(verifyValue(concatenated), ["r/a"], namedCurve);
            for (const [name, change] of Object.entries<(r: Buffer, s: Buffer) => Uint8Array[]>({
                "too long": (r, s) => [zero, r, zero, s],
                "zeros at the end": (r, s) => [r, s, zero, zero],
                "an odd length": (r, s) => [r, s.subarray(1)],
                "one byte": () => [zero],
                "r of 0": (_, s) => [zeros, s],
                "s of 0": r => [r, zeros],
                // CVE-2022-21449
                "both of 0": () => [zeros, zeros],
                "short zeros": () => [zero, zero],
                "swapped": (r, s) => [s, r]
            })) {
                const makeValue = (data: Buffer) => {
                    const value = concatenated(data);
                    return Buffer.concat(change(value.subarray(0, size), value.subarray(size)));
                };
                assert.match(verifyValue(makeValue) as string, /signature value doesn't match/, `${namedCurve}: ${name}`);
            }
            const der = verifyValue(data => sign("sha256", data, privateKey));
            assert.match(der as string, /signature value doesn't match/, `${namedCurve}: DER`);
            if (namedCurve === "P-521") {
                // without the zeros that both start with
                const short = verifyValue(data => {
                    for (;;) {
                        const value = concatenated(data);
                        if (value[0] === 0 && value[size] === 0) {
                            return Buffer.concat([value.subarray(1, size), value.subarray(size + 1)]);
                        }
                    }
                });
                assert.match(short as string, /signature value doesn't match/);
            }
        }
    });
});

describe("parameters of RSASSA-PSS (RFC 9231, section 2.3.9)", () => {
    test("takes the parameters of RSA-PSS that are the same as an algorithm without them", async () => {
        const pss = NAMESPACES.dsigMore2007;
        const digest = (uri: string) => `<DigestMethod Algorithm="${uri}"></DigestMethod>`;
        const mask = (content: string, algorithm = `${pss}MGF1`) =>
            `<p:MaskGenerationFunction Algorithm="${algorithm}">${content}</p:MaskGenerationFunction>`;
        const parametersOf = (content: string) => `<p:RSAPSSParams xmlns:p="${pss}">${content}</p:RSAPSSParams>`;
        const signedWith = (parameters: string, hash = "sha256", saltLength = 32) =>
            handMade({
                algorithm: `${pss}rsa-pss`,
                parameters,
                makeValue: data => sign(hash, data, { key: signerKey, ...pssPadding(saltLength) })
            });
        const sha384 = digest(DIGEST.SHA384);
        const all = `${sha384}${mask(sha384)}<p:SaltLength> 48 </p:SaltLength><p:TrailerField>1</p:TrailerField>`;
        const plain = handMade({ algorithm: SIGNATURE.RSA_PSS_SHA256, parameters: parametersOf(""), makeValue: () => Buffer.alloc(256) });
        const key = { publicKey: signerPem };
        await checkBoth([
            ["nothing", signedWith(""), key, "valid"],
            ["no parameters", signedWith(parametersOf("")), key, "valid"],
            ["only the hash", signedWith(parametersOf(sha384), "sha384", 48), key, "valid"],
            ["all of them", signedWith(parametersOf(all), "sha384", 48), key, "valid"],
            [
                "a mask with the defaults",
                signedWith(parametersOf(`${sha384}<p:MaskGenerationFunction></p:MaskGenerationFunction>`), "sha384", 48),
                key,
                "valid"
            ],
            ["another salt than the parameters say", signedWith("", "sha256", 20), key, /signature value doesn't match/],
            ["parameters of an algorithm without them", plain, key, /can't have the element/]
        ]);

        const unsupported = /: Unsupported parameters of RSA-PSS/;
        await checkBoth(
            (
                [
                    [parametersOf("<p:SaltLength>20</p:SaltLength>"), unsupported],
                    [parametersOf("<p:SaltLength>0x20</p:SaltLength>"), unsupported],
                    [parametersOf("<p:TrailerField>2</p:TrailerField>"), unsupported],
                    [parametersOf(digest(DIGEST.SHA1)), unsupported],
                    [parametersOf(sha384 + mask(digest(DIGEST.SHA256))), unsupported],
                    [parametersOf(mask("", "urn:other")), unsupported],
                    // the order in which some signers write them
                    [parametersOf("<p:SaltLength>20</p:SaltLength>" + mask(digest(DIGEST.SHA1))), unsupported],
                    [parametersOf("<p:SaltLength>32</p:SaltLength>" + digest(DIGEST.SHA256)), /can't have the element/],
                    [parametersOf("<p:Other></p:Other>"), /can't have the element/],
                    [parametersOf("") + parametersOf(""), /more than one RSAPSSParams/],
                    ["<RSAPSSParams></RSAPSSParams>", /can't have the element/]
                ] as const
            ).map(([parameters, message]): Case => [parameters, signedWith(parameters), key, message])
        );
    });
});

describe("keys that are only for RSASSA-PSS", () => {
    /** What a key may be restricted to. The types of Node.js require all of it. */
    const pssKeys = (restrictions: { hashAlgorithm?: string; mgf1HashAlgorithm?: string; saltLength?: number }, modulusLength = 2048) =>
        generateKeyPairSync("rsa-pss", { modulusLength, ...restrictions } as { modulusLength: number; publicExponent: number });

    const pss = pssPadding(constants.RSA_PSS_SALTLEN_DIGEST);

    test("signs and verifies with an RSASSA-PSS key", async () => {
        const { RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512 } = SIGNATURE;
        const all = [RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512];
        for (const [restrictions, usable] of [
            [{}, all],
            [{ hashAlgorithm: "sha256" }, [RSA_PSS_SHA256]],
            [{ hashAlgorithm: "sha256", mgf1HashAlgorithm: "sha256", saltLength: 20 }, [RSA_PSS_SHA256]],
            [{ hashAlgorithm: "sha384" }, [RSA_PSS_SHA384]],
            [{ hashAlgorithm: "sha512", saltLength: 64 }, [RSA_PSS_SHA512]]
        ] as const) {
            const { privateKey, publicKey } = pssKeys(restrictions);
            const certificate = certificateWith(publicKey);
            assert.ok(signXml("<r/>", { privateKey, references, idAttributes }).includes(`<SignatureMethod Algorithm="${usable[0]}"/>`));
            for (const signatureAlgorithm of all) {
                const hash = `sha${/sha(\d+)/.exec(signatureAlgorithm)![1]}`;
                const options = { references, signatureAlgorithm, keyInfo: { certificates: [certificate] }, idAttributes };
                const external = { publicKey, sign: (data: Uint8Array) => sign(hash, data, { key: privateKey, ...pss }) };
                if (!(usable as readonly string[]).includes(signatureAlgorithm)) {
                    const message =
                        /can't be used with this key, which is only for RSASSA-PSS with sha\d+, sha\d+ for MGF1, and a salt of at least \d+ bytes$/;
                    assert.throws(() => signXml("<r/>", { ...options, privateKey }), message);
                    await assert.rejects(signXmlAsync("<r/>", { ...options, ...external }), message);
                    continue;
                }
                for (const signed of [
                    signXml("<r/>", { ...options, privateKey }),
                    signXml("<r/>", { ...options, privateKey: privateKey.export({ format: "der", type: "pkcs8" }) }),
                    await signXmlAsync("<r/>", { ...options, ...external })
                ]) {
                    for (const key of [
                        { publicKey },
                        { publicKey: certificate },
                        { trustedKeys: [publicKey] },
                        { trustedCertificates: [certificate] }
                    ]) {
                        assert.deepEqual(verify(signed, key), ["r"]);
                    }
                    const changed = withOtherSignedInfo(signed);
                    assert.match(verify(changed, { publicKey }) as string, /signature value doesn't match/);
                }
            }
        }
    });

    test("rejects an RSASSA-PSS key whose restrictions no algorithm fits", () => {
        // node:crypto itself would sign with the first one, and use SHA-1 for MGF1
        for (const restrictions of [
            { hashAlgorithm: "sha256", mgf1HashAlgorithm: "sha1" },
            { hashAlgorithm: "sha1" },
            { hashAlgorithm: "sha256", saltLength: 33 }
        ]) {
            const { privateKey, publicKey } = pssKeys(restrictions);
            assert.throws(
                () => signXml("<r/>", { privateKey, references }),
                /only for RSASSA-PSS with sha\d+, sha\d+ for MGF1, and a salt of at least/
            );
            const signed = handMade({
                algorithm: SIGNATURE.RSA_PSS_SHA256,
                makeValue: data => (restrictions.mgf1HashAlgorithm ? sign("sha256", data, { key: privateKey, ...pss }) : Buffer.alloc(256))
            });
            assert.match(verify(signed, { publicKey }) as string, /only for RSASSA-PSS with/);
        }
    });

    test("only uses an RSASSA-PSS key for RSASSA-PSS", () => {
        const { privateKey, publicKey } = pssKeys({});
        const options = { privateKey, references, idAttributes };
        assert.throws(() => signXml("<r/>", { ...options, signatureAlgorithm: SIGNATURE.RSA_SHA256 }), /can't be used with this key, .* RSASSA-PSS$/);
        assert.throws(() => signXml("<r/>", { ...options, signatureAlgorithm: SIGNATURE.ECDSA_SHA256 }), /needs an EC key, not rsa-pss/);
        assert.throws(() => signXml("<r/>", { ...options, keyInfo: { keyValue: true } }), /^XmlSignatureError: An RSASSA-PSS key can't be put into/);
        const withRsa = signXml("<r/>", { privateKey: signerKey, references, idAttributes });
        assert.match(verify(withRsa, { publicKey }) as string, /can't be used with this key, .* RSASSA-PSS$/);
    });

    test("limits the size of an RSASSA-PSS key like that of any other for RSA", () => {
        const { privateKey, publicKey } = pssKeys({}, 1024);
        assert.throws(() => signXml("<r/>", { privateKey, references }), /an RSA key of at least 2048 bits, not 1024/);
        const signed = handMade({ algorithm: SIGNATURE.RSA_PSS_SHA256, makeValue: data => sign("sha256", data, { key: privateKey, ...pss }) });
        assert.match(verify(signed, { publicKey }) as string, /1024 bits is not accepted/);
        assert.deepEqual(verify(signed, { publicKey }, { allowRsa1024: true }), ["r/a"]);
    });
});
