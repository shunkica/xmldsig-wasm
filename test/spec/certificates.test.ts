// RFC 5280: whether a trusted CA has issued a certificate. When both are valid is in validity-periods.test.ts.
import assert from "node:assert/strict";
import { generateKeyPairSync, X509Certificate } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { signXml, verifyXmlAsync, verifyXmlStream } from "../../src/index.ts";
import { brokenHashes } from "../../src/x509.ts";
import {
    CERTIFICATE_SIGNATURE,
    certificateBytes,
    createCertificate,
    der,
    onlyForPss,
    pssWithMask,
    pssWithSalt,
    UNKNOWN_KEY
} from "../support/certificate.ts";
import { pool } from "../support/everywhere.ts";
import { enveloped, outcome, signerKey, streamOf, verify, idAttributes } from "../support/helpers.ts";
import { CA, caOf, checkBoth, ec, issued, issuedBy, problemIn, rsa, signedWithCertificate, toPem, trusts, UNTRUSTED } from "../support/issuing.ts";
import type { Case } from "../support/issuing.ts";

/** On a curve that Web Crypto doesn't have. */
const k1 = generateKeyPairSync("ec", { namedCurve: "secp256k1" });

/** By the CA with the key `rsa`. */
const good = issuedBy(rsa, "RSA_SHA256");

const signedByGood = signedWithCertificate(good);

/** Says the same, but somebody else signed it. */
const forged = issuedBy(generateKeyPairSync("rsa", { modulusLength: 2048 }), "RSA_SHA256");

const hex = (text: string) => Buffer.from(text, "hex");

describe("signature of the CA (sections 4.1.1 and 6.1.3)", () => {
    test("accepts in browsers like in Node.js what a trusted CA has issued", async () => {
        const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
        const p521 = generateKeyPairSync("ec", { namedCurve: "secp521r1" });
        await checkBoth(
            (
                [
                    ["RSA", rsa, "RSA_SHA256"],
                    ["RSA", rsa, "RSA_SHA384"],
                    ["RSA", rsa, "RSA_SHA512"],
                    ["RSA", rsa, "PSS_SHA256"],
                    ["RSA", rsa, "PSS_SHA512"],
                    ["P-256", ec, "ECDSA_SHA256"],
                    ["P-256", ec, "ECDSA_SHA512"],
                    ["P-384", p384, "ECDSA_SHA384"],
                    ["P-384", p384, "ECDSA_SHA256"],
                    ["P-521", p521, "ECDSA_SHA512"],
                    // Web Crypto can't use these keys
                    ["secp256k1", k1, "ECDSA_SHA256", UNTRUSTED],
                    ["RSASSA-PSS only", { ...rsa, publicKey: onlyForPss(rsa.publicKey) }, "PSS_SHA512", UNTRUSTED]
                ] as const
            ).map(([name, ca, signature, inBrowsers]): Case => [
                `${name} with ${signature}`,
                signedWithCertificate(issuedBy(ca, signature)),
                trusts(caOf(ca)),
                "valid",
                {},
                inBrowsers
            ])
        );
    });

    test("doesn't accept what a trusted CA hasn't issued", async () => {
        const changed = Buffer.from(good.raw);
        changed[changed.indexOf("signer")] ^= 1;
        await checkBoth([
            ["by somebody else with the name of the CA", signedWithCertificate(forged), trusts(caOf(rsa)), UNTRUSTED],
            ["the same, but for the signature", signedWithCertificate(forged), trusts(good), UNTRUSTED],
            ["without a signature", signedWithCertificate(createCertificate(issued)), trusts(caOf(ec)), UNTRUSTED],
            ["changed", signedWithCertificate(new X509Certificate(changed)), trusts(caOf(rsa)), UNTRUSTED]
        ]);
    });

    test("isn't affected by other certificates in KeyInfo", async () => {
        const signedNextTo = (other: X509Certificate) => signXml("<r/>", { ...enveloped, keyInfo: { certificates: [other, good] } });
        await checkBoth([
            ["a forged one", signedNextTo(forged), trusts(caOf(rsa)), "valid"],
            ["one whose signature algorithm can't be read", signedNextTo(issuedBy(rsa, "PSS_MD5_LONG_TAG")), trusts(caOf(rsa)), "valid"]
        ]);
    });

    test("accepts what a trusted CA has issued next to trustedKeys", async () => {
        await checkBoth([["next to trustedKeys", signedByGood, { ...trusts(caOf(rsa)), trustedKeys: toPem(caOf(ec)) }, "valid"]]);
    });

    test("each function passes allowSha1Certificates on", async () => {
        const xml = signedWithCertificate(issuedBy(rsa, "RSA_SHA1"));
        const known = trusts(caOf(rsa));
        for (const [allowSha1Certificates, expected] of [
            [false, /with SHA-1, which is broken and has to be allowed/],
            [true, /^r$/]
        ] as const) {
            for (const key of [known, { findKey: () => known }]) {
                assert.match(String(verify(xml, key, { allowSha1Certificates })), expected);
                assert.match(String(outcome(await verifyXmlAsync(xml, { key, allowSha1Certificates, idAttributes }))), expected);
                assert.match(String(outcome(await verifyXmlStream(streamOf(xml), { key, allowSha1Certificates, idAttributes }))), expected);
            }
            assert.match(String(outcome(await pool.verifyXml(xml, { key: known, allowSha1Certificates, idAttributes }))), expected);
            assert.match(String(outcome(await pool.verifyXmlStream(streamOf(xml), { key: known, allowSha1Certificates, idAttributes }))), expected);
        }
    });
});

describe("parameters of RSASSA-PSS (RFC 4055, section 3.1)", () => {
    test("doesn't accept other parameters than the CA signed with", async () => {
        await checkBoth([
            ["the wrong hash for the mask", signedWithCertificate(issuedBy(rsa, "PSS_OTHER_MASK")), trusts(caOf(rsa)), UNTRUSTED],
            ["another function for the mask", signedWithCertificate(issuedBy(rsa, "PSS_OTHER_MASK_FUNCTION")), trusts(caOf(rsa)), UNTRUSTED],
            ["another trailer", signedWithCertificate(issuedBy(rsa, "PSS_OTHER_TRAILER")), trusts(caOf(rsa)), UNTRUSTED]
        ]);
        // which OpenSSL has rejected before
        assert.throws(() => brokenHashes(issuedBy(rsa, "PSS_OTHER_MASK_FUNCTION").raw), /Unsupported parameters of RSASSA-PSS/);
    });

    test("reads the length of the salt that a CA signed with", async () => {
        const withSalt = (length: number, claimed: number[]) => signedWithCertificate(issuedBy(rsa, pssWithSalt(length, Uint8Array.from(claimed))));
        const key = trusts(caOf(rsa));
        await checkBoth([
            ["none, which means 20", signedWithCertificate(issuedBy(rsa, "PSS_DEFAULT_SALT")), key, "valid"],
            ["0", withSalt(0, [0]), key, "valid"],
            ["20", withSalt(20, [20]), key, "valid"],
            ["127", withSalt(127, [127]), key, "valid"],
            ["128", withSalt(128, [0, 128]), key, "valid"],
            // the most for 2048 bits
            ["222", withSalt(222, [0, 222]), key, "valid"],
            ["64 instead of 32", withSalt(64, [32]), key, UNTRUSTED],
            ["0 instead of 128", withSalt(0, [0, 128]), key, UNTRUSTED],
            ["1 instead of 256", withSalt(1, [1, 0]), key, UNTRUSTED],
            ["a negative one", withSalt(128, [128]), key, UNTRUSTED],
            ["a large one", withSalt(32, [0x7f, 0xff]), key, UNTRUSTED]
        ]);
        // OpenSSL ignores what doesn't fit into 32 bits
        assert.equal(problemIn(await web.verifyXml(withSalt(32, [1, 0, 0, 0, 32]), { key, idAttributes })), UNTRUSTED);
    });
});

describe("weak signatures of a CA", () => {
    test("doesn't accept what a CA signed with a broken hash", async () => {
        const sha1 =
            "UNTRUSTED_KEY: The CA signed the signing certificate with SHA-1, which is broken and has to be allowed with allowSha1Certificates";
        const md5 = "UNTRUSTED_KEY: The CA signed the signing certificate with MD5, which is broken";
        const unreadable = "UNTRUSTED_KEY: The signature algorithm of the signing certificate can't be read";
        // Web Crypto can't verify most of these
        for (const [what, by, signature, expected, withSha1, isInBrowsers = false] of [
            ["ECDSA with SHA-256", ec, "ECDSA_SHA256", "valid", "valid", true],
            ["ECDSA with SHA-1", ec, "ECDSA_SHA1", sha1, "valid", true],
            ["RSA with SHA-1", rsa, "RSA_SHA1", sha1, "valid", true],
            ["RSA with MD5", rsa, "RSA_MD5", md5, md5],
            ["RSASSA-PSS with SHA-1", rsa, "PSS_SHA1", sha1, "valid"],
            ["RSASSA-PSS without parameters, which means SHA-1", rsa, "PSS_DEFAULT", sha1, "valid"],
            ["RSASSA-PSS with MD5", rsa, "PSS_MD5", md5, md5],
            ["RSASSA-PSS with parameters that can't be read", rsa, "PSS_MD5_LONG_TAG", unreadable, unreadable],
            ["SHA-256, also for the mask", rsa, pssWithMask("sha256", "sha256"), "valid", "valid", true],
            ["SHA-256, and SHA-1 for the mask", rsa, pssWithMask("sha256", "sha1"), sha1, "valid"],
            ["SHA-256, and nothing for the mask, which means SHA-1", rsa, pssWithMask("sha256", undefined), sha1, "valid"],
            ["SHA-256, and MD5 for the mask", rsa, pssWithMask("sha256", "md5"), md5, md5],
            ["SHA-1, and SHA-256 for the mask", rsa, pssWithMask("sha1", "sha256"), sha1, "valid"],
            // the message doesn't advise an option that doesn't help
            ["SHA-1, and MD5 for the mask", rsa, pssWithMask("sha1", "md5"), md5, md5],
            ["MD5, and SHA-1 for the mask", rsa, pssWithMask("md5", "sha1"), md5, md5],
            ["MD5, and SHA-256 for the mask", rsa, pssWithMask("md5", "sha256"), md5, md5]
        ] as const) {
            // the signature of the CA's own certificate doesn't matter
            const ca = caOf(by, { issuerKey: by.privateKey, signature: by === rsa ? "RSA_MD5" : "ECDSA_SHA1" });
            const certificate = issuedBy(by, signature);
            const xml = signedWithCertificate(certificate);
            const inBrowsers = (problem: string) => (isInBrowsers ? problem : UNTRUSTED);
            await checkBoth([
                [what, xml, trusts(ca), expected, {}, inBrowsers(expected)],
                [`${what}, allowed for the document`, xml, trusts(ca), expected, { allowSha1: true }, inBrowsers(expected)],
                [`${what}, allowed`, xml, trusts(ca), withSha1, { allowSha1Certificates: true }, inBrowsers(withSha1)],
                // neither does this one if the certificate or its key is trusted
                [`${what}, trusted itself`, xml, trusts(ca, certificate), "valid"],
                [`${what}, with a trusted key`, xml, { ...trusts(ca), trustedKeys: toPem(certificate) }, "valid"]
            ]);
        }
    });

    test("doesn't accept what a CA with a small key signed", async () => {
        const small = (bits: number) => `UNTRUSTED_KEY: The CA of the signing certificate has an RSA key of ${bits} bits, which is not accepted`;
        const needsOption = `${small(1024)} unless allowRsa1024 is set`;
        const [rsa1024, rsa768] = [1024, 768].map(modulusLength => generateKeyPairSync("rsa", { modulusLength }));
        const onlyPss = generateKeyPairSync("rsa-pss", { modulusLength: 1024 });
        const by1024 = signedWithCertificate(issuedBy(rsa1024, "RSA_SHA256"));
        const by768 = signedWithCertificate(issuedBy(rsa768, "RSA_SHA256"));
        const byOnlyPss = signedWithCertificate(issuedBy(onlyPss, "PSS_SHA256"));
        const allowRsa1024 = true;
        await checkBoth([
            ["1024 bits", by1024, trusts(caOf(rsa1024)), needsOption],
            ["1024 bits, allowed", by1024, trusts(caOf(rsa1024)), "valid", { allowRsa1024 }],
            ["768 bits", by768, trusts(caOf(rsa768)), small(768)],
            ["768 bits, allowed", by768, trusts(caOf(rsa768)), small(768), { allowRsa1024 }],
            ["1024 bits, only for RSASSA-PSS", byOnlyPss, trusts(caOf(onlyPss)), needsOption, {}, UNTRUSTED],
            ["1024 bits, only for RSASSA-PSS, allowed", byOnlyPss, trusts(caOf(onlyPss)), "valid", { allowRsa1024 }, UNTRUSTED]
        ]);
    });
});

describe("name of the CA (section 7.1)", () => {
    test("finds the CA by its name, whatever the case and the white space", async () => {
        const digits = der(0x12, Buffer.from("12"));
        const wide = der(0x1c, Buffer.from("\0\0\0C\0\0\0A"));
        await checkBoth([
            ["another name", signedByGood, trusts(caOf(rsa, { subject: "CB" })), UNTRUSTED],
            ["another case and white space", signedByGood, trusts(caOf(rsa, { subject: " c  A " })), "valid"],
            ["another type of string", signedByGood, trusts(caOf(rsa, { subject: der(0x13, Buffer.from("CA")) })), "valid"],
            ["two bytes for each character", signedByGood, trusts(caOf(rsa, { subject: der(0x1e, Buffer.from("\0C\0A")) })), "valid"],
            [
                "a string of digits",
                signedWithCertificate(issuedBy(rsa, "RSA_SHA256", { issuer: digits })),
                trusts(caOf(rsa, { subject: digits })),
                "valid"
            ],
            [
                "four bytes for each character",
                signedWithCertificate(issuedBy(rsa, "RSA_SHA256", { issuer: wide })),
                trusts(caOf(rsa, { subject: wide })),
                "valid"
            ],
            // browsers don't read that type, and only compare the bytes
            ["four bytes for each character, only of the CA", signedByGood, trusts(caOf(rsa, { subject: wide })), "valid", {}, UNTRUSTED]
        ]);
    });

    test("accepts a certificate if any trusted certificate of its CA is good", async () => {
        const outdated = caOf(rsa, { validTo: "20210101000000Z" });
        const renewed = caOf(rsa);
        // these only have the same name
        const [other, unsupported, unreadable] = [caOf(ec), caOf(k1), caOf({ publicKey: UNKNOWN_KEY })];
        // names the serial number of the CA's old certificate
        const withSerialNumber = signedWithCertificate(issuedBy(rsa, "RSA_SHA256", { authority: 2 }));
        const old = caOf(rsa, { serialNumber: 2, validTo: "20210101000000Z" });
        const hasExpired = /^CERTIFICATE_PERIOD: The CA of the signing certificate expired on /;
        await checkBoth([
            ["before a renewed one", signedByGood, trusts(outdated, renewed), "valid"],
            ["after a renewed one", signedByGood, trusts(renewed, outdated), "valid"],
            ["after others", signedByGood, trusts(other, unsupported, unreadable, renewed), "valid"],
            ["before others", signedByGood, trusts(renewed, other, unsupported, unreadable), "valid"],
            ["the old one is named, before a renewed one", withSerialNumber, trusts(old, renewed), "valid"],
            ["the old one is named, after a renewed one", withSerialNumber, trusts(renewed, old), "valid"],
            ["the old one is named, only a renewed one", withSerialNumber, trusts(renewed), "valid"],
            ["the old one is named, and is the only one", withSerialNumber, trusts(old), hasExpired],
            ["only an outdated one, after others", signedByGood, trusts(other, unreadable, outdated), hasExpired],
            ["only an outdated one, but the key is trusted too", signedByGood, { ...trusts(outdated), trustedKeys: toPem(good) }, "valid"],
            ["only others", signedByGood, trusts(other, unreadable), UNTRUSTED]
        ]);
    });
});

describe("extensions of the CA (section 4.2)", () => {
    test("only takes a certificate for that of a CA if it clearly says so", async () => {
        const signed = signedWithCertificate(issuedBy(ec, "ECDSA_SHA256"));
        const [constraints, keyUsage, name] = ["551d13", "551d0f", "551d11"];
        const [addressBlocks, asNumbers, proxyCertInfo] = ["2b06010505070107", "2b06010505070108", "2b0601050507010e"];
        const netscapeType = "6086480186f8420101";
        const isCa = [constraints, hex("30030101ff")] as const;
        const expected = (isAccepted: boolean) => (isAccepted ? "valid" : UNTRUSTED);
        await checkBoth(
            (
                [
                    ["nothing", [], false],
                    ["a CA", [isCa], true],
                    ["a CA with a path length", [[constraints, hex("30060101ff020100")]], true],
                    ["a CA that can sign certificates", [isCa, [keyUsage, hex("03020106")]], true],
                    ["a CA that can only sign certificates", [isCa, [keyUsage, hex("03020204")]], true],
                    ["a CA that can only sign something else", [isCa, [keyUsage, hex("03020780")]], false],
                    ["a CA that can't do anything", [isCa, [keyUsage, hex("030100")]], false],
                    ["only the key usage", [[keyUsage, hex("03020204")]], false],
                    ["no CA", [[constraints, hex("3000")]], false],
                    ["explicitly no CA", [[constraints, hex("3003010100")]], false],
                    ["a BOOLEAN without content", [[constraints, hex("30020100")]], false],
                    ["a BOOLEAN of two bytes", [[constraints, hex("30040102ffff")]], false],
                    // DER only has 0xff for true, but OpenSSL takes anything other than 0
                    ["a BOOLEAN of 1", [[constraints, hex("3003010101")]], true, false],
                    ["a negative path length", [[constraints, hex("30060101ff0201ff")]], false],
                    ["something after the path length", [[constraints, hex("30080101ff0201000500")]], false],
                    ["constraints that end early", [[constraints, hex("30040101ff")]], false],
                    ["constraints that are empty", [[constraints, hex("")]], false],
                    ["a bit among those that aren't used", [isCa, [keyUsage, hex("03020304")]], false],
                    ["more unused bits than there are", [isCa, [keyUsage, hex("03020804")]], false],
                    ["a key usage without content", [isCa, [keyUsage, hex("0300")]], false],
                    ["a key usage that isn't one", [isCa, [keyUsage, hex("0401ff")]], false],
                    ["two constraints", [isCa, isCa], false],
                    ["two constraints that differ", [isCa, [constraints, hex("3000")]], false],
                    ["two key usages", [isCa, [keyUsage, hex("03020204")], [keyUsage, hex("03020780")]], false],
                    ["two of another extension", [isCa, [name, hex("3000")], [name, hex("3000")]], false],
                    ["another extension that isn't one", [isCa, [name, hex("0500")]], false],
                    ["address blocks", [isCa, [addressBlocks, hex("3000")]], true],
                    ["address blocks that aren't any", [isCa, [addressBlocks, hex("0500")]], false],
                    ["AS numbers", [isCa, [asNumbers, hex("3000")]], true],
                    ["AS numbers that aren't any", [isCa, [asNumbers, hex("0500")]], false],
                    ["a type of Netscape", [isCa, [netscapeType, hex("03020007")]], true],
                    ["a type of Netscape that isn't one", [isCa, [netscapeType, hex("0500")]], false],
                    ["a proxy certificate", [isCa, [proxyCertInfo, hex("300c300a06082b06010505071501")]], false]
                ] as [string, [string, Uint8Array][], boolean, boolean?][]
            ).map(([what, extensions, inNode, inBrowsers = inNode]): Case => [
                what,
                signed,
                trusts(createCertificate({ subject: "CA", issuer: "CA", publicKey: ec.publicKey, extensions })),
                expected(inNode),
                {},
                expected(inBrowsers)
            ])
        );
    });
});

describe("encoding (section 4.1)", () => {
    test("only accepts in browsers what a CA has signed if that is a well-formed certificate", async () => {
        /** Of a type that no name has. */
        const oddName = der(0x80, Buffer.from("CA"));
        const ECDSA_SHA256 = der(0x06, hex("2a8648ce3d040302"));
        type Details = Partial<Parameters<typeof certificateBytes>[0]>;
        for (const [what, details, isAccepted = false, subject = "CA"] of [
            ["nothing wrong", {}, true],
            ["another extension", { extensions: [["551d11", hex("3000")]] }, true],
            ["an extension whose OID has a number with a zero in front", { extensions: [["551d8011", hex("3000")]] }],
            ["an extension whose OID ends early", { extensions: [["551d91", hex("3000")]] }],
            ["an extension without an OID", { extensions: [["", hex("3000")]] }],
            ["no version, which is the first one", { changeFields: ([, ...fields]) => fields }, true],
            ["the version 4", { changeFields: ([, ...fields]) => [hex("a003020103"), ...fields] }],
            ["a version of two bytes", { changeFields: ([, ...fields]) => [hex("a00402020002"), ...fields] }],
            ["a serial number without content", { changeFields: ([version, , ...fields]) => [version, hex("0200"), ...fields] }],
            ["unique identifiers", { changeFields: fields => [...fields, der(0x81, hex("0001")), der(0x82, hex("0002"))] }, true],
            ["an algorithm whose NULL has content", { signature: [der(0x30, ECDSA_SHA256, der(0x05, hex("00"))), "sha256"] }],
            ["a subject that isn't text", { subject: oddName }],
            ["an issuer that isn't text", { issuer: oddName }, false, oddName],
            ["no issuer, and a CA whose name isn't text", { issuer: "" }, false, oddName],
            ["unused bits in the signature", { changeSignature: bits => Buffer.concat([Uint8Array.of(1), bits.subarray(1)]) }],
            ["a signature whose length takes more bytes than needed", { changeSignature: bits => Buffer.concat([hex("003081"), bits.subarray(2)]) }]
        ] as [string, Details, boolean?, (string | Uint8Array)?][]) {
            const ca = certificateBytes({ ...CA, subject, publicKey: ec.publicKey });
            const raw = certificateBytes({ ...issued, issuerKey: ec.privateKey, ...details });
            const signed = await web.signXml("<r/>", { privateKey: signerKey, keyInfo: { certificates: [raw] } });
            const verifyWith = async (trusted: Uint8Array) => problemIn(await web.verifyXml(signed, { key: { trustedCertificates: [trusted] } }));
            assert.equal(await verifyWith(ca), isAccepted ? "valid" : UNTRUSTED, what);
            // that doesn't matter if it is trusted itself
            assert.equal(await verifyWith(raw), "valid", what);
        }
    });

    test("only accepts a certificate that names two algorithms if it is trusted itself", async () => {
        const odd = issuedBy(rsa, "RSA_SHA256", { outerSignature: "RSA_SHA512" });
        const [algorithm] = CERTIFICATE_SIGNATURE.RSA_SHA256;
        const unsigned = issuedBy(rsa, [algorithm, "sha512"], { outerSignature: "RSA_SHA512" });
        await checkBoth([
            ["next to the certificate", signedByGood, trusts(odd, good), "valid"],
            ["next to the CA", signedByGood, trusts(odd, caOf(rsa)), "valid"],
            ["as the certificate", signedWithCertificate(odd), trusts(odd), "valid"],
            ["as the publicKey", signedByGood, { publicKey: odd.toString() }, "valid"],
            ["for its key", signedByGood, { trustedKeys: toPem(odd) }, "valid"],
            // nobody checks the signature of a certificate that is trusted itself
            ["as the CA", signedByGood, trusts(caOf(rsa, { outerSignature: "RSA_SHA512" })), "valid"],
            ["issued by the CA", signedWithCertificate(odd), trusts(caOf(rsa)), UNTRUSTED],
            ["issued by the CA, with the algorithm that isn't signed", signedWithCertificate(unsigned), trusts(caOf(rsa)), UNTRUSTED]
        ]);
    });
});
