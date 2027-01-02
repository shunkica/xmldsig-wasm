// A KeyInfo that only says which certificate it is: `trustedCertificates` finds it among those that it has.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import type { X509Certificate } from "node:crypto";
import { describe, test } from "node:test";
import { DIGEST, listSignatures, verifyXml } from "../../src/index.ts";
import { readCertificateIds } from "../../src/x509.ts";
import { createCertificate, der, serialOf, UNKNOWN_KEY } from "../support/certificate.ts";
import { caCertificate, certificateOf, idAttributes, signerCertificate } from "../support/helpers.ts";
import { caOf, checkBoth, codeOf, ec, issued, issuedBy, lenient, problemOf, rsa, signerOf, toPem, trusts } from "../support/issuing.ts";
import type { Case } from "../support/issuing.ts";
import {
    digest,
    inX509Data,
    issuerSerial,
    keyIdentifier,
    otherCertificate,
    rsaKeyValue,
    signedWithKeyInfo,
    signWithKeyInfo,
    ski,
    tokenReference,
    x509Data
} from "../support/key-info.ts";

const skiOf = ({ raw }: X509Certificate) => readCertificateIds(raw).subjectKeyId!;

const hashOf = ({ raw }: X509Certificate, name: string) => createHash(name).update(raw).digest("base64");

/** Another key has made the signature, or the document was signed with something else. */
const mismatch = (names: string) =>
    "SIGNATURE_MISMATCH: The signature value doesn't match SignedInfo and the key" +
    `. KeyInfo only has the ${names} of the certificate, so it may be another one than in trustedCertificates`;

const notFound = (names: string) => `UNTRUSTED_KEY: None of the trustedCertificates has the ${names} that KeyInfo identifies the certificate by`;

const signer = signerCertificate;
const all = trusts(caCertificate, otherCertificate, signer, certificateOf("ec"));

/** In two ways. */
const x509Ids = (certificate: X509Certificate) => issuerSerial(serialOf(certificate)) + digest(DIGEST.SHA256, hashOf(certificate, "sha256"));

/** For the key of the tests, with a serial number of one byte. */
const withSerial = (serialNumber: number, details: Partial<Parameters<typeof createCertificate>[0]> = {}) =>
    createCertificate({ ...issued, serialNumber, ...details });

describe("what identifies a certificate", () => {
    const serial = serialOf(signer);

    test("finds a trusted certificate by its serial number, SubjectKeyIdentifier or hash", async () => {
        for (const keyInfo of [
            issuerSerial(serial, "CN=Test CA,O=Test,C=HR"),
            // as WSS4J writes it
            tokenReference(issuerSerial(serial)),
            ski(skiOf(signer)),
            tokenReference(keyIdentifier("X509SubjectKeyIdentifier", Buffer.from(skiOf(signer)).toString("base64"))),
            tokenReference(keyIdentifier("ThumbprintSHA1", hashOf(signer, "sha1"))),
            digest(DIGEST.SHA1, hashOf(signer, "sha1")),
            digest(DIGEST.SHA256, hashOf(signer, "sha256")),
            digest(DIGEST.SHA384, hashOf(signer, "sha384")),
            digest(DIGEST.SHA512, hashOf(signer, "sha512")),
            // any of several
            digest(DIGEST.SHA256, hashOf(signer, "sha256")) + digest(DIGEST.SHA256, "AAAA"),
            digest(DIGEST.SHA256, "AAAA") + digest(DIGEST.SHA256, hashOf(signer, "sha256"))
        ]) {
            const signed = signedWithKeyInfo(keyInfo);
            assert.equal(await codeOf(signed, all), "valid", keyInfo);
            assert.equal(await signerOf(signed, all), signer.raw.toString("base64"), keyInfo);
            assert.equal(await codeOf(signed, trusts(caCertificate, otherCertificate)), "UNTRUSTED_KEY", keyInfo);
        }
    });

    test("doesn't need the name of the issuer, which can be written in many ways", async () => {
        await checkBoth(
            ["C=HR, O=Test, CN=Test CA", "/C=HR/O=Test/CN=Test CA", "CN=somebody else", ""].map((name): Case => [
                name,
                signedWithKeyInfo(issuerSerial(serial, name)),
                all,
                "valid"
            ])
        );
    });

    test("reads serial numbers as decimal numbers", async () => {
        const [five, negative, zero] = [5, 0xff, 0].map(serialNumber => withSerial(serialNumber));
        await checkBoth([
            ["white space", signedWithKeyInfo(issuerSerial(`\n  ${serial}\n`)), all, "valid"],
            ["zeros before it", signedWithKeyInfo(issuerSerial(`000${serial}`)), all, "valid"],
            ["a sign", signedWithKeyInfo(issuerSerial("+05")), trusts(five), "valid"],
            ["a negative one", signedWithKeyInfo(issuerSerial("-1")), trusts(five, negative), "valid"],
            ["a negative one with zeros", signedWithKeyInfo(issuerSerial("-001")), trusts(five, negative), "valid"],
            ["a negative one for a positive one", signedWithKeyInfo(issuerSerial("-5")), trusts(five), notFound("serial number")],
            ["two signs", signedWithKeyInfo(issuerSerial("+-1")), trusts(negative), notFound("serial number")],
            ["the same bytes without a sign", signedWithKeyInfo(issuerSerial("255")), trusts(five, negative), notFound("serial number")],
            ["zero", signedWithKeyInfo(issuerSerial("00")), trusts(zero), "valid"],
            ["zero with a sign", signedWithKeyInfo(issuerSerial("-0")), trusts(zero), "valid"],
            ["zeros with a sign", signedWithKeyInfo(issuerSerial("-000")), trusts(zero), "valid"],
            ["hexadecimal", signedWithKeyInfo(issuerSerial(signer.serialNumber)), all, notFound("serial number")],
            ["none", signedWithKeyInfo(issuerSerial("")), all, notFound("serial number")]
        ]);
    });

    test("only finds a certificate that has what KeyInfo says", async () => {
        const sha256 = hashOf(signer, "sha256");
        const withoutExtension = withSerial(1);
        await checkBoth([
            ["another SubjectKeyIdentifier", signedWithKeyInfo(ski(Uint8Array.of(1, 2, 3))), all, notFound("SubjectKeyIdentifier")],
            ["a certificate without one", signedWithKeyInfo(ski(skiOf(signer))), trusts(withoutExtension), notFound("SubjectKeyIdentifier")],
            ["another hash", signedWithKeyInfo(digest(DIGEST.SHA256, hashOf(caCertificate, "sha1"))), all, notFound("hash")],
            ["the hash of another algorithm", signedWithKeyInfo(digest(DIGEST.SHA512, sha256)), all, notFound("hash")],
            ["an unknown algorithm", signedWithKeyInfo(digest("urn:unknown", sha256)), all, notFound("hash")],
            ["an X509Digest of another namespace", signedWithKeyInfo(digest(DIGEST.SHA256, sha256, "urn:other")), all, /no certificate or KeyValue$/],
            ["an X509SubjectName", signedWithKeyInfo(inX509Data("<X509SubjectName>CN=signer,O=Test,C=HR</X509SubjectName>")), all, /or KeyValue$/],
            ["a KeyName", signedWithKeyInfo("<KeyName>signer</KeyName>"), all, /or KeyValue$/],
            [
                "several that are wrong",
                signedWithKeyInfo(issuerSerial("1") + ski(Uint8Array.of(1)) + digest(DIGEST.SHA256, "AAAA")),
                all,
                notFound("serial number and SubjectKeyIdentifier and hash")
            ],
            [
                "several of which one is right",
                signedWithKeyInfo(issuerSerial("1") + ski(Uint8Array.of(1)) + digest(DIGEST.SHA256, sha256)),
                all,
                "valid"
            ]
        ]);
    });
});

describe("which of the trusted certificates is accepted", () => {
    test("only the one whose key made the signature", async () => {
        const byOther = signWithKeyInfo({ privateKey: rsa.privateKey }, { xml: issuerSerial("5") });
        const [forOther, forSigner] = [withSerial(5, { publicKey: rsa.publicKey, issuer: "another CA" }), withSerial(5)];
        await checkBoth([
            ["the certificate of another key", signedWithKeyInfo(issuerSerial(serialOf(otherCertificate))), all, mismatch("serial number")],
            ["with the same serial number", signedWithKeyInfo(issuerSerial("5")), trusts(forOther, forSigner), "valid"],
            ["the other key", byOther, trusts(forOther, forSigner), "valid"],
            ["the other key, whose certificate isn't trusted", byOther, trusts(forSigner), mismatch("serial number")]
        ]);
        assert.equal(await signerOf(signedWithKeyInfo(issuerSerial("5")), trusts(forOther, forSigner)), forSigner.raw.toString("base64"));
        assert.equal(await signerOf(byOther, trusts(forOther, forSigner)), forOther.raw.toString("base64"));
    });

    test("the one that KeyInfo fits best, if several have the key", async () => {
        const extensions = [["551d0e", Buffer.from("0404aabbccdd", "hex")]] as const;
        const sameId = ski(Buffer.from("aabbccdd", "hex"));
        const [first, second] = [5, 6].map(serialNumber => withSerial(serialNumber, { extensions }));
        const expired = withSerial(5, { extensions, validTo: "20210101000000Z" });
        const sha = digest(DIGEST.SHA256, hashOf(second, "sha256"));
        for (const keyInfo of [issuerSerial("6") + sameId, sameId + sha, issuerSerial("6") + sameId + sha]) {
            for (const trusted of [trusts(first, second), trusts(second, first)]) {
                assert.equal(await signerOf(signedWithKeyInfo(keyInfo), trusted), second.raw.toString("base64"), keyInfo);
            }
        }
        // nothing says which one it is
        assert.equal(await signerOf(signedWithKeyInfo(sameId), trusts(first, second)), first.raw.toString("base64"));
        await checkBoth([
            ["only the SubjectKeyIdentifier", signedWithKeyInfo(sameId), trusts(expired, second), "valid"],
            // the serial number can also be that of the certificate of the CA
            [
                "one that is valid, although an expired one fits better",
                signedWithKeyInfo(issuerSerial("5") + sameId),
                trusts(expired, second),
                "valid"
            ],
            // KeyInfo can also identify the certificate of the CA, and in more ways
            ["another one fits better", signedWithKeyInfo(issuerSerial("6") + x509Ids(otherCertificate)), trusts(otherCertificate, second), "valid"]
        ]);
    });

    test("not one that a trusted CA has issued, because only its certificate says so", async () => {
        const certificate = issuedBy(ec, "ECDSA_SHA256", { serialNumber: 7 });
        await checkBoth([
            ["with the certificate", signedWithKeyInfo(x509Data(certificate)), trusts(caOf(ec)), "valid"],
            ["without it", signedWithKeyInfo(issuerSerial("7")), trusts(caOf(ec)), notFound("serial number")]
        ]);
    });

    test("only while it is valid", async () => {
        const expired = withSerial(5, { validFrom: "20200101000000Z", validTo: "20210101000000Z" });
        const renewed = withSerial(6);
        const signed = signedWithKeyInfo(issuerSerial("5"));
        const validAt = new Date("2020-06-01");
        await checkBoth([
            ["expired", signed, trusts(expired), /^CERTIFICATE_PERIOD: The signing certificate expired on /],
            ["at the time", signed, { ...trusts(expired), validAt }, "valid"],
            // KeyInfo says that it is the old one
            ["also renewed", signed, trusts(renewed, expired), /^CERTIFICATE_PERIOD: /],
            ["also renewed with the same serial number", signed, trusts(expired, withSerial(5)), "valid"]
        ]);
    });

    test("not one whose key isn't supported, which doesn't affect the others", async () => {
        const unusable = withSerial(5, { publicKey: UNKNOWN_KEY });
        const signed = signedWithKeyInfo(issuerSerial("5"));
        await checkBoth([
            ["alone", signed, trusts(unusable), /^undefined: The trusted certificate has a key that isn't supported: ./],
            ["next to another one", signed, trusts(unusable, withSerial(5)), "valid"]
        ]);
    });

    test("not one whose fields can't be read, which doesn't affect the others", () => {
        const signed = signedWithKeyInfo(issuerSerial("5") + digest(DIGEST.SHA256, hashOf(lenient, "sha256")));
        const bySerial = signedWithKeyInfo(issuerSerial("5"));
        assert.ok(verifyXml(signed, { key: { trustedCertificates: [lenient] }, idAttributes }).valid);
        for (const [trustedCertificates, valid] of [
            [[lenient], false],
            [[lenient, withSerial(5)], true]
        ] as const) {
            assert.equal(verifyXml(bySerial, { key: { trustedCertificates }, idAttributes }).valid, valid);
        }
    });

    test("finds one whose extensions can't be read by its serial number", async () => {
        const malformed = withSerial(5, { extensions: [["551d0e", der(0x30)]] });
        await checkBoth([
            ["by its serial number", signedWithKeyInfo(issuerSerial("5")), trusts(malformed), "valid"],
            ["by its SubjectKeyIdentifier", signedWithKeyInfo(ski(Uint8Array.of(1))), trusts(malformed), notFound("SubjectKeyIdentifier")]
        ]);
    });
});

describe("with something else in KeyInfo", () => {
    const serial = issuerSerial(serialOf(signer));

    test("isn't used next to a certificate that can be read", async () => {
        await checkBoth([
            [
                "one that isn't trusted",
                signedWithKeyInfo(serial + x509Data(withSerial(1))),
                all,
                /^UNTRUSTED_KEY: The signing certificate is not trusted$/
            ],
            ["one of another key", signedWithKeyInfo(serial + x509Data(otherCertificate)), all, /^SIGNATURE_MISMATCH: [^.]*$/],
            ["one that can't be read", signedWithKeyInfo(serial + x509Data("AAAA")), all, "valid"],
            ["both wrong", signedWithKeyInfo(issuerSerial("1") + x509Data("AAAA")), all, /X509Certificate is not a certificate/]
        ]);
    });

    test("is used next to a KeyValue, and the other way around", async () => {
        const expired = withSerial(5, { validTo: "20210101000000Z" });
        const keyValue = rsaKeyValue(signer);
        const trustedKeys = toPem(signer);
        await checkBoth([
            ["both right", signedWithKeyInfo(keyValue + serial), all, "valid"],
            ["an unknown serial number", signedWithKeyInfo(keyValue + issuerSerial("1")), all, "valid"],
            ["the serial number of another certificate", signedWithKeyInfo(keyValue + issuerSerial(serialOf(otherCertificate))), all, "valid"],
            ["a KeyValue that can't be read", signedWithKeyInfo(`<KeyValue/>${serial}`), all, "valid"],
            ["the KeyValue of another key", signedWithKeyInfo(rsaKeyValue(otherCertificate) + serial), all, "valid"],
            ["with the key of a renewed certificate", signedWithKeyInfo(keyValue + issuerSerial("5")), trusts(expired, withSerial(6)), "valid"],
            ["only trustedKeys", signedWithKeyInfo(keyValue + serial), { trustedKeys }, "valid"],
            ["trustedKeys, without the KeyValue", signedWithKeyInfo(serial), { trustedKeys }, /no certificate or KeyValue$/],
            ["trustedKeys next to the certificate", signedWithKeyInfo(serial), { ...trusts(signer), trustedKeys: toPem(otherCertificate) }, "valid"],
            ["acceptAnyCertificate", signedWithKeyInfo(serial), { acceptAnyCertificate: true }, /^undefined: KeyInfo has no certificate$/]
        ]);
    });

    test("names the SecurityTokenReference only if it doesn't identify a certificate either", async () => {
        const reference = tokenReference(keyIdentifier("ThumbprintSHA1", hashOf(otherCertificate, "sha1")));
        await checkBoth([
            ["of another key", signedWithKeyInfo(reference), all, mismatch("hash")],
            ["not trusted", signedWithKeyInfo(reference), trusts(signer), notFound("hash")],
            ["trustedKeys", signedWithKeyInfo(reference), { trustedKeys: toPem(signer) }, /SecurityTokenReference has neither a certificate nor/],
            ["with a KeyValue of another key", signedWithKeyInfo(tokenReference() + rsaKeyValue(otherCertificate)), all, /can't be read: wsse:Sec/]
        ]);
    });

    test("identifies no more certificates in each way than KeyInfo can have", async () => {
        const limits = { maxCertificates: 4 };
        const lookup = { findKey: () => all };
        const bySerialNumber = (count: number) => issuerSerial("1").repeat(count - 1) + serial;
        const others = [
            ski(skiOf(signer)),
            digest(DIGEST.SHA256, hashOf(signer, "sha256")),
            tokenReference(keyIdentifier("ThumbprintSHA1", hashOf(signer, "sha1")).repeat(5))
        ];
        const tooMany = (limit: number) => `undefined: KeyInfo identifies more than ${limit} certificates`;
        const cases: Case[] = [
            ["20", signedWithKeyInfo(bySerialNumber(20)), all, "valid"],
            ["21", signedWithKeyInfo(bySerialNumber(21)), all, tooMany(20)],
            // the same certificates in several ways
            ["4 of each", signedWithKeyInfo(bySerialNumber(4) + others[0].repeat(4) + others[1].repeat(4)), all, "valid", { limits }],
            ["5 serial numbers", signedWithKeyInfo(bySerialNumber(5)), all, tooMany(4), { limits }],
            ["5 identifiers", signedWithKeyInfo(others[0].repeat(5)), all, tooMany(4), { limits }],
            ["5 hashes", signedWithKeyInfo(others[1].repeat(5)), all, tooMany(4), { limits }],
            ["5 thumbprints", signedWithKeyInfo(others[2]), all, tooMany(4), { limits }],
            // also if nothing looks for them
            ...[inX509Data("<X509SubjectName>CN=signer</X509SubjectName>"), others[0]].flatMap(item =>
                [4, 5].map((count): Case => [
                    `${count} next to a certificate: ${item}`,
                    signedWithKeyInfo(item.repeat(count) + x509Data(signer)),
                    all,
                    count === 5 ? tooMany(4) : "valid",
                    { limits }
                ])
            ),
            [
                "5 names",
                signedWithKeyInfo(inX509Data("<X509SubjectName>CN=signer</X509SubjectName>").repeat(5) + others[0]),
                all,
                tooMany(4),
                { limits }
            ]
        ];
        await checkBoth(cases);
        for (const [what, xml, , expected, options] of cases) {
            assert.equal(problemOf(xml, { key: lookup, idAttributes, ...options }), expected, what);
            const [{ keyInfo, error }] = listSignatures(xml, options);
            assert.equal(error ? `undefined: ${error.message}` : "valid", expected, what);
            const { issuerSerials, subjectNames, subjectKeyIds, digests } = keyInfo;
            assert.equal([issuerSerials, subjectNames, subjectKeyIds, digests].flat().length > 0, !error, what);
        }
    });
});
