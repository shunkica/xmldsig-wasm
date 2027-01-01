// RFC 5280, section 4.1.2.5: when a certificate is valid, and the options checkValidity and validAt.
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { signXml, Verifier, verifyXml } from "../../src/index.ts";
import type { KnownKey, SignOptions, VerifyOptions } from "../../src/index.ts";
import { certificateBytes, createCertificate, der } from "../support/certificate.ts";
import { withOtherSignedInfo } from "../support/documents.ts";
import { pool } from "../support/everywhere.ts";
import { certificateOf, enveloped, fixture, publicPem, signerCertificate, signerPem, idAttributes } from "../support/helpers.ts";
import {
    caOf,
    checkBoth,
    codeOf,
    issued,
    issuedBy,
    problemIn,
    problemOf,
    rsa,
    signedWithCertificate,
    signedWithSmallKey,
    signerOf,
    trusts
} from "../support/issuing.ts";

const pem = (name: string) => fixture(`${name}.crt.pem`);

const signTotal = (keyInfo: SignOptions["keyInfo"]) => signXml("<r><total>42</total></r>", { ...enveloped, keyInfo });

const withOtherTotal = (xml: string) => xml.replace(">42<", ">999999<");

/** A KeyInfo that names the certificate, and doesn't have it. */
const onlyName = { xml: "<KeyName>signer</KeyName>" };

const outdated = { validTo: "20210101000000Z" };

describe("certificates and their CA", () => {
    test("checks when a certificate and its CA are valid", async () => {
        const signed = signedWithCertificate(issuedBy(rsa, "RSA_SHA256"));
        const signedWithOutdated = signedWithCertificate(issuedBy(rsa, "RSA_SHA256", outdated));
        const ofFuture = caOf(rsa, { validFrom: "20990101000000Z" });
        for (const [name, xml, ca, problem, year, validAt] of [
            ["an expired certificate", signedWithOutdated, caOf(rsa), "The signing certificate expired on", 2021, "2020-06-01"],
            ["an expired CA", signed, caOf(rsa, outdated), "The CA of the signing certificate expired on", 2021, "2020-06-01"],
            ["a CA of the future", signed, ofFuture, "The CA of the signing certificate is not valid before", 2099, "2099-06-01"]
        ] as const) {
            const key = trusts(ca);
            const inNode = `CERTIFICATE_PERIOD: ${problem} Jan  1 00:00:00 ${year} GMT`;
            const inBrowsers = `CERTIFICATE_PERIOD: ${problem} ${year}-01-01T00:00:00.000Z`;
            await checkBoth([
                [name, xml, key, inNode, {}, inBrowsers],
                [`${name}, unchecked`, xml, { ...key, checkValidity: false }, "valid"],
                [`${name}, at another time`, xml, { ...key, validAt: new Date(validAt) }, "valid"]
            ]);
        }
    });

    test("checks the validity period of a certificate that is given as the publicKey", async () => {
        const signed = signTotal(onlyName);
        for (const name of ["expired", "future"]) {
            const certificate = certificateOf(name);
            const publicKey = pem(name);
            assert.equal(await codeOf(signed, { publicKey, checkValidity: false }), "valid", name);
            assert.equal(await codeOf(signed, { publicKey, validAt: new Date(certificate.validFrom) }), "valid", name);
            // the other forms, which only Node.js takes
            for (const publicKey of [certificate, certificate.raw, Buffer.from(certificate.toString())]) {
                assert.match(problemOf(signed, { key: { publicKey }, idAttributes }), /^CERTIFICATE_PERIOD: The signing certificate /, name);
            }
        }
        const result = verifyXml(signed, { key: { publicKey: signerCertificate }, idAttributes });
        assert.equal(result.valid && result.certificate, signerCertificate);
    });

    test("takes the current one of two certificates with the same key", async () => {
        const certificates = [pem("expired"), signerPem];
        const signed = signXml("<r/>", { ...enveloped, keyInfo: { certificates } });
        for (const trustedCertificates of [certificates, certificates.toReversed()]) {
            assert.equal(await signerOf(signed, { trustedCertificates }), signerCertificate.raw.toString("base64"));
        }
    });
});

describe("order of errors", () => {
    test("only says that a certificate has expired if nothing else is wrong", async () => {
        for (const name of ["expired", "future"]) {
            const certificates = [pem(name)];
            for (const [keyInfo, key] of [
                [{ certificates }, { trustedCertificates: certificates }],
                [onlyName, { publicKey: pem(name) }]
            ] as const) {
                const signed = signTotal(keyInfo);
                const changed = withOtherTotal(signed);
                assert.equal(await codeOf(signed, key), "CERTIFICATE_PERIOD", name);
                assert.equal(await codeOf(changed, key), "DIGEST_MISMATCH", name);
                assert.equal(await codeOf(changed, { ...key, checkValidity: false }), "DIGEST_MISMATCH", name);
                assert.equal(await codeOf(withOtherSignedInfo(signed), key), "SIGNATURE_MISMATCH", name);
            }
            // these say nothing about the content
            const changed = withOtherTotal(signTotal({ certificates }));
            assert.equal(await codeOf(changed, { trustedCertificates: [pem("other")] }), "UNTRUSTED_KEY", name);
        }
    });

    test("checks the validity period last for each kind of key", async () => {
        const withExpired = signTotal({ certificates: [pem("expired")] });
        const hasExpired = /^CERTIFICATE_PERIOD: The signing certificate expired on /;
        for (const [name, signed, key, expected] of [
            ["its key", withExpired, { trustedKeys: [publicPem] }, hasExpired],
            ["any certificate", withExpired, { acceptAnyCertificate: true }, hasExpired],
            ["the certificate of a KeyValue", signTotal({ keyValue: true }), { trustedCertificates: [pem("expired")] }, hasExpired],
            [
                "the CA",
                signTotal({ certificates: [pem("by-expired-ca")] }),
                { trustedCertificates: [pem("expired-ca")] },
                /^CERTIFICATE_PERIOD: The CA of the signing certificate expired on /
            ]
        ] as const) {
            await checkBoth([
                [name, signed, key, expected],
                [`${name}, changed`, withOtherTotal(signed), key, /^DIGEST_MISMATCH: /],
                [`${name}, unchecked`, signed, { ...key, checkValidity: false }, "valid"]
            ]);
        }
    });

    test("only says that a certificate or its CA has expired if keys and hashes are good enough", async () => {
        const small = generateKeyPairSync("rsa", { modulusLength: 1024 });
        const ofSmall = createCertificate({ publicKey: small.publicKey, subject: "signer", ...outdated });
        // signing needs a larger key
        const signedBySmall = signedWithSmallKey(small.privateKey, ofSmall);
        const isSmall = /^NOT_ALLOWED: A signature by an RSA key of 1024 bits is not accepted/;
        const caOfSmall = trusts(caOf(small, outdated));
        await checkBoth([
            ["a small key", signedBySmall, trusts(ofSmall), isSmall],
            ["a small key, allowed", signedBySmall, trusts(ofSmall), /^CERTIFICATE_PERIOD: /, { allowRsa1024: true }],
            ["a CA with a small key", signedWithCertificate(issuedBy(small, "RSA_SHA256")), caOfSmall, /^UNTRUSTED_KEY: .* RSA key of 1024 bits/],
            [
                "a CA that signed with SHA-1",
                signedWithCertificate(issuedBy(rsa, "RSA_SHA1")),
                trusts(caOf(rsa, outdated)),
                /^UNTRUSTED_KEY: .* SHA-1/
            ],
            ["a CA that signed with MD5", signedWithCertificate(issuedBy(rsa, "RSA_MD5")), trusts(caOf(rsa, outdated)), /^UNTRUSTED_KEY: /]
        ]);
    });
});

describe("dates", () => {
    test("checks the certificate and its CA as of a date", async () => {
        const ca = caOf(rsa, { validFrom: "20100101000000Z", validTo: "20150101000000Z" });
        const signed = signedWithCertificate(issuedBy(rsa, "RSA_SHA256", { validFrom: "20120101000000Z" }));
        for (const [validAt, expected] of [
            ["2011-12-31T23:59:59Z", /The signing certificate is not valid before Jan {2}1 00:00:00 2012 GMT$/],
            ["2012-01-01T00:00:00Z", /^valid$/],
            ["2015-01-01T00:00:00Z", /^valid$/],
            ["2015-01-01T00:00:01Z", /The CA of the signing certificate expired on Jan {2}1 00:00:00 2015 GMT$/]
        ] as const) {
            assert.match(problemOf(signed, { key: { trustedCertificates: [ca], validAt: new Date(validAt) }, idAttributes }), expected, validAt);
        }

        const { validFrom, validTo } = certificateOf("expired");
        const withExpired = signedWithCertificate(certificateOf("expired"));
        for (const [date, expected] of [
            [validFrom, "valid"],
            [validTo, "valid"],
            [new Date(Date.parse(validTo) + 1000), "CERTIFICATE_PERIOD"],
            [new Date(Date.parse(validFrom) - 1000), "CERTIFICATE_PERIOD"]
        ] as const) {
            const key = { trustedCertificates: [pem("expired")], validAt: new Date(date), checkValidity: true };
            assert.equal(await codeOf(withExpired, key), expected, String(date));
        }
    });

    test("doesn't take the years 0 to 99 for others", async () => {
        const signedByCa = signedWithCertificate(issuedBy(rsa, "RSA_SHA256"));
        // Date takes them for 1950 to 2049 in the text of node:crypto
        for (const year of ["0000", "0030", "0049", "0050", "0099"]) {
            const [longAgo, text] = [`${year}0101000000Z`, `Jan  1 00:00:00 ${Number(year)} GMT`];
            const certificate = issuedBy(rsa, "RSA_SHA256", { validTo: longAgo });
            const signed = signedWithCertificate(certificate);
            const key = { trustedCertificates: [certificate] };
            assert.equal(problemOf(signed, { key, idAttributes }), `CERTIFICATE_PERIOD: The signing certificate expired on ${text}`);
            const oldCa = { trustedCertificates: [caOf(rsa, { validTo: longAgo })] };
            assert.equal(
                problemOf(signedByCa, { key: oldCa, idAttributes }),
                `CERTIFICATE_PERIOD: The CA of the signing certificate expired on ${text}`
            );
            // browsers can't read such a date
            assert.match(problemIn(await web.verifyXml(signed, { key: trusts(caOf(rsa)), idAttributes })), /Invalid certificate date/);

            const early = createCertificate({ ...issued, validFrom: longAgo });
            assert.equal(problemOf(signedWithCertificate(early), { key: { trustedCertificates: [early] }, idAttributes }), "valid", year);
        }
    });

    test("reads both types of dates, in the forms that certificates may have", async () => {
        const [UTC_TIME, GENERALIZED_TIME] = [0x17, 0x18];
        const signedUntil = (type: number, text: string) => {
            const validity = der(0x30, der(GENERALIZED_TIME, Buffer.from("19000101000000Z")), der(type, Buffer.from(text)));
            const changeFields = (fields: Uint8Array[]) => fields.with(4, validity);
            // not as an X509Certificate, because OpenSSL doesn't read all of these
            const raw = certificateBytes({ ...issued, issuerKey: rsa.privateKey, signature: "RSA_SHA256", changeFields });
            const xml = `<X509Data><X509Certificate>${raw.toString("base64")}</X509Certificate></X509Data>`;
            return signXml("<r/>", { ...enveloped, keyInfo: { xml } });
        };
        const key = trusts(caOf(rsa, { validFrom: "19000101000000Z" }));
        const at = (date: string) => ({ ...key, validAt: new Date(date) });
        const until = (date: string) => new RegExp(`^CERTIFICATE_PERIOD: The signing certificate expired on ${date}$`);
        // the years of a UTCTime are 1950 to 2049
        const [first, last] = [signedUntil(UTC_TIME, "500101000000Z"), signedUntil(UTC_TIME, "491231235959Z")];
        await checkBoth([
            ["until 1950", first, at("1950-01-01T00:00:00Z"), "valid"],
            ["after 1950", first, key, until("Jan {2}1 00:00:00 1950 GMT"), {}, until("1950-01-01T00:00:00.000Z")],
            ["until 2049", last, at("2049-12-31T23:59:59Z"), "valid"],
            ["after 2049", last, at("2050-01-01T00:00:00Z"), until("Dec 31 23:59:59 2049 GMT"), {}, until("2049-12-31T23:59:59.000Z")]
        ]);

        // RFC 5280 requires seconds and Z, and no fractions of a second
        for (const [type, text] of [
            [UTC_TIME, "4901010000Z"],
            [UTC_TIME, "490101000000+0000"],
            [UTC_TIME, "20490101000000Z"],
            [GENERALIZED_TIME, "209901010000Z"],
            [GENERALIZED_TIME, "20990101000000"],
            [GENERALIZED_TIME, "20990101000000.5Z"]
        ] as const) {
            assert.match(problemIn(await web.verifyXml(signedUntil(type, text), { key, idAttributes })), /Invalid certificate date/, text);
        }
    });

    test("takes a day that doesn't exist for one outside of the validity period", () => {
        for (const [dates, expected] of [
            [{ validTo: "20990229000000Z" }, /^CERTIFICATE_PERIOD: .* expired on Bad time value$/],
            [{ validFrom: "20210229000000Z" }, /^CERTIFICATE_PERIOD: .* not valid before Bad time value$/]
        ] as const) {
            const certificate = createCertificate({ ...issued, ...dates });
            assert.match(problemOf(signedWithCertificate(certificate), { key: { trustedCertificates: [certificate] }, idAttributes }), expected);
        }
    });
});

describe("options that can't be used", () => {
    const signed = signedWithCertificate(signerCertificate);

    test("rejects checkValidity and validAt next to a key that has no validity period", async () => {
        const { publicKey } = signerCertificate;
        const spki = publicKey.export({ format: "der", type: "spki" });
        const cryptoKey = await crypto.subtle.importKey("spki", new Uint8Array(spki), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, [
            "verify"
        ]);
        for (const [name, options] of [
            ["checkValidity", { checkValidity: true }],
            ["checkValidity", { checkValidity: false }],
            ["validAt", { validAt: new Date() }]
        ] as const) {
            const message = new RegExp(`^TypeError: ${name} has no effect with publicKey, unless that is a certificate`);
            for (const key of [publicKey, publicPem, Buffer.from(publicPem), spki]) {
                assert.throws(() => new Verifier({ key: { publicKey: key, ...options } }), message);
                assert.throws(() => verifyXml(signed, { key: { findKey: () => ({ publicKey: key, ...options }) } }), message);
                await assert.rejects(pool.verifyXml(signed, { key: { publicKey: key, ...options } }), message);
            }
            for (const key of [publicPem, cryptoKey]) {
                assert.throws(() => new web.Verifier({ key: { publicKey: key, ...options } }), message);
                await assert.rejects(web.verifyXml(signed, { key: { findKey: () => ({ publicKey: key, ...options }) } }), message);
            }
        }
    });

    test("rejects checkValidity and validAt next to a secret, and next to findKey", async () => {
        const secret = Buffer.from("secret");
        const findKey = () => ({ publicKey: signerPem });
        const rejected = async (key: VerifyOptions["key"], message: RegExp) => {
            assert.throws(() => verifyXml(signed, { key }), message);
            await assert.rejects(web.verifyXml(signed, { key: key as web.KeySource }), message);
        };
        // @ts-expect-error
        await rejected({ secret, checkValidity: false }, /checkValidity has no effect with secret/);
        // @ts-expect-error
        await rejected({ secret, validAt: new Date() }, /validAt has no effect with secret/);
        // @ts-expect-error
        await rejected({ findKey, checkValidity: false }, /checkValidity has to be in what findKey returns/);
        // @ts-expect-error
        await rejected({ findKey, validAt: new Date() }, /validAt has to be in what findKey returns/);
    });

    test("rejects a date that can't be used", async () => {
        const trustedCertificates = [signerPem];
        for (const [key, message] of [
            [{ trustedCertificates, validAt: new Date("yesterday") }, /validAt has to be a valid Date/],
            [{ trustedCertificates, validAt: "2020-01-01" }, /validAt has to be a valid Date/],
            [{ trustedCertificates, validAt: Date.now() }, /validAt has to be a valid Date/],
            [{ trustedCertificates, validAt: null }, /validAt has to be a valid Date/],
            [{ trustedCertificates, validAt: new Date(), checkValidity: false }, /validAt has no effect if checkValidity is false/],
            [{ findKey: () => ({ trustedCertificates, validAt: "2020-01-01" }) }, /validAt has to be a valid Date/]
        ] as unknown as [KnownKey, RegExp][]) {
            assert.throws(() => verifyXml(signed, { key, idAttributes }), message);
            await assert.rejects(web.verifyXml(signed, { key: key as web.KnownKey, idAttributes }), message);
        }
        await checkBoth([["undefined", signed, { trustedCertificates, validAt: undefined }, "valid"]]);
    });
});
