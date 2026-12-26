// XMLDSig 1.1, section 4.5: the KeyInfo element. SecurityTokenReferences in it are in ws-security.test.ts.
import assert from "node:assert/strict";
import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import type { X509Certificate } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { NAMESPACES, signXml, verifyXml } from "../../src/index.ts";
import { createCertificate } from "../support/certificate.ts";
import { variant, withOtherSignedInfo } from "../support/documents.ts";
import { outcomes } from "../support/everywhere.ts";
import {
    caCertificate,
    certificateOf,
    fixture,
    replace,
    signerCertificate,
    signerKey,
    signerPem,
    trusted,
    verify,
    withoutKeyInfo
} from "../support/helpers.ts";
import { checkBoth, trusts, UNTRUSTED } from "../support/issuing.ts";
import { otherCertificate, rsaKeyValue, signedWithKeyInfo, signWithKeyInfo, x509Data } from "../support/key-info.ts";

const ecCertificate = certificateOf("ec");

describe("KeyValue (4.5.2)", () => {
    test("writes a KeyValue", () => {
        const rsa = signWithKeyInfo({ privateKey: signerKey }, { keyValue: true, certificates: [signerCertificate] });
        assert.ok(rsa.includes(`<KeyInfo>${rsaKeyValue(signerCertificate)}<X509Data>`));
        assert.deepEqual(verify(rsa, trusted.key), ["r"]);

        assert.match(
            signWithKeyInfo({ privateKey: fixture("ec.key.pem") }, { keyValue: true }),
            /<dsig11:NamedCurve URI="urn:oid:1\.2\.840\.10045\.3\.1\.7"\/><dsig11:PublicKey>B/
        );
        for (const name of ["ec", "ec-p384", "ec-p521"]) {
            const privateKey = createPrivateKey(fixture(`${name}.key.pem`));
            assert.deepEqual(verify(signWithKeyInfo({ privateKey }, { keyValue: true }), { trustedKeys: [privateKey] }), ["r"], name);
        }
        assert.throws(
            () => signWithKeyInfo({ privateKey: fixture("ec-secp256k1.key.pem") }, { keyValue: true }),
            /can't be written for the curve secp256k1/
        );
    });

    test("reads the KeyValue of an RSA, EC or DSA key", () => {
        for (const [name, publicKey, options] of [
            ["rsa-key-value", signerCertificate.publicKey, {}],
            ["ecdsa-sha256", ecCertificate.publicKey, {}],
            ["dsa-sha1", fixture("dsa.pub.pem"), { allowSha1: true }]
        ] as const) {
            const xml = fixture(`interop-${name}.xml`);
            assert.deepEqual(verify(xml, { trustedKeys: [otherCertificate, publicKey] }, options), ["r/a"], name);
        }
    });

    test("rejects a KeyValue it can't read", () => {
        const signed = fixture("interop-ecdsa-sha256.xml");
        const [, point] = /<PublicKey>([^<]*)</.exec(signed)!;
        for (const [search, replacement, message] of [
            ["1.2.840.10045.3.1.7", "1.3.132.0.10", /Unsupported curve in ECKeyValue: urn:oid:1\.3\.132\.0\.10/],
            // another format, and too short
            [point, `An${point.slice(2)}`, /not an uncompressed point of P-256/],
            [point, "BAAA", /not an uncompressed point of P-256/],
            [point, `BH${point.slice(2)}`.replace("cdzPZ3", "cdzPZ4"), /^KeyValue is not a valid key: /],
            [/<ECKeyValue.*<\/ECKeyValue>/s, "", /KeyValue has no RSAKeyValue, ECKeyValue, ECDSAKeyValue or DSAKeyValue/]
        ] as const) {
            assert.match(verify(replace(signed, search, replacement), { trustedKeys: [ecCertificate] }) as string, message);
        }
        const dsa = replace(fixture("interop-dsa-sha1.xml"), /<P>.*<\/Q>/s, "");
        assert.match(verify(dsa, { trustedKeys: [fixture("dsa.pub.pem")] }, { allowSha1: true }) as string, /DSAKeyValue has no P/);
    });

    test("reads a DSAKeyValue whatever its numbers start with", () => {
        const xml = fixture("interop-dsa-sha1.xml");
        const [, encoded] = /<Y>([^<]*)</.exec(xml)!;
        const y = Buffer.from(encoded.replaceAll("&#13;", ""), "base64");
        const withY = (value: Uint8Array) =>
            verify(xml.replace(encoded, Buffer.from(value).toString("base64")), { trustedKeys: [fixture("dsa.pub.pem")] }, { allowSha1: true });
        assert.deepEqual(withY(y), ["r/a"]);
        assert.deepEqual(withY(Buffer.concat([Buffer.alloc(3), y])), ["r/a"]);
        // other keys, but valid ones
        for (const first of [0x00, 0x01, 0x7f, 0x80, 0xa0]) {
            const otherY = Buffer.from(y);
            otherY[0] = first;
            otherY[1] ^= 0xff;
            assert.match(withY(otherY) as string, /signature value doesn't match/, String(first));
        }
    });

    test("matches the integers of an RSAKeyValue regardless of leading zero bytes", async () => {
        const key = { trustedKeys: [signerPem] };
        const padded = signWithKeyInfo({ privateKey: signerKey }, { keyValue: true }).replace(
            /<(Modulus|Exponent)>([^<]+)/g,
            (_, tag, text) => `<${tag}>${Buffer.concat([Buffer.alloc(2), Buffer.from(text, "base64")]).toString("base64")}`
        );
        assert.deepEqual(await outcomes(padded, key), Array(3).fill(["r"]));
        // only zeros
        const withoutExponent = await outcomes(replace(padded, /<Exponent>[^<]+/, "<Exponent>AAAA"), key);
        assert.deepEqual(withoutExponent, Array(3).fill("The signature value doesn't match SignedInfo and the key"));
    });

    test("reads an ECDSAKeyValue with coordinates in base64, but not that of RFC 4050", () => {
        const { signed, publicKey } = variant("p256");
        const change = (from: string | RegExp, to: string) =>
            verify(replace(signed, from, to), { trustedKeys: [publicKey] }, { allowMissingUri: true });
        for (const [from, to, message] of [
            [/<ecdsa:X>[^<]*<\/ecdsa:X>/, '<ecdsa:X Value="12"/>', /of RFC 4050, with decimal numbers, is not supported/],
            ["1.2.840.10045.3.1.7", "1.3.132.0.10", /Unsupported curve in DomainParameters: urn:oid:1\.3\.132\.0\.10/],
            ["1.2.840.10045.3.1.7", "1.3.132.0.34", /^ds:KeyValue is not a valid key: /],
            [/<ecdsa:X>[^<]*</, `<ecdsa:X>${Buffer.alloc(33, 1).toString("base64")}<`, /too long for P-256/],
            [/<ecdsa:Y>.*<\/ecdsa:Y>/, "", /has no Y/],
            [/<ecdsa:DomainParameters>.*<\/ecdsa:DomainParameters>/, "", /has no DomainParameters/]
        ] as const) {
            assert.match(change(from, to) as string, message);
        }
        const x = Buffer.from(/<ecdsa:X>([^<]*)</.exec(signed)![1], "base64");
        assert.deepEqual(change(/<ecdsa:X>[^<]*</, `<ecdsa:X>${Buffer.concat([Buffer.alloc(3), x]).toString("base64")}<`), ["root"]);
    });
});

describe("X509Data (4.5.4)", () => {
    const anyCertificate = { acceptAnyCertificate: true } as const;

    /** Whatever the option `key` accepts, the results in Node.js and in browsers have to name the certificate of the signer. */
    async function assertNamesSigner(signed: string): Promise<void> {
        for (const key of [trusts(caCertificate), trusts(signerCertificate), anyCertificate]) {
            const [result, inBrowser] = [verifyXml(signed, { key }), await web.verifyXml(signed, { key })];
            assert.ok(result.valid && inBrowser.valid);
            const certificate = result.certificate ?? result.unverifiedCertificate;
            assert.equal(certificate?.fingerprint256, signerCertificate.fingerprint256);
            assert.deepEqual(inBrowser.certificate ?? inBrowser.unverifiedCertificate, new Uint8Array(signerCertificate.raw));
        }
    }

    test("finds the signer among certificates in any order", async () => {
        // the certificate of the CA comes before that of the signer
        assert.deepEqual(await outcomes(fixture("interop-ca-first.xml"), trusts(caCertificate)), Array(3).fill(["r/a"]));
        // has the same key
        const expired = certificateOf("expired");
        for (const certificates of [
            [caCertificate, signerCertificate],
            [signerCertificate, caCertificate],
            [otherCertificate, ecCertificate, signerCertificate],
            [expired, signerCertificate],
            [signerCertificate, expired]
        ]) {
            await assertNamesSigner(signWithKeyInfo({ privateKey: signerKey }, { certificates }));
        }
    });

    test("only trusts the certificate that the signature was made with", () => {
        const certificates = [signerCertificate, certificateOf("rogue")];
        const signed = signWithKeyInfo({ privateKey: fixture("rogue.key.pem") }, { certificates });
        assert.equal(verify(signed, trusted.key), "The signing certificate is not trusted");
        assert.equal(verify(signed, { trustedCertificates: [signerCertificate] }), "The signing certificate is not trusted");
    });

    test("ignores a certificate that can't be read if another one made the signature", async () => {
        const unsupported = Buffer.from(signerCertificate.raw);
        const rsaEncryption = Buffer.from("06092a864886f70d010101", "hex");
        unsupported[unsupported.indexOf(rsaEncryption) + rsaEncryption.length - 1] = 0x7f;
        const mismatch =
            /^SIGNATURE_MISMATCH: The signature value doesn't match SignedInfo and the key\. Another certificate in KeyInfo can't be read: X509Certificate /;
        const wrongType =
            /^SIGNATURE_MISMATCH: .*( needs an RSA key, not ec|The key's algorithm does not match .*)\. Another certificate in KeyInfo can't be read: X509Certificate /;
        for (const [content, problem] of [
            ["AAAA", /^undefined: X509Certificate is not a certificate: /],
            ["", "undefined: X509Certificate is not valid base64"],
            ["=", "undefined: X509Certificate is not valid base64"],
            [unsupported.toString("base64"), /^undefined: X509Certificate has a key that isn't supported: /]
        ] as const) {
            const before = signedWithKeyInfo(x509Data(content, signerCertificate));
            const after = signedWithKeyInfo(x509Data(signerCertificate, content));
            await assertNamesSigner(before);
            await assertNamesSigner(after);
            await checkBoth([
                ["untrusted, before", before, trusts(otherCertificate), UNTRUSTED],
                ["untrusted, after", after, trusts(otherCertificate), UNTRUSTED]
            ]);
            for (const key of [trusts(caCertificate), trusts(signerCertificate), anyCertificate]) {
                await checkBoth([
                    ["alone", signedWithKeyInfo(x509Data(content)), key, problem],
                    // it could be that of the signer
                    ["with another", signedWithKeyInfo(x509Data(content, otherCertificate)), key, mismatch],
                    ["with one of another type", signedWithKeyInfo(x509Data(content, ecCertificate)), key, wrongType]
                ]);
            }
        }
    });

    // node:crypto takes both, browsers take neither
    test("reads PEM, and a line break after the DER, in Node.js", () => {
        for (const bytes of [Buffer.from(signerPem), Buffer.concat([signerCertificate.raw, Buffer.from("\n")])]) {
            assert.deepEqual(verify(signedWithKeyInfo(x509Data(bytes.toString("base64"))), trusted.key), ["r"]);
        }
    });

    // for verifying, the limit is in ws-security.test.ts, because security tokens count too
    test("signs with up to 20 certificates", () => {
        const certificates = [...Array<X509Certificate>(19).fill(otherCertificate), signerCertificate];
        assert.deepEqual(verify(signWithKeyInfo({ privateKey: signerKey }, { certificates }), trusted.key), ["r"]);
        assert.throws(
            () => signWithKeyInfo({ privateKey: signerKey }, { certificates: [...certificates, signerCertificate] }),
            /can't have more than 20 certificates/
        );
    });
});

describe("X509Data next to a KeyValue", () => {
    test("uses a certificate that can be read, and not the KeyValue", () => {
        assert.deepEqual(verify(signedWithKeyInfo(rsaKeyValue(otherCertificate) + x509Data(signerCertificate)), trusted.key), ["r"]);
        assert.equal(
            verify(signedWithKeyInfo(rsaKeyValue(signerCertificate) + x509Data(otherCertificate)), trusted.key),
            "The signature value doesn't match SignedInfo and the key"
        );
    });

    test("uses the KeyValue if there is no certificate that can be read", () => {
        const signed = signedWithKeyInfo(x509Data("AAAA") + rsaKeyValue(signerCertificate));
        for (const key of [{ trustedKeys: [signerCertificate] }, { trustedCertificates: [signerCertificate] }]) {
            assert.deepEqual(verify(signed, key), ["r"]);
            // the certificate could be that of the signer then
            assert.match(
                verify(withOtherSignedInfo(signed), key) as string,
                /doesn't match SignedInfo and the key\. Another certificate in KeyInfo can't be read: X509Certificate /
            );
        }
        assert.equal(verify(signed, { trustedKeys: [otherCertificate] }), "The signing key is not trusted");
    });

    test("uses the KeyValue in browsers if Web Crypto can't use the key of the certificate", async () => {
        const k1 = createCertificate({ publicKey: generateKeyPairSync("ec", { namedCurve: "secp256k1" }).publicKey });
        const signed = signWithKeyInfo({ privateKey: signerKey }, { keyValue: true, certificates: [k1] });
        await checkBoth([["secp256k1", signed, { trustedKeys: [signerPem] }, /^SIGNATURE_MISMATCH: /, {}, "valid"]]);
    });
});

describe("no key that can be used", () => {
    const known = { publicKey: signerPem };

    test("needs a KeyInfo, unless the key is known", async () => {
        const signed = signXml("<r/>", withoutKeyInfo);
        for (const key of [trusts(signerCertificate), { trustedKeys: [signerPem] }, { acceptAnyCertificate: true } as const]) {
            assert.deepEqual(await outcomes(signed, key), Array(3).fill("The signature has no KeyInfo"));
        }
        assert.deepEqual(await outcomes(signed, known), Array(3).fill(["r"]));
    });

    // RetrievalMethod (4.5.3), X509Digest (4.5.4), DEREncodedKeyValue (4.5.9) and KeyInfoReference (4.5.10)
    test("names what a KeyInfo has instead of a key if that isn't supported", async () => {
        const dsig11 = `xmlns:d="${NAMESPACES.dsig11}"`;
        const digest = `<X509Data><d:X509Digest ${dsig11} Algorithm="a">AAAA</d:X509Digest></X509Data>`;
        const issuerSerial = "<X509IssuerSerial><X509IssuerName>CN=x</X509IssuerName><X509SerialNumber>1</X509SerialNumber></X509IssuerSerial>";
        const only = (names: string) => `, only ${names}, which this library doesn't support`;
        for (const [xml, unsupported] of [
            ['<RetrievalMethod URI="#a"><Transforms/></RetrievalMethod>', only("RetrievalMethod")],
            [`<KeyName>a</KeyName><d:KeyInfoReference ${dsig11} URI="#a"/>`, only("KeyInfoReference")],
            [`<d:DEREncodedKeyValue ${dsig11}>AAAA</d:DEREncodedKeyValue>`, only("DEREncodedKeyValue")],
            [digest, only("X509Digest")],
            [`<RetrievalMethod URI="#a"/><RetrievalMethod/>${digest}`, only("RetrievalMethod and X509Digest")],
            ['<x:RetrievalMethod xmlns:x="urn:other" URI="#a"/>', ""],
            // these only say which key it is
            ["<KeyName>a</KeyName>", ""],
            [`<X509Data>${issuerSerial}</X509Data>`, ""],
            ["<X509Data><X509SKI>AAAA</X509SKI></X509Data>", ""],
            // not where it belongs
            [`<X509Data>${x509Data(signerCertificate)}</X509Data>`, ""]
        ]) {
            const signed = signedWithKeyInfo(xml);
            const none = `KeyInfo has no certificate or KeyValue${unsupported}`;
            assert.deepEqual(await outcomes(signed, trusts(signerCertificate)), Array(3).fill(none), xml);
            assert.deepEqual(await outcomes(signed, { trustedKeys: [signerPem] }), Array(3).fill(none), xml);
            assert.equal(verify(signed, { acceptAnyCertificate: true }), `KeyInfo has no certificate${unsupported}`, xml);
            assert.deepEqual(verify(signed, known), ["r"], xml);
            assert.deepEqual(verify(signedWithKeyInfo(xml + x509Data(signerCertificate)), trusted.key), ["r"], xml);
        }
    });
});
