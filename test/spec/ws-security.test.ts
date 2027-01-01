// WS-Security: SOAP Message Security 1.1, sections 7 and 8, and section 3 of its X.509 Certificate Token Profile 1.1.
import assert from "node:assert/strict";
import type { X509Certificate } from "node:crypto";
import { describe, test } from "node:test";
import type * as web from "../../src/browser.ts";
import { listSignatures, listSignaturesStream, SIGNATURE, signXml, verifyXml } from "../../src/index.ts";
import type { KeyInfoDetails } from "../../src/index.ts";
import { der } from "../support/certificate.ts";
import { outcomes } from "../support/everywhere.ts";
import {
    caCertificate as ca,
    certificateOf,
    outcome,
    publicPem,
    signerCertificate as signer,
    signerKey,
    SOAP,
    soapOptions,
    streamOf,
    trusted,
    withoutSignature,
    idAttributes
} from "../support/helpers.ts";
import { trusts } from "../support/issuing.ts";
import {
    keyIdentifier,
    noDetails,
    otherCertificate,
    referenceToToken,
    rsaKeyValue,
    securityToken,
    tokenReference,
    WSS,
    X509_PROFILE,
    x509Data
} from "../support/key-info.ts";

const MISMATCH = "The signature value doesn't match SignedInfo and the key";

/** Only signs an element, so that security tokens can be added anywhere. */
const signElement = (keyInfo: string, before = "", after = "") =>
    signXml('<r><a Id="a"/></r>', {
        privateKey: signerKey,
        references: [{ target: { id: "a" } }],
        keyInfo: { xml: keyInfo },
        idAttributes,
        limits: { maxCertificates: 21 }
    })
        .replace("<a ", `${before}<a `)
        .replace("</r>", `${after}</r>`);

const VALID = ["r/a"];

/**
 * What verifying gives, which has to be the same everywhere, and also if findKey returns the key. With what findKey gets, which has to be the
 * same as is listed.
 */
async function decide(xml: string, key: web.KnownKey): Promise<{ outcome: string[] | string; details: KeyInfoDetails | undefined }> {
    const found: KeyInfoDetails[] = [];
    const findKey = (keyInfo: KeyInfoDetails) => {
        found.push(keyInfo);
        return key;
    };
    const all = [...(await outcomes(xml, key)), ...(await outcomes(xml, { findKey }))];
    assert.deepEqual(all, Array(6).fill(all[0]), xml);
    const listed = listSignatures(xml);
    assert.deepEqual(await listSignaturesStream(streamOf(xml)), listed, xml);
    assert.deepEqual(found, found.length ? Array(3).fill(listed[0].keyInfo) : [], xml);
    return { outcome: all[0], details: found[0] };
}

describe("signing messages (8.2)", () => {
    test("signs a SOAP message with WS-Security", () => {
        const signed = signXml(SOAP, soapOptions);
        assert.deepEqual(outcome(verifyXml(signed, trusted)), ["Envelope/Body", "Envelope/Header/Security/Timestamp"]);
        assert.match(signed, /<\/wsu:Timestamp><ds:Signature .*<\/ds:Signature><\/wsse:Security>/);
        assert.match(signed, /<ds:KeyInfo Id="KI-1"><wsse:SecurityTokenReference /);
        assert.equal(withoutSignature(signed), SOAP);
    });
});

describe("SecurityTokenReference (7.1)", () => {
    test("finds the same certificates for trustedCertificates and for findKey", async () => {
        const token = securityToken(signer);
        for (const [xml, expected, before, after] of [
            [tokenReference(x509Data(signer)), [signer]],
            [tokenReference(keyIdentifier("X509v3", signer)), [signer]],
            [tokenReference(keyIdentifier("X509v3", signer), keyIdentifier("X509v3", signer)), [signer, signer]],
            [x509Data(ca) + tokenReference(keyIdentifier("X509v3", signer)), [ca, signer]],
            [tokenReference(x509Data(ca)) + tokenReference(x509Data(signer)), [ca, signer]],
            [tokenReference(keyIdentifier("X509v3", signer)) + tokenReference(keyIdentifier("X509v3", ca)), [signer, ca]],
            // the token is only one of them
            [referenceToToken("t"), [signer], token],
            [tokenReference(x509Data(ca), '<wsse:Reference URI="#t"/>'), [ca, signer], token],
            [x509Data(ca) + referenceToToken("t"), [ca, signer], "", token],
            [
                referenceToToken("t") + tokenReference(keyIdentifier("X509v3", ca)),
                [ca, signer],
                securityToken(ca, "other"),
                securityToken(ca, "another") + token
            ],
            [x509Data(ca) + referenceToToken("t") + token, [ca, signer]]
        ] as [string, X509Certificate[], string?, string?][]) {
            const signed = signElement(xml, before, after);
            const { outcome, details } = await decide(signed, trusts(signer));
            assert.deepEqual(outcome, VALID, xml);
            assert.deepEqual(
                details!.certificates,
                expected.map(({ raw }) => new Uint8Array(raw)),
                xml
            );
            assert.deepEqual((await decide(signed, trusts(ca))).outcome, VALID, xml);
            assert.equal((await decide(signed, trusts(otherCertificate))).outcome, "The signing certificate is not trusted", xml);
            const result = verifyXml(signed, { key: { acceptAnyCertificate: true }, idAttributes });
            assert.ok(result.valid && result.unverifiedCertificate?.raw.equals(signer.raw), xml);
        }
    });

    test("gives findKey what all SecurityTokenReferences say", async () => {
        const references =
            tokenReference(keyIdentifier("ThumbprintSHA1", "AQEB"), keyIdentifier("X509SubjectKeyIdentifier", "AgIC")) +
            tokenReference(keyIdentifier("X509SubjectKeyIdentifier", "AwMD"), keyIdentifier("ThumbprintSHA1", "BAQE"));
        const { outcome, details } = await decide(signElement(x509Data(signer) + references), trusts(signer));
        assert.deepEqual(outcome, VALID);
        const bytes = (value: number) => new Uint8Array(3).fill(value);
        assert.deepEqual(details!.thumbprints, [bytes(1), bytes(4)]);
        assert.deepEqual(details!.subjectKeyIds, [bytes(2), bytes(3)]);

        const issuerSerial = "<X509IssuerSerial><X509IssuerName>CN=ca</X509IssuerName><X509SerialNumber>1</X509SerialNumber></X509IssuerSerial>";
        for (const [content, expected] of [
            [`<X509Data>${issuerSerial}</X509Data>`, { issuerSerials: [{ issuerName: "CN=ca", serialNumber: "1" }] }],
            // nothing that says which key it is
            ['<wsse:Reference URI="http://localhost/"/><wsse:KeyIdentifier ValueType="urn:other">AQID</wsse:KeyIdentifier>', {}]
        ] as const) {
            const { outcome, details } = await decide(signElement(tokenReference(content)), { publicKey: publicPem });
            assert.deepEqual(outcome, VALID, content);
            assert.deepEqual(details, { ...noDetails, ...expected }, content);
        }
    });

    test("says that what it leads to can't be read", async () => {
        const start = signer.raw.subarray(0, 90).toString("base64");
        for (const [xml, token, message] of [
            [referenceToToken("t"), "AAAA", /^wsse:BinarySecurityToken is not a certificate: /],
            [tokenReference(keyIdentifier("X509v3", "AAAA")), "", /^wsse:KeyIdentifier is not a certificate: /],
            // it could be the certificate of the signer
            [
                x509Data(ca) + referenceToToken("t"),
                start,
                /doesn't match SignedInfo and the key\. Another certificate in KeyInfo can't be read: wsse:BinarySecurityToken is not a certificate: /
            ]
        ] as const) {
            for (const outcome of await outcomes(signElement(xml, securityToken(token)), trusts(signer))) {
                assert.match(String(outcome), message);
            }
        }
    });
});

describe("references to security tokens (7.2)", () => {
    test("finds a security token wherever it is", async () => {
        const [reference, token] = [referenceToToken("t"), securityToken(signer)];
        for (const signed of [
            signElement(reference + token),
            signElement(token + reference),
            signElement(`<x xmlns="">${token}</x>${reference}`),
            signElement(reference, token),
            signElement(reference, "", token),
            signElement(reference, securityToken(token, "outer")),
            signElement(reference + securityToken(token, "outer"))
        ]) {
            const { outcome, details } = await decide(signed, trusts(signer));
            assert.deepEqual(outcome, VALID, signed);
            assert.deepEqual(details!.certificates, [new Uint8Array(signer.raw)], signed);
        }
    });

    test("rejects a reference if several tokens have the ID, wherever they are", async () => {
        const [reference, token] = [referenceToToken("t"), securityToken(signer)];
        const twice = 'KeyInfo refers to the BinarySecurityToken "t", of which there are 2';
        const findKey = ({ certificates }: KeyInfoDetails) => {
            // it may only see the first one
            assert.equal(certificates.length, 1);
            return { publicKey: publicPem };
        };
        for (const signed of [
            signElement(reference + token, token),
            signElement(reference + token, "", token),
            signElement(reference + token + token),
            signElement(reference, securityToken(token))
        ]) {
            assert.deepEqual(await outcomes(signed, trusts(signer)), Array(3).fill(twice), signed);
            assert.deepEqual(await outcomes(signed, { findKey }), Array(3).fill(twice), signed);
            const [{ signatureAlgorithm, references, keyInfo, error }] = listSignatures(signed);
            assert.equal(error?.message, twice);
            assert.deepEqual([signatureAlgorithm, references.length, keyInfo], [SIGNATURE.RSA_SHA256, 1, noDetails]);
        }
    });

    test("calls findKey without a certificate if the reference is to something else", async () => {
        for (const [id, before] of [
            ["user", `<wsse:UsernameToken ${WSS} wsu:Id="user"/>${securityToken(signer, "other")}`],
            ["assertion", '<Assertion ID="assertion"/>'],
            ["missing", ""]
        ]) {
            const signed = signElement(referenceToToken(id), before);
            assert.deepEqual(await decide(signed, { publicKey: publicPem }), { outcome: VALID, details: noDetails });
            // needs the certificate
            const outcome = `KeyInfo refers to the BinarySecurityToken "${id}", of which there are 0`;
            assert.deepEqual(await decide(signed, trusts(signer)), { outcome, details: noDetails });
        }
    });

    // section 3.1 of the token profile has the types
    test("only gives findKey security tokens that are certificates, whatever they say they are", async () => {
        const { raw } = signer;
        const [signedData, kerberos] = ["2a864886f70d010702", "2a864886f712010202"].map(oid => der(0x06, Buffer.from(oid, "hex")));
        for (const [valueType, bytes, isCertificate] of [
            ["X509v3", raw, true],
            ["X509PKIPathv1", raw, true],
            ["", raw, true],
            ["X509PKIPathv1", der(0x30, raw), false],
            ["X509v3", der(0x30, raw, raw), false],
            ["PKCS7", der(0x30, signedData, der(0xa0, der(0x30, der(0x02, Buffer.of(1))))), false],
            ["GSS_Kerberosv5_AP_REQ", der(0x60, kerberos, Buffer.of(1, 0), der(0x6e, der(0x30))), false],
            ["Kerberosv5_AP_REQ", der(0x6e, der(0x30, der(0xa0, der(0x02, Buffer.of(5))))), false],
            // read as base64
            ["X509v3#hex", Buffer.from(raw.toString("hex"), "base64"), false],
            ["X509v3", Buffer.of(0x30), false],
            ["X509v3", Buffer.alloc(0), false]
        ] as const) {
            const token = securityToken(bytes.toString("base64")).replace("<wsse:BinarySecurityToken", `$& ValueType="${X509_PROFILE}${valueType}"`);
            const { outcome, details } = await decide(signElement(referenceToToken("t"), token), { publicKey: publicPem });
            const context = `${valueType}: ${bytes.toString("hex", 0, 8)}`;
            assert.deepEqual(outcome, VALID, context);
            assert.deepEqual(details!.certificates, isCertificate ? [new Uint8Array(raw)] : [], context);
        }
    });
});

describe("security tokens next to other certificates", () => {
    test("ignores a security token if it isn't clear that it is meant", async () => {
        const token = securityToken(signer);
        const reference = referenceToToken("t");
        const large = Buffer.concat([signer.raw, Buffer.alloc(75_000)]).toString("base64");
        for (const [references, before, after] of [
            [tokenReference('<wsse:Reference URI="#t"/><wsse:Reference URI="#t"/>'), token],
            [reference + referenceToToken("other"), token],
            [referenceToToken("missing"), token],
            [tokenReference('<wsse:Reference URI="http://example.com/#t"/>'), token],
            [reference, token + token],
            [reference, token, token],
            [reference, "", token + token],
            [reference + token, "", token],
            [reference, securityToken("AAAA")],
            [reference, securityToken("?")],
            [reference, securityToken(large)]
        ]) {
            for (const [certificate, expected] of [
                [signer, VALID],
                [ca, MISMATCH]
            ] as const) {
                for (const xml of [
                    x509Data(certificate) + references,
                    references + x509Data(certificate),
                    tokenReference(x509Data(certificate)) + references
                ]) {
                    const signed = signElement(xml, before, after);
                    const { outcome, details } = await decide(signed, trusts(signer));
                    assert.deepEqual(outcome, expected, references);
                    // first, because printing the difference to a large one takes all memory
                    assert.equal(details!.certificates.length, 1, references);
                    assert.deepEqual(details!.certificates, [new Uint8Array(certificate.raw)], references);
                    assert.deepEqual(await outcomes(signed, { acceptAnyCertificate: true }), Array(3).fill(expected), references);
                }
            }
        }
    });

    test("names the certificate that KeyInfo has itself if that in the security token has the same key", () => {
        // says that it is someone else's
        const forged = certificateOf("by-non-ca");
        for (const [own, inToken] of [
            [signer, forged],
            [forged, signer]
        ]) {
            const signed = signElement(x509Data(own) + referenceToToken("t"), securityToken(inToken));
            const result = verifyXml(signed, { key: { trustedCertificates: [signer, forged] }, idAttributes });
            assert.ok(result.valid && result.certificate?.raw.equals(own.raw));
        }
    });

    test("limits the certificates in KeyInfo, also with a security token", async () => {
        const token = securityToken(signer);
        for (const [certificates, expected] of [
            [Array<X509Certificate>(19).fill(ca), VALID],
            [Array<X509Certificate>(20).fill(ca), MISMATCH],
            [[...Array<X509Certificate>(19).fill(ca), signer], VALID]
        ] as const) {
            const { outcome, details } = await decide(signElement(x509Data(...certificates) + referenceToToken("t"), token), trusts(signer));
            assert.deepEqual(outcome, expected);
            assert.equal(details!.certificates.length, 20);
        }
        // also if one can't be read
        const tooMany = signElement(x509Data("", ...Array<X509Certificate>(19).fill(signer)) + tokenReference(x509Data(signer)));
        const message = "KeyInfo has more than 20 certificates";
        assert.deepEqual(await decide(tooMany, trusts(signer)), { outcome: message, details: undefined });
        assert.equal(listSignatures(tooMany)[0].error?.message, message);
    });
});

describe("a KeyValue next to a SecurityTokenReference", () => {
    const trustedKeys = { trustedKeys: [signer.toString()] };

    test("uses the KeyValue if the SecurityTokenReference leads to no certificate", async () => {
        const hint = /^wsse:SecurityTokenReference has neither a certificate nor a Reference to one; .* findKey/;
        for (const [xml, message, withCertificates = message] of [
            [tokenReference(keyIdentifier("ThumbprintSHA1", "AAAA")), hint, /^None of the trustedCertificates has the hash/],
            [tokenReference("<wsse:KeyIdentifier>AAAA</wsse:KeyIdentifier>"), hint],
            [
                tokenReference('<wsse:Reference URI="http://example.com/token"/>'),
                /^Unsupported URI in SecurityTokenReference: http:\/\/example\.com\/token$/
            ],
            [referenceToToken("t"), /"t", of which there are 0/]
        ] as const) {
            const signed = signElement(rsaKeyValue(signer) + xml);
            assert.deepEqual((await decide(signed, trustedKeys)).outcome, VALID, xml);
            assert.equal((await decide(signed, { trustedKeys: [otherCertificate.toString()] })).outcome, "The signing key is not trusted", xml);
            assert.match(String((await decide(signElement(xml), trustedKeys)).outcome), message);
            assert.match(String((await decide(signElement(xml), trusts(signer))).outcome), withCertificates);
        }
    });

    test("doesn't use the KeyValue if several tokens could be meant", async () => {
        const token = securityToken(signer);
        for (const [xml, message] of [
            [token + token + referenceToToken("t"), 'KeyInfo refers to the BinarySecurityToken "t", of which there are 2'],
            [referenceToToken("t") + referenceToToken("t"), "KeyInfo has more than one SecurityTokenReference"],
            [tokenReference('<wsse:Reference URI="#t"/><wsse:Reference URI="#t"/>'), "wsse:SecurityTokenReference has more than one Reference"]
        ]) {
            for (const signed of [signElement(xml), signElement(rsaKeyValue(signer) + xml)]) {
                assert.equal((await decide(signed, trustedKeys)).outcome, message);
                assert.equal((await decide(signed, trusts(signer))).outcome, message);
            }
        }
    });

    test("doesn't use a security token instead of the KeyValue if the other certificates can't be read", async () => {
        const unreadable = x509Data("AAAA") + referenceToToken("t");
        for (const [xml, certificate, expected] of [
            [unreadable + rsaKeyValue(signer), otherCertificate, VALID],
            [unreadable + "<KeyValue><RSAKeyValue/></KeyValue>", signer, VALID],
            // here it isn't an additional one
            [referenceToToken("t") + rsaKeyValue(signer), otherCertificate, MISMATCH]
        ] as const) {
            const signed = signElement(xml, securityToken(certificate));
            assert.deepEqual((await decide(signed, trusts(signer))).outcome, expected, xml);
            assert.deepEqual((await decide(signed, trustedKeys)).outcome, expected, xml);
        }
    });
});
