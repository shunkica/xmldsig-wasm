// The option `keyInfo.x509Data`: what to write of the certificates when signing.
import assert from "node:assert/strict";
import type { X509Certificate } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { listSignatures, Signer, signXml } from "../../src/index.ts";
import type { SignerOptions, X509DataItem } from "../../src/index.ts";
import { certificateBytes, createCertificate, der, serialOf, UNKNOWN_KEY } from "../support/certificate.ts";
import { verifyEverywhere, waysToSign } from "../support/everywhere.ts";
import { caCertificate, idAttributes, rootReferences as references, secret, signerCertificate, signerKey } from "../support/helpers.ts";
import { codeOf, issued, lenient, trusts } from "../support/issuing.ts";
import { inX509Data, keyIdentifier, noDetails, otherCertificate, signWithKeyInfo, tokenReference } from "../support/key-info.ts";

const signer = signerCertificate;

type KeyInfo = NonNullable<SignerOptions["keyInfo"]>;

const signEverywhere = (certificates: X509Certificate[], x509Data: KeyInfo["x509Data"]) =>
    waysToSign("<r/>", { privateKey: signerKey, references, idAttributes, keyInfo: { certificates, x509Data } });

const fails = async (certificates: X509Certificate[], x509Data: KeyInfo["x509Data"], message: string) => {
    for (const [name, run] of signEverywhere(certificates, x509Data)) {
        await assert.rejects(run, { name: "XmlSignatureError", message }, name);
    }
};

const x509DataIn = (xml: string) => /<X509Data>(.*)<\/X509Data>/s.exec(xml)?.[1];

const written = ({ raw }: X509Certificate) => `<X509Certificate>${raw.toString("base64")}</X509Certificate>`;

const items = {
    certificate: written(signer),
    issuerSerial: `<X509IssuerSerial><X509IssuerName>CN=Test CA,O=Test,C=HR</X509IssuerName><X509SerialNumber>${serialOf(signer)}</X509SerialNumber></X509IssuerSerial>`,
    subjectKeyId: "<X509SKI>AKScEb8aySPzogsMg5ORZbeddUY=</X509SKI>",
    subjectName: "<X509SubjectName>CN=signer,O=Test,C=HR</X509SubjectName>"
} satisfies Record<X509DataItem, string>;

describe("what is written", () => {
    test("is what the option says, in the same order", async () => {
        for (const x509Data of [
            ["certificate"],
            ["issuerSerial"],
            ["subjectKeyId"],
            ["subjectName"],
            ["issuerSerial", "certificate"],
            ["certificate", "subjectName", "subjectKeyId", "issuerSerial"]
        ] as const) {
            for (const [name, run] of signEverywhere([signer], x509Data)) {
                assert.equal(x509DataIn(await run()), x509Data.map(item => items[item]).join(""), `${x509Data} ${name}`);
            }
        }
        for (const [name, run] of signEverywhere([signer], undefined)) {
            assert.equal(x509DataIn(await run()), items.certificate, name);
        }
    });

    test("is all certificates, but only the first one is identified", async () => {
        const chain = [signer, caCertificate];
        for (const [name, run] of signEverywhere(chain, ["issuerSerial", "certificate"])) {
            assert.equal(x509DataIn(await run()), items.issuerSerial + chain.map(written).join(""), name);
        }
        for (const [name, run] of signEverywhere(chain, ["subjectKeyId"])) {
            assert.equal(x509DataIn(await run()), items.subjectKeyId, name);
        }
    });

    test("is enough for a receiver who has the certificate", async () => {
        for (const x509Data of [["issuerSerial"], ["subjectKeyId"], ["issuerSerial", "subjectKeyId", "subjectName"]] as const) {
            const signed = signWithKeyInfo({ privateKey: signerKey }, { certificates: [signer], x509Data });
            assert.equal(await codeOf(signed, trusts(otherCertificate, signer)), "valid");
            assert.equal(await codeOf(signed, trusts(otherCertificate)), "UNTRUSTED_KEY");
        }
        const keyInfo = { certificates: [signer], x509Data: ["issuerSerial", "subjectName", "subjectKeyId"] } as const;
        const [listed] = listSignatures(signWithKeyInfo({ privateKey: signerKey }, keyInfo));
        assert.deepEqual(listed.keyInfo, {
            ...noDetails,
            issuerSerials: [{ issuerName: "CN=Test CA,O=Test,C=HR", serialNumber: serialOf(signer) }],
            subjectNames: ["CN=signer,O=Test,C=HR"],
            subjectKeyIds: [new Uint8Array(Buffer.from("AKScEb8aySPzogsMg5ORZbeddUY=", "base64"))]
        });
    });

    test("is never more than a receiver with the same limits accepts", async () => {
        const limits = { maxCertificates: 1 };
        const x509Data = Object.keys(items) as X509DataItem[];
        for (const written of [x509Data, x509Data.filter(item => item !== "certificate")]) {
            const keyInfo = { certificates: [signer], x509Data: written };
            const signed = signXml("<r/>", { privateKey: signerKey, references, idAttributes, limits, keyInfo });
            for (const key of [trusts(signer), { findKey: () => trusts(signer) }]) {
                assert.ok(Array.isArray(await verifyEverywhere(signed, { key, limits })), `${written}`);
            }
        }
    });

    test("counts what is in keyInfo.xml as well", async () => {
        const x509Data = ["certificate", "issuerSerial", "subjectKeyId", "subjectName"] as const;
        const token = tokenReference(keyIdentifier("X509SubjectKeyIdentifier", "aaaa"));
        for (const [xml, error] of [
            ...x509Data.map(item => [inX509Data(items[item]), item === "certificate" ? "has" : "identifies"]),
            [token, "identifies"]
        ]) {
            const options = { privateKey: signerKey, references, idAttributes, keyInfo: { certificates: [signer], x509Data, xml } };
            for (const [name, run] of waysToSign("<r/>", { ...options, limits: { maxCertificates: 1 } })) {
                const message = `KeyInfo ${error} more than 1 certificates`;
                await assert.rejects(run, { name: "XmlSignatureError", message }, `${name}: ${xml}`);
            }
            const limits = { maxCertificates: 2 };
            for (const [name, run] of waysToSign("<r/>", { ...options, limits })) {
                assert.ok(Array.isArray(await verifyEverywhere(await run(), { key: trusts(signer), limits })), name);
            }
        }
    });

    test("only counts the certificates if they are written", async () => {
        const certificates = [signer, caCertificate];
        const sign = (x509Data: X509DataItem[]) =>
            waysToSign("<r/>", {
                privateKey: signerKey,
                references,
                idAttributes,
                limits: { maxCertificates: 1 },
                keyInfo: { certificates, x509Data }
            });
        for (const [name, run] of sign(["issuerSerial"])) {
            assert.equal(x509DataIn(String(await run())), items.issuerSerial, name);
        }
        for (const [name, run] of sign(["issuerSerial", "certificate"])) {
            await assert.rejects(run, /KeyInfo can't have more than 1 certificates/, name);
        }
    });

    test("has the prefix of the signature, next to a KeyValue and other content", () => {
        const keyInfo = { certificates: [signer], x509Data: ["subjectKeyId"], keyValue: true, xml: "<x/>" } as const;
        const signed = signXml("<r/>", { privateKey: signerKey, references, idAttributes, prefix: "ds", keyInfo });
        assert.match(signed, /<\/ds:KeyValue><ds:X509Data><ds:X509SKI>[^<]+<\/ds:X509SKI><\/ds:X509Data><x\/><\/ds:KeyInfo>/);
    });

    test("can be about any certificate for a secret, which has none", () => {
        const keyInfo = { certificates: [otherCertificate], x509Data: ["subjectName"] } as const;
        assert.match(signWithKeyInfo({ secret }, keyInfo), /<X509SubjectName>CN=other,O=Test,C=HR</);
    });
});

describe("what can't be written", () => {
    test("something about no certificate, or nothing", async () => {
        const message = "keyInfo.x509Data needs something to write, and the keyInfo.certificates that it is about";
        await fails([], ["certificate"], message);
        await fails([], ["issuerSerial"], message);
        await fails([signer], [], message);
    });

    test("something that identifies a certificate of another key", async () => {
        const message = "The first of keyInfo.certificates doesn't belong to the key that signs, but it is the one that keyInfo.x509Data identifies";
        await fails([caCertificate, signer], ["issuerSerial"], message);
        await fails([otherCertificate], ["certificate", "subjectName"], message);
        for (const [name, run] of signEverywhere([caCertificate, signer], ["certificate"])) {
            assert.equal(x509DataIn(await run()), written(caCertificate) + written(signer), name);
        }
        await fails([createCertificate({ ...issued, publicKey: UNKNOWN_KEY })], ["subjectName"], message);
    });

    test("the same twice", async () => {
        const message = "keyInfo.x509Data has the same item twice";
        await fails([signer], ["certificate", "certificate"], message);
        await fails([signer], ["issuerSerial", "certificate", "issuerSerial"], message);
    });

    test("a SubjectKeyIdentifier that the certificate doesn't have", async () => {
        // an empty one can't be in an X509SKI
        for (const extensions of [[], [["551d0e", der(0x04)]]] as const) {
            const certificate = createCertificate({ ...issued, extensions });
            await fails([certificate], ["subjectKeyId"], "The first of keyInfo.certificates has no SubjectKeyIdentifier for keyInfo.x509Data");
        }
    });

    test("fields that can't be read", () => {
        // browsers don't read such a certificate at all
        const certificates = [lenient];
        const options = { privateKey: signerKey, idAttributes };
        assert.ok(new Signer({ ...options, keyInfo: { certificates } }));
        assert.throws(() => new Signer({ ...options, keyInfo: { certificates, x509Data: ["issuerSerial"] } }), {
            name: "XmlSignatureError",
            message: "The first of keyInfo.certificates can't be read for keyInfo.x509Data: Invalid DER length"
        });
    });
});

describe("names and numbers", () => {
    const OIDS = {
        CN: "550403",
        C: "550406",
        L: "550407",
        ST: "550408",
        STREET: "550409",
        O: "55040a",
        OU: "55040b",
        UID: "0992268993f22c640101",
        DC: "0992268993f22c640119",
        serialNumber: "550405",
        emailAddress: "2a864886f70d010901",
        // 2.999.1180591620717411303424, with a number that is too large for a JavaScript number
        large: "88378180808080808080808000"
    };
    const attribute = (type: keyof typeof OIDS, value: string | Uint8Array) =>
        der(0x30, der(0x06, Buffer.from(OIDS[type], "hex")), typeof value === "string" ? der(0x0c, Buffer.from(value)) : value);
    const nameOf = (...sets: Uint8Array[][]) => der(0x30, ...sets.map(attributes => der(0x31, ...attributes)));

    /** What is written for a certificate with this field instead of its own. In browsers, because OpenSSL doesn't read all of these. */
    const writtenWith = async (index: number, field: Uint8Array, item: X509DataItem) => {
        const certificates = [certificateBytes({ ...issued, changeFields: fields => fields.with(index, field) })];
        const options = { privateKey: signerKey, references, idAttributes, keyInfo: { certificates, x509Data: [item] } };
        const [{ keyInfo }] = listSignatures(await web.signXml("<r/>", options));
        return item === "subjectName" ? keyInfo.subjectNames[0] : keyInfo.issuerSerials[0].serialNumber;
    };

    // RFC 4514, and https://www.w3.org/TR/xmldsig-core1/#dname-encrules. Compared with OpenSSL and X500Principal of Java.
    test("writes names like RFC 4514 and the standard", async () => {
        for (const [expected, ...sets] of [
            ["CN=Ana,O=Čapljina,C=HR", [attribute("C", der(0x13, Buffer.from("HR")))], [attribute("O", "Čapljina")], [attribute("CN", "Ana")]],
            [
                "UID=u,OU=b,STREET=s,ST=t,L=l",
                [attribute("L", "l")],
                [attribute("ST", "t")],
                [attribute("STREET", "s")],
                [attribute("OU", "b")],
                [attribute("UID", "u")]
            ],
            ["DC=example,DC=com", [attribute("DC", der(0x16, Buffer.from("com")))], [attribute("DC", der(0x16, Buffer.from("example")))]],
            ["CN=a+O=b,C=HR", [attribute("C", "HR")], [attribute("CN", "a"), attribute("O", "b")]],
            ['CN=a\\, b\\+c\\;\\"d\\"\\<e\\>\\\\f=g#h&i', [attribute("CN", 'a, b+c;"d"<e>\\f=g#h&i')]],
            ["CN=\\#1\\20,O=\\ a  b,L=\\ \\20", [attribute("L", "  ")], [attribute("O", " a  b")], [attribute("CN", "#1 ")]],
            ["CN=a\\0ab\\1f\\0d", [attribute("CN", "a\nb\x1f\r")]],
            ["CN=\\00", [attribute("CN", "\0")]],
            ["CN=", [attribute("CN", "")]],
            ["CN=š🚀", [attribute("CN", der(0x1e, Buffer.from("š🚀", "utf16le").swap16()))]],
            // without a name in RFC 4514
            ["1.2.840.113549.1.9.1=#1603614062", [attribute("emailAddress", der(0x16, Buffer.from("a@b")))]],
            ["2.5.4.5=#130131", [attribute("serialNumber", der(0x13, Buffer.from("1")))]],
            ["2.999.1180591620717411303424=#0c0161", [attribute("large", "a")]],
            // what isn't a string, and what can't be in XML
            ["CN=#0101ff", [attribute("CN", der(0x01, Uint8Array.of(0xff)))]],
            ["CN=#0c03efbfbf", [attribute("CN", "\uffff")]],
            ["CN=#1e02d800", [attribute("CN", der(0x1e, Uint8Array.of(0xd8, 0)))]],
            ["CN=#0c01ff", [attribute("CN", der(0x0c, Uint8Array.of(0xff)))]],
            ["CN=è", [attribute("CN", der(0x14, Uint8Array.of(0xe8)))]]
        ] as [string, ...Uint8Array[][]][]) {
            assert.equal(await writtenWith(5, nameOf(...sets), "subjectName"), expected);
        }
    });

    test("writes an empty name, which the standard allows", async () => {
        assert.equal(await writtenWith(5, nameOf(), "subjectName"), "");
    });

    test("writes serial numbers as decimal numbers", async () => {
        for (const [bytes, expected] of [
            [[0], "0"],
            [[0x7f], "127"],
            [[0, 0x80], "128"],
            [[0xff], "-1"],
            [[0x80, 0], "-32768"],
            [[0x70, 0x4a, 0xb8, 0x0e, ...Array(16).fill(0x77)], "641073255060324311501545174366544253373658920823"]
        ] as const) {
            assert.equal(await writtenWith(1, der(0x02, Uint8Array.from(bytes)), "issuerSerial"), expected);
        }
    });
});
