// Limits to read a KeyInfo, and the security tokens that it can refer to.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { listSignatures, listSignaturesStream, NAMESPACES, signXml, verifyXmlStream } from "../../src/index.ts";
import type { XmlStream } from "../../src/index.ts";
import {
    enveloped,
    MB,
    outcome,
    privateKey,
    signerCertificate,
    signerKey,
    streamOf,
    trusted,
    verify,
    withoutKeyInfo,
    idAttributes
} from "../support/helpers.ts";
import { signWithKeyInfo } from "../support/key-info.ts";
import { inMemoryAndStreamed, many, manyNamespaces, messagesOf, tooComplex, tooMuchMemory } from "../support/limits.ts";

const { ds, wsse, wsu } = NAMESPACES;

const key = { publicKey: signerCertificate };

const signer = { privateKey: signerKey };

describe("content of a KeyInfo", () => {
    test("limits what is kept of a signature", async () => {
        const thousand = (item: string) => `<KeyName${many(1000, i => item.replace("#", String(i)))}/>`;
        for (const content of [
            "<KeyName/>".repeat(250_000),
            // also if it is empty
            thousand(' a#=""').repeat(500),
            thousand(' xmlns:a#="u"').repeat(500)
        ]) {
            for (const message of await messagesOf(`<r><Signature xmlns="${ds}"><KeyInfo>${content}</KeyInfo></Signature></r>`)) {
                assert.match(message, tooComplex);
            }
        }
    });

    test("counts what can't be read in KeyInfo", async () => {
        const signed = signXml("<r/>", enveloped);
        const documentWith = (count: number) => signed.replace("<X509Data>", `${"<KeyName><a/></KeyName>".repeat(count)}$&`);
        const findKey = () => key;
        assert.deepEqual(verify(documentWith(1000), { findKey }), ["r"]);
        assert.equal(listSignatures(documentWith(1000)).length, 1);
        const xml = documentWith(100_000);
        for (const result of await inMemoryAndStreamed(xml, { findKey })) {
            assert.match(result as string, tooComplex);
        }
        assert.throws(() => listSignatures(xml), tooComplex);
    });

    test("doesn't keep what it doesn't read of a KeyInfo", async () => {
        const certificate = signerCertificate.raw.toString("base64");
        const xml = `<X509Data><X509Certificate>${certificate}</X509Certificate><X509CRL>_</X509CRL></X509Data><x xmlns="u:"><y>+</y></x>`;
        const [start, middle, end] = signWithKeyInfo(signer, { xml }).split(/[_+](?=<\/(?:X509CRL|y)>)/);
        const crl = Buffer.alloc(1_000_000, "QUJD");
        const elements = Buffer.from('<z a="1">text</z>'.repeat(60_000));
        // more than may be kept
        const document: XmlStream = function* () {
            yield Buffer.from(start);
            yield* Array<Buffer>(120).fill(crl);
            yield Buffer.from(middle);
            yield* Array<Buffer>(5).fill(elements);
            yield Buffer.from(end);
        };
        assert.deepEqual(outcome(await verifyXmlStream(document, trusted)), ["r"]);
        const [{ keyInfo }] = await listSignaturesStream(document);
        assert.deepEqual(keyInfo.certificates, [new Uint8Array(signerCertificate.raw)]);
    });

    test("counts the elements that come out of entities in a signature", async () => {
        // libxml2 only allows an entity to add so much to what is there
        const uses = `&e;${" ".repeat(2050)}`.repeat(1000);
        const dtd = `<!DOCTYPE r [<!ENTITY e "${"<a/>".repeat(2500)}">]>`;
        const signed = signXml("<r/>", enveloped);
        for (const [xml, expected] of [
            [dtd + signed.replace("<X509Data>", `${uses}$&`), tooComplex],
            [dtd + signed.replace("<Signature ", `${uses}$&`), /was changed/]
        ] as const) {
            for (const result of await inMemoryAndStreamed(xml, key, { allowDtd: true })) {
                assert.match(result as string, expected);
            }
        }
    });

    test("reads text that comes in very many pieces", async () => {
        const name = "é&#65;<!-- -->".repeat(300_000);
        const xml = signWithKeyInfo(signer, { xml: `<KeyName>${name}</KeyName>` });
        const findKey = ({ keyNames }: { keyNames: string[] }) => {
            assert.deepEqual(keyNames, ["éA".repeat(300_000)]);
            return key;
        };
        assert.deepEqual(verify(xml, { findKey }), ["r"]);
        assert.deepEqual(outcome(await verifyXmlStream(streamOf(xml, 1000), { key: { findKey }, idAttributes })), ["r"]);
    });

    test("doesn't read a KeyValue with a number that is too large for any key", async () => {
        const signed = signWithKeyInfo(signer, { keyValue: true });
        const withModulus = (bytes: number, zeros = 0) =>
            signed.replace(/(?<=<Modulus>)[^<]*/, Buffer.concat([Buffer.alloc(zeros), Buffer.alloc(bytes, 0xfb)]).toString("base64"));
        const trustedKeys = [signerCertificate];
        assert.deepEqual(verify(signed, { trustedKeys }), ["r"]);
        const [large, largest] = [withModulus(2049), withModulus(2048, 10)];
        for (const result of await inMemoryAndStreamed(large, { trustedKeys })) {
            assert.match(result as string, /Modulus is too large for a key/);
        }
        assert.match(verify(largest, { trustedKeys }) as string, /signature value doesn't match/);
        assert.equal(listSignatures(large)[0].keyInfo.keyValue, undefined);
        assert.equal(listSignatures(largest)[0].keyInfo.keyValue?.n?.length, Math.ceil((2048 * 4) / 3));
    });
});

describe("certificates", () => {
    test("counts certificates before findKey can read them", async () => {
        const signed = signXml("<r/>", enveloped);
        let calls = 0;
        const findKey = () => {
            calls++;
            return key;
        };
        const xml = signed.replace("<X509Certificate>", `$&${"AAAA".repeat(1_000_000)}`);
        for (const result of await inMemoryAndStreamed(xml, { findKey })) {
            assert.match(result as string, tooMuchMemory);
        }
        assert.equal(calls, 0);
        assert.deepEqual(verify(signed, { findKey }), ["r"]);
    });

    test("counts what OpenSSL makes of certificates", async () => {
        const signed = signWithKeyInfo(signer, { certificates: [signerCertificate] });
        const [own] = /<X509Certificate>.*?<\/X509Certificate>/s.exec(signed)!;
        const certificate = (length: number) => `<X509Certificate>${"A".repeat(length)}</X509Certificate>`;
        for (const key of [trusted.key, { acceptAnyCertificate: true } as const]) {
            for (const result of await inMemoryAndStreamed(signed.replace(own, certificate(2_800_000)), key)) {
                assert.match(result as string, tooMuchMemory);
            }
            // these are a few times as large as usual
            assert.deepEqual(verify(signed.replace(own, certificate(8000).repeat(19) + own), key), ["r"]);
        }
    });
});

describe("security tokens", () => {
    /** The content wasn't there when this was signed, which only shows if nothing rejects the document before. */
    const signedAround = (content: string) => signXml('<r Id="1"></r>', withoutKeyInfo).replace('<r Id="1">', () => `<r Id="1">${content}`);

    test("finds a large security token for every signature that refers to it", () => {
        const signature =
            `<Signature xmlns="${ds}"><SignedInfo><SignatureMethod Algorithm="a"/><Reference/></SignedInfo><KeyInfo>` +
            '<w:SecurityTokenReference><w:Reference URI="#t"/></w:SecurityTokenReference></KeyInfo></Signature>';
        const zeros = "AAAA".repeat(1_000_000);
        for (const [name, content, certificates] of [
            ["what looks like a certificate", Buffer.from([0x30, 0, 0x30, 0, 0xa0, 0]).toString("base64") + zeros, 1],
            ["no certificate", zeros, 0],
            ["no base64", `${zeros}????`, 0]
        ] as const) {
            const token = `<w:BinarySecurityToken u:Id="t">${content}</w:BinarySecurityToken>`;
            const xml = `<r xmlns:w="${wsse}" xmlns:u="${wsu}">${token}${signature.repeat(400)}</r>`;
            const signatures = listSignatures(xml);
            assert.equal(signatures.length, 400);
            assert.ok(
                signatures.every(({ keyInfo }) => keyInfo.certificates.length === certificates),
                name
            );
        }
    });

    test("doesn't keep any number of security tokens", async () => {
        const tokens = `<w:BinarySecurityToken xmlns:w="${wsse}">${"A".repeat(1000)}</w:BinarySecurityToken>`.repeat(80_000);
        for (const result of await inMemoryAndStreamed(signedAround(tokens), key)) {
            assert.match(result as string, tooComplex);
        }

        // next to a certificate, the rest of the document is searched for another token with the ID
        const signed = signXml(`<r><a Id="a"/><w:BinarySecurityToken xmlns:w="${wsse}" xmlns:u="${wsu}" u:Id="t"/></r>`, {
            privateKey,
            references: [{ target: { id: "a" } }],
            keyInfo: {
                xml:
                    `<w:SecurityTokenReference xmlns:w="${wsse}"><X509Data xmlns="${ds}"><X509Certificate>${signerCertificate.raw.toString("base64")}` +
                    '</X509Certificate></X509Data><w:Reference URI="#t"/></w:SecurityTokenReference>'
            },
            idAttributes
        });
        assert.deepEqual(await inMemoryAndStreamed(signed.replace("</r>", `${tokens}</r>`), key), Array(2).fill(["r/a"]));
    });

    test("counts the elements around what is kept, once", async () => {
        const token = `<w:BinarySecurityToken xmlns:w="${wsse}"/>`;
        // of other attributes, only those named xml:* are kept
        for (const attributes of [` xml:lang="${"x".repeat(MB)}"`, manyNamespaces(4000, () => "urn:u")]) {
            const each = signedAround(`<a${attributes}><b>${token}</b></a>`.repeat(110));
            for (const result of await inMemoryAndStreamed(each, key)) {
                assert.match(result as string, tooComplex);
            }
            await assert.rejects(listSignaturesStream(streamOf(each)), tooComplex);

            const around = signXml(`<r Id="1"${attributes}><a>${token.repeat(100)}</a></r>`, withoutKeyInfo);
            assert.deepEqual(await inMemoryAndStreamed(around, key), Array(2).fill(["r"]));
            assert.equal((await listSignaturesStream(streamOf(around))).length, 1);
        }
    });
});
