// Limits for certificates.
import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { DerSequence } from "../../src/der.ts";
import { DIGEST, NAMESPACES, SIGNATURE, signXml, Verifier } from "../../src/index.ts";
import { keyTools } from "../../src/keys.ts";
import { certificateBytes, createCertificate, der, rsaKey } from "../support/certificate.ts";
import { caCertificate, enveloped, replace, signerCertificate, signerKey, verify, idAttributes } from "../support/helpers.ts";
import { issuerSerial, signedWithKeyInfo } from "../support/key-info.ts";
import { tooComplex } from "../support/limits.ts";
import { caOf, ec, issued, problemIn, problemOf, rsa, signedWithCertificate, toPem, trusts, UNTRUSTED } from "../support/issuing.ts";

describe("large certificates", () => {
    // Has to be the first test of the file: maxRSS is the peak of the process, so it would hide what is taken after another test took more.
    test("doesn't take the memory for all extensions of a certificate that only names a CA", () => {
        // OpenSSL copies the name of the issuer for each of these, which are relative to it
        const point = Buffer.of(0x30, 4, 0xa0, 2, 0xa1, 0);
        const distributionPoints = Buffer.alloc(point.length * 10_000, point);
        const certificate = createCertificate({ ...issued, issuer: `CA${" ".repeat(10_000)}`, distributionPoints });
        const xml = signedWithCertificate(certificate);
        const key = { trustedCertificates: [caOf(ec)] };
        const before = process.resourceUsage().maxRSS;
        assert.equal(problemOf(xml, { key }), UNTRUSTED);
        const taken = process.resourceUsage().maxRSS - before;
        assert.ok(taken < 50 * 1024, `${taken} KB for a document of ${xml.length} bytes`);
    });

    // node:crypto takes 25 seconds for the details of a key with an exponent of 160 KB
    test("doesn't read a certificate with an exponent that no key has", async () => {
        const signed = signXml("<r/>", enveloped);
        for (const type of ["rsa", "rsa-pss"] as const) {
            for (const algorithm of [SIGNATURE.RSA_SHA256, SIGNATURE.RSA_PSS_SHA256]) {
                const verifyWith = async (exponentSize: number) => {
                    const { raw } = createCertificate({ publicKey: rsaKey(type, exponentSize) });
                    const certificate = `<X509Certificate>${raw.toString("base64")}</X509Certificate>`;
                    const xml = replace(signed, /<X509Certificate>.*<\/X509Certificate>/s, certificate).replace(SIGNATURE.RSA_SHA256, algorithm);
                    const keys = [{ trustedCertificates: toPem(caCertificate) }, { acceptAnyCertificate: true } as const];
                    const inBrowsers = await Promise.all(keys.map(key => web.verifyXml(xml, { key })));
                    return [...keys.map(key => verify(xml, key)), ...inBrowsers.map(result => (result.valid ? "valid" : result.error.message))];
                };
                for (const message of await verifyWith(160_000)) {
                    assert.match(message as string, /X509Certificate has a key that isn't supported: it is too large/);
                }
                for (const message of await verifyWith(256)) {
                    assert.doesNotMatch(message as string, /too large/);
                }
            }
        }
    });
});

describe("trusted certificates that KeyInfo identifies", () => {
    const signed = signedWithKeyInfo(issuerSerial("5"));
    const trustedWith = (count: number) =>
        trusts(...Array.from({ length: count }, (_, i) => createCertificate({ ...issued, subject: `signer ${i}`, serialNumber: 5 })));

    test("counts each one that SignedInfo is hashed, or the signature value is copied for", async () => {
        const largeInfo = replace(signed, "<SignedInfo>", `<SignedInfo>${" ".repeat(1_000_000)}`);
        const largeValue = replace(signed, "<SignatureValue>", `<SignatureValue>${"A".repeat(2_000_000)}`);
        for (const [xml, count, expected] of [
            [signed, 200, /^valid$/],
            [largeInfo, 1, /^SIGNATURE_MISMATCH: /],
            [largeInfo, 200, tooComplex],
            [largeValue, 1, /^SIGNATURE_MISMATCH: /],
            [largeValue, 200, tooComplex]
        ] as const) {
            const key = trustedWith(count);
            assert.match(problemOf(xml, { key, idAttributes }), expected);
            assert.match(problemIn(await web.verifyXml(xml, { key, idAttributes })), expected);
        }
    });

    test("verifies with no other key once one of them is the signer", async context => {
        const verifySignature = context.mock.method(crypto.subtle, "verify");
        const withKeyValue = signXml("<r/>", {
            ...enveloped,
            keyInfo: { certificates: [signerCertificate], x509Data: ["issuerSerial"], keyValue: true }
        });
        for (const [xml, key] of [
            [signed, trustedWith(20)],
            [withKeyValue, trusts(signerCertificate)]
        ] as const) {
            verifySignature.mock.resetCalls();
            assert.equal(problemIn(await web.verifyXml(xml, { key, idAttributes })), "valid");
            assert.equal(verifySignature.mock.callCount(), 1);
        }
    });

    test("doesn't compare them with all trusted ones again", context => {
        const reads = context.mock.method(keyTools, "der");
        const encodings = context.mock.method(X509Certificate.prototype, "toString");
        for (const count of [20, 100]) {
            const verifier = new Verifier({ key: trustedWith(count), idAttributes });
            reads.mock.resetCalls();
            encodings.mock.resetCalls();
            for (let i = 0; i < 3; i++) {
                assert.ok(verifier.verifyXml(signed).valid);
            }
            // once for its identifiers
            assert.equal(reads.mock.callCount(), count);
            assert.equal(encodings.mock.callCount(), count);
        }
    });

    test("only encodes the trusted ones once to compare them with the certificate of the signer", context => {
        const encodings = context.mock.method(X509Certificate.prototype, "toString");
        const xml = signXml("<r/>", enveloped);
        const verifier = new Verifier({ key: { trustedCertificates: toPem(caCertificate, caOf(ec), signerCertificate) }, idAttributes });
        encodings.mock.resetCalls();
        for (let i = 0; i < 3; i++) {
            assert.ok(verifier.verifyXml(xml).valid);
        }
        // and that of each result, which has one of its own
        assert.equal(encodings.mock.callCount(), 3 + 3);
    });
});

describe("hashes that KeyInfo identifies certificates by", () => {
    test("take about as much time as other identifiers, however many there are", () => {
        const limits = { maxCertificates: Infinity };
        const timeFor = (item: string) => {
            const xml = signedWithKeyInfo(`<X509Data xmlns:d="${NAMESPACES.dsig11}">${item.repeat(40_000)}</X509Data>`);
            const before = performance.now();
            assert.match(problemOf(xml, { key: trusts(signerCertificate), idAttributes, limits }), /^UNTRUSTED_KEY: None of the trustedCertificates/);
            return performance.now() - before;
        };
        const identifiers = timeFor("<X509SKI>AAAA</X509SKI>");
        const hashes = timeFor(`<d:X509Digest Algorithm="${DIGEST.SHA256}">AAAA</d:X509Digest>`);
        // more than 30 times as much if each one copies those before
        assert.ok(hashes < 10 * identifiers, `${hashes} ms, and ${identifiers} ms for the others`);
    });
});

describe("what is only read once", () => {
    test("only checks the size of a trusted key once, and not for each document", context => {
        // a certificate of its own, since the checked keys are kept for the whole process
        const trusted = createCertificate({ publicKey: signerCertificate.publicKey, subject: "signer" });
        const exportKey = context.mock.method(trusted.publicKey, "export");
        const verifier = new Verifier({ key: { trustedCertificates: [trusted] }, idAttributes });
        const signed = signXml("<r/>", { ...enveloped, keyInfo: { keyValue: true } });
        for (let document = 0; document < 3; document++) {
            assert.ok(verifier.verifyXml(signed).valid);
        }
        assert.equal(exportKey.mock.callCount(), 1);
    });

    test("only reads the signature of a certificate once in browsers, and not for each CA with the name of its issuer", async context => {
        const size = 1000;
        const extension = ["551d11", der(0x30)] as const;
        const extensions = Array.from({ length: size }, () => extension);
        const good = { ...issued, issuerKey: rsa.privateKey, signature: "RSA_SHA256", extensions } as const;
        // found out at the end
        const malformed = { ...good, extensions: [...extensions, ["", der(0x30)] as const] };
        // counts all calls in the process
        const take = context.mock.method(DerSequence.prototype, "take");
        for (const [details, expected] of [
            [good, "valid"],
            [malformed, UNTRUSTED]
        ] as const) {
            const signed = await web.signXml("<r/>", {
                privateKey: signerKey,
                keyInfo: { certificates: [certificateBytes(details)] }
            });
            const counts: number[] = [];
            for (const count of [1, 5]) {
                // the last one is the issuer
                const cas = Array.from({ length: count }, (_, i) => caOf(i === count - 1 ? rsa : ec, { serialNumber: i + 1 }));
                const verifier = new web.Verifier({ key: trusts(...cas) });
                // imports the keys
                await verifier.verifyXml(signed);
                take.mock.resetCalls();
                assert.equal(problemIn(await verifier.verifyXml(signed)), expected);
                counts.push(take.mock.callCount());
            }
            assert.ok(counts[0] > size, `${counts}`);
            assert.ok(counts[1] - counts[0] < size, `${counts}`);
        }
    });
});
