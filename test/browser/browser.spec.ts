import { expect, test as base } from "@playwright/test";
import { createHash, generateKeyPairSync } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { fileURLToPath } from "node:url";
import type * as Web from "../../src/browser.ts";
import * as node from "../../src/index.ts";
import type { ReferenceOptions } from "../../src/index.ts";
import { certificateWith, createCertificate, onlyForPss, pssWithSalt } from "../support/certificate.ts";

/** The browser entry, in the page. */
declare const web: typeof Web;

const { SIGNATURE } = node;
const references: ReferenceOptions[] = [{ target: "document", transforms: [node.TRANSFORM.ENVELOPED_SIGNATURE, node.TRANSFORM.EXCLUSIVE_C14N] }];
const xml = '<r Id="1">Pošiljka 🚀</r>';
const secret = [...Buffer.from("a secret for the tests")];
const nodeSecret = Uint8Array.from(secret);
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });

const ORIGIN = "http://localhost";
const HTML = `<!doctype html><script type="module">import * as web from "./dist/browser.js"; globalThis.web = web;</script>`;

/** A page that has loaded the build. All requests are answered here. */
const test = base.extend<{ requests: string[] }>({
    requests: async ({ page }, use) => {
        const requests: string[] = [];
        await page.route("**/*", async route => {
            const { pathname } = new URL(route.request().url());
            requests.push(pathname);
            if (pathname === "/") {
                await route.fulfill({ contentType: "text/html", body: HTML });
            } else if (pathname.startsWith("/dist/")) {
                await route.fulfill({ path: fileURLToPath(new URL(`../..${pathname}`, import.meta.url)) });
            } else if (pathname === "/assets/parser.wasm") {
                const path = fileURLToPath(new URL("../../dist/libxml2.wasm", import.meta.url));
                await route.fulfill({ contentType: "application/octet-stream", path });
            } else {
                await route.fulfill({ status: 404 });
            }
        });
        await page.goto(`${ORIGIN}/`);
        await use(requests);
    }
});

const pem = ({ privateKey, publicKey }: { privateKey: KeyObject; publicKey: KeyObject }) => ({
    privateKey: privateKey.export({ format: "pem", type: "pkcs8" }) as string,
    publicKey: publicKey.export({ format: "pem", type: "spki" }) as string
});

test("loads the Wasm file beside the module, once", async ({ page, requests }) => {
    const valid = await page.evaluate(
        async ({ xml, secret, references }) => {
            const key = { secret: Uint8Array.from(secret) };
            const signed = await Promise.all([1, 2, 3].map(() => web.signXml(xml, { ...key, references })));
            const results = await Promise.all(signed.map(document => web.verifyXml(document, { key })));
            return results.map(result => result.valid);
        },
        { xml, secret, references }
    );
    expect(valid).toEqual([true, true, true]);
    expect(requests.filter(path => path.endsWith(".wasm"))).toEqual(["/dist/libxml2.wasm"]);
});

test("loads the Wasm file from another URL, whatever its type, and after a failure", async ({ page, requests }) => {
    const outcome = await page.evaluate(
        async ({ xml, secret, references }) => {
            const failure = await web.init("/assets/missing.wasm").catch(String);
            await web.init("/assets/parser.wasm");
            const key = { secret: Uint8Array.from(secret) };
            const { valid } = await web.verifyXml(await web.signXml(xml, { ...key, references }), { key });
            return { failure, valid };
        },
        { xml, secret, references }
    );
    expect(outcome).toEqual({ failure: expect.stringContaining("404"), valid: true });
    expect(requests.filter(path => path.endsWith(".wasm"))).toEqual(["/assets/missing.wasm", "/assets/parser.wasm"]);
});

const ec = (namedCurve: string) => generateKeyPairSync("ec", { namedCurve });
for (const [name, pair, algorithms] of [
    ["RSA", rsa, [SIGNATURE.RSA_SHA256, SIGNATURE.RSA_SHA384, SIGNATURE.RSA_SHA512]],
    ["RSA-PSS", rsa, [SIGNATURE.RSA_PSS_SHA256, SIGNATURE.RSA_PSS_SHA384, SIGNATURE.RSA_PSS_SHA512]],
    ["P-256", ec("P-256"), [SIGNATURE.ECDSA_SHA256]],
    ["P-384", ec("P-384"), [SIGNATURE.ECDSA_SHA384]],
    ["P-521", ec("P-521"), [SIGNATURE.ECDSA_SHA512]]
] as const) {
    test(`signs and verifies like Node.js with ${name}`, async ({ page, requests: _ }) => {
        const { privateKey, publicKey } = pem(pair);
        for (const signatureAlgorithm of algorithms) {
            const options = { references, signatureAlgorithm, keyInfo: { keyValue: true } };
            const fromNode = node.signXml(xml, { ...options, privateKey });
            const { signed, results } = await page.evaluate(
                async ({ xml, fromNode, options, privateKey, publicKey }) => {
                    const signed = await web.signXml(xml, { ...options, privateKey });
                    const results = [];
                    for (const key of [{ publicKey }, { trustedKeys: [publicKey] }]) {
                        for (const document of [fromNode, signed, fromNode.replace("Pošiljka", "changed")]) {
                            const result = await web.verifyXml(document, { key });
                            results.push(result.valid || result.error.message);
                        }
                    }
                    return { signed, results };
                },
                { xml, fromNode, options, privateKey, publicKey }
            );
            const changed = expect.stringContaining("was changed after it was signed");
            expect(results, signatureAlgorithm).toEqual([true, true, changed, true, true, changed]);
            expect(node.verifyXml(signed, { key: { publicKey } }).valid, signatureAlgorithm).toBe(true);
        }
    });
}

test("signs and verifies like Node.js with a secret", async ({ page, requests: _ }) => {
    for (const signatureAlgorithm of [SIGNATURE.HMAC_SHA256, SIGNATURE.HMAC_SHA384, SIGNATURE.HMAC_SHA512]) {
        const options = { references, signatureAlgorithm };
        const fromNode = node.signXml(xml, { ...options, secret: nodeSecret });
        const { signed, valid } = await page.evaluate(
            async ({ xml, fromNode, options, secret }) => {
                const key = { secret: Uint8Array.from(secret) };
                return { signed: await web.signXml(xml, { ...options, ...key }), valid: (await web.verifyXml(fromNode, { key })).valid };
            },
            { xml, fromNode, options, secret }
        );
        expect(valid).toBe(true);
        expect(signed).toBe(fromNode);
    }
});

test("reads the signed content like Node.js", async ({ page, requests: _ }) => {
    const { BASE64, C14N, ENVELOPED_SIGNATURE, EXCLUSIVE_C14N } = node.TRANSFORM;
    const idAttributes = ["Id"];
    const document = `<r xmlns:p="urn:p"><!-- x --><a Id="a"><p:b/>${"š".repeat(100_000)}</a><c Id="c">PHgvPg==</c></r>`;
    const signed = node.signXml(document, {
        secret: nodeSecret,
        references: [
            { target: "document", transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N] },
            { target: { id: "a" }, transforms: [EXCLUSIVE_C14N, C14N] },
            { target: { id: "c" }, transforms: [BASE64, C14N] }
        ],
        idAttributes
    });
    const result = node.verifyXml(signed, { key: { secret: nodeSecret }, idAttributes });
    const expected = result.valid && result.references.map(reference => reference.getSignedContent().toString());
    const contents = await page.evaluate(
        async ({ signed, secret, idAttributes }) => {
            const key = { secret: Uint8Array.from(secret) };
            // as from a file or a response
            const bytes = new Uint8Array(await new Blob([signed]).arrayBuffer());
            const contents = [];
            for (const xml of [signed, bytes]) {
                const result = await web.verifyXml(xml, { key, idAttributes });
                if (!result.valid) {
                    throw result.error;
                }
                const signedContents = await Promise.all(result.references.map(reference => reference.getSignedContent()));
                contents.push(signedContents.map(content => new TextDecoder().decode(content)));
            }
            return contents;
        },
        { signed, secret, idAttributes }
    );
    expect(contents).toEqual([expected, expected]);
});

test("accepts what a trusted CA has issued, and nothing that somebody else signed", async ({ page, requests: _ }) => {
    const names = { subject: "signer", issuer: "CA" };
    const caRsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const [p256, p384, p521] = ["P-256", "P-384", "P-521"].map(ec);
    const issuers = [
        [caRsa, "RSA_SHA256"],
        [caRsa, "RSA_SHA512"],
        [caRsa, "PSS_SHA256"],
        [caRsa, "PSS_SHA512"],
        [caRsa, pssWithSalt(0, Uint8Array.of(0))],
        [caRsa, pssWithSalt(128, Uint8Array.of(0, 128))],
        [caRsa, pssWithSalt(222, Uint8Array.of(0, 222))],
        [p256, "ECDSA_SHA256"],
        [p384, "ECDSA_SHA384"],
        [p521, "ECDSA_SHA512"]
    ] as const;
    const cases = issuers.map(([{ publicKey, privateKey }, signature]) => {
        const ca = createCertificate({ subject: "CA", issuer: "CA", isCa: true, publicKey }).toString();
        const signedBy = (issuerKey: KeyObject) => {
            const certificate = createCertificate({ ...names, publicKey: rsa.publicKey, issuerKey, signature });
            return node.signXml(xml, { privateKey: rsa.privateKey, references, keyInfo: { certificates: [certificate] } });
        };
        const other = publicKey.asymmetricKeyType === "rsa" ? rsa : ec(publicKey.asymmetricKeyDetails!.namedCurve!);
        return { ca, signed: signedBy(privateKey), forged: signedBy(other.privateKey) };
    });
    const results = await page.evaluate(async cases => {
        const verify = async (xml: string, ca: string) => {
            const result = await web.verifyXml(xml, { key: { trustedCertificates: [ca] } });
            return result.valid || result.error.message;
        };
        return Promise.all(cases.map(async ({ ca, signed, forged }) => [await verify(signed, ca), await verify(forged, ca)]));
    }, cases);
    expect(results).toEqual(cases.map(() => [true, "The signing certificate is not trusted"]));
});

// Firefox imports it like any other for RSA, and ignores what it is restricted to
test("rejects a key that is only for RSASSA-PSS", async ({ page, requests: _ }) => {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const spki = onlyForPss(publicKey);
    const ca = createCertificate({ subject: "CA", issuer: "CA", isCa: true, publicKey: spki });
    const own = createCertificate({ subject: "signer", publicKey: spki });
    const issued = (["PSS_SHA512", "PSS_SHA256", "RSA_SHA256"] as const).map(signature => {
        const certificate = createCertificate({ subject: "signer", issuer: "CA", publicKey: rsa.publicKey, issuerKey: privateKey, signature });
        return node.signXml(xml, { privateKey: rsa.privateKey, references, keyInfo: { certificates: [certificate] } });
    });
    // as XML, because signing doesn't accept the certificate for the other algorithms
    const keyInfo = { xml: `<X509Data><X509Certificate>${own.raw.toString("base64")}</X509Certificate></X509Data>` };
    const signed = [SIGNATURE.RSA_SHA256, SIGNATURE.RSA_PSS_SHA256, SIGNATURE.RSA_PSS_SHA512].map(signatureAlgorithm =>
        node.signXml(xml, { privateKey, references, signatureAlgorithm, keyInfo })
    );
    const onlyPss = generateKeyPairSync("rsa-pss", { modulusLength: 2048 }).privateKey.export({ format: "pem", type: "pkcs8" }) as string;
    const outcome = await page.evaluate(
        async ({ issued, signed, ca, own, onlyPss, spki, xml }) => {
            const publicKey = `-----BEGIN PUBLIC KEY-----\n${spki}\n-----END PUBLIC KEY-----`;
            const verify = async (xml: string, key: Web.KeySource) => {
                const result = await web.verifyXml(xml, { key });
                return result.valid || result.error.message;
            };
            return {
                issued: await Promise.all(issued.map(document => verify(document, { trustedCertificates: [ca] }))),
                signed: await Promise.all(signed.map(document => verify(document, { trustedCertificates: [own] }))),
                thrown: await Promise.all([
                    ...signed.flatMap(document => [
                        verify(document, { publicKey }).catch(String),
                        verify(document, { publicKey: own }).catch(String),
                        verify(document, { trustedKeys: [publicKey] }).catch(String)
                    ]),
                    web.signXml(xml, { privateKey: onlyPss }).catch(String)
                ])
            };
        },
        { issued, signed, ca: ca.toString(), own: own.toString(), onlyPss, spki: spki.toString("base64"), xml }
    );
    const unsupported = "Web Crypto can't import this as an RSA or EC key in";
    expect(outcome.issued).toEqual(issued.map(() => "The signing certificate is not trusted"));
    expect(outcome.signed).toEqual(signed.map(() => `X509Certificate has a key that isn't supported: ${unsupported} spki format`));
    const thrown = (name: string, format: string) => `TypeError: ${name} can't be used: ${unsupported} ${format} format`;
    const inKey = ["key.publicKey", "key.publicKey", "key.trustedKeys[0]"].map(name => thrown(name, "spki"));
    expect(outcome.thrown).toEqual([...signed.flatMap(() => inKey), thrown("privateKey", "pkcs8")]);
});

test("only signs with a certificate of the key, also if the browser can't import that", async ({ page, requests: _ }) => {
    const otherRsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
    const [own, other, p256, p521, unknown, ed25519, ownPss, otherPss] = [
        rsa.publicKey,
        otherRsa,
        ...["P-256", "P-521", "secp256k1"].map(namedCurve => generateKeyPairSync("ec", { namedCurve }).publicKey),
        generateKeyPairSync("ed25519").publicKey,
        onlyForPss(rsa.publicKey),
        onlyForPss(otherRsa)
    ].map(publicKey => certificateWith(publicKey).toString());
    const { RSA_SHA256, RSA_PSS_SHA256, RSA_PSS_SHA512 } = SIGNATURE;
    const cases: [chain: string[], isSigned: boolean, signatureAlgorithm?: typeof RSA_SHA256 | typeof RSA_PSS_SHA256 | typeof RSA_PSS_SHA512][] = [
        [[own], true],
        [[p256, other, own], true],
        [[p521, own], true],
        [[unknown, ed25519, own], true],
        [[other], false],
        [[p256, other], false],
        [[other, unknown], false],
        [[ed25519], false],
        [[ownPss], true, RSA_PSS_SHA512],
        [[ownPss], false, RSA_PSS_SHA256],
        [[ownPss], false, RSA_SHA256],
        [[otherPss], false, RSA_PSS_SHA512]
    ];
    const outcome = await page.evaluate(
        ({ xml, privateKey, cases }) =>
            Promise.all(
                cases.map(([certificates, , signatureAlgorithm]) =>
                    web.signXml(xml, { privateKey, signatureAlgorithm, keyInfo: { certificates } }).then(() => "signed", String)
                )
            ),
        { xml, privateKey: pem(rsa).privateKey, cases }
    );
    const refused = "XmlSignatureError: None of keyInfo.certificates belongs to the key that signs. Include the certificate that was issued for it";
    expect(outcome).toEqual(cases.map(([, isSigned]) => (isSigned ? "signed" : refused)));
});

test("writes what identifies a certificate, and finds it by that", async ({ page, requests: _ }) => {
    const extensions = [["551d0e", Uint8Array.of(0x04, 2, 1, 2)]] as const;
    const [own, other] = [rsa.publicKey, ec("P-256").publicKey].map((publicKey, i) =>
        createCertificate({ publicKey, subject: "Ana, Ivo", issuer: "CA", serialNumber: i + 1, extensions: i === 0 ? extensions : [] })
    );
    const sha256 = createHash("sha256").update(own.raw).digest("base64");
    const digest = `<X509Data><d:X509Digest xmlns:d="${node.NAMESPACES.dsig11}" Algorithm="${node.DIGEST.SHA256}">${sha256}</d:X509Digest></X509Data>`;
    const outcome = await page.evaluate(
        async ({ xml, privateKey, own, other, digest }) => {
            const signed = [
                ...(await Promise.all(
                    (["issuerSerial", "subjectKeyId", "subjectName"] as const).map(item =>
                        web.signXml(xml, { privateKey, keyInfo: { certificates: [own], x509Data: [item] } })
                    )
                )),
                await web.signXml(xml, { privateKey, keyInfo: { xml: digest } })
            ];
            const verify = async (document: string, trustedCertificates: string[]) => {
                const result = await web.verifyXml(document, { key: { trustedCertificates } });
                return result.valid || (result.error as Web.XmlSignatureError).code;
            };
            return Promise.all(
                signed.map(async document => [
                    /<X509Data>(.*)<\/X509Data>/.exec(document)![1],
                    await verify(document, [other, own]),
                    await verify(document, [other])
                ])
            );
        },
        { xml, privateKey: pem(rsa).privateKey, own: own.toString(), other: other.toString(), digest }
    );
    expect(outcome).toEqual([
        ["<X509IssuerSerial><X509IssuerName>CN=CA</X509IssuerName><X509SerialNumber>1</X509SerialNumber></X509IssuerSerial>", true, "UNTRUSTED_KEY"],
        ["<X509SKI>AQI=</X509SKI>", true, "UNTRUSTED_KEY"],
        ["<X509SubjectName>CN=Ana\\, Ivo</X509SubjectName>", undefined, undefined],
        [digest.slice(10, -11), true, "UNTRUSTED_KEY"]
    ]);
});

test("exchanges messages with Node.js whose references need the application to say what they are to", async ({ page, requests: _ }) => {
    const message = '<m xmlns="urn:m"><AppHdr><Sgntr></Sgntr></AppHdr><Document>1</Document></m>';
    const at = (localName: string) => ({ localName, namespaceUri: "urn:m" });
    const targets = [
        { uri: "" as const, target: at("AppHdr") },
        { uri: null, target: at("Document") }
    ];
    const { ENVELOPED_SIGNATURE, EXCLUSIVE_C14N } = node.TRANSFORM;
    const options = {
        ...pem(rsa),
        references: [{ ...targets[0], transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N] }, targets[1]],
        location: { element: at("Sgntr"), position: "append" as const }
    };
    const { publicKey, ...signing } = options;
    const outcome = await page.evaluate(
        async ({ message, byNode, signing, publicKey, targets }) => {
            const signed = await web.signXml(message, signing);
            const verify = async (xml: string, references?: typeof targets) => {
                const result = await web.verifyXml(xml, { key: { publicKey }, references });
                return result.valid
                    ? result.references.map(({ uri, path }) => [uri ?? null, path.at(-1)!.localName])
                    : (result.error as Web.XmlSignatureError).code;
            };
            const results = [
                await verify(byNode, targets),
                await verify(signed, targets),
                await verify(signed),
                await verify(signed, targets.slice(1))
            ];
            return { signed, results };
        },
        { message, byNode: node.signXml(message, signing), signing, publicKey, targets }
    );
    const expected = [
        ["", "AppHdr"],
        [null, "Document"]
    ];
    expect(outcome.results).toEqual([expected, expected, "NOT_ALLOWED", "DIGEST_MISMATCH"]);
    expect(node.verifyXml(outcome.signed, { key: { publicKey }, references: targets }).valid).toBe(true);
});

test("a trusted certificate with a key that can't be imported doesn't affect the others", async ({ page, requests: _ }) => {
    const certificate = certificateWith(rsa.publicKey);
    // each of their keys is compared with the KeyValue
    const signed = node.signXml(xml, { privateKey: rsa.privateKey, references, keyInfo: { keyValue: true } });
    const curve = ec("secp256k1");
    const own = certificateWith(curve.publicKey);
    const byOther = node.signXml(xml, { privateKey: curve.privateKey, references, keyInfo: { certificates: [own] } });
    const others = [ec("brainpoolP256r1"), generateKeyPairSync("ed25519"), generateKeyPairSync("rsa-pss", { modulusLength: 2048 })].map(
        ({ publicKey }) => certificateWith(publicKey).toString()
    );
    const results = await page.evaluate(
        async ({ signed, byOther, trustedCertificates }) => {
            const verifier = new web.Verifier({ key: { trustedCertificates } });
            const results = [await verifier.verifyXml(signed), await verifier.verifyXml(byOther)];
            return results.map(result => result.valid || result.error.message);
        },
        { signed, byOther, trustedCertificates: [own.toString(), ...others, certificate.toString()] }
    );
    expect(results).toEqual([true, expect.stringContaining("X509Certificate has a key that isn't supported: Web Crypto can't import ")]);
});

test("names the option of a key that the browser rejects, even if it doesn't say why", async ({ page, requests: _ }) => {
    const { privateKey } = pem(ec("P-256"));
    const error = await page.evaluate(
        ({ xml, privateKey, signatureAlgorithm }) =>
            web.signXml(xml, { privateKey, signatureAlgorithm }).catch((error: Error) => [String(error), (error.cause as Error).name]),
        { xml, privateKey, signatureAlgorithm: SIGNATURE.RSA_SHA256 }
    );
    expect(error).toEqual([expect.stringMatching(/^TypeError: privateKey can't be used: \w/), "DataError"]);
});
