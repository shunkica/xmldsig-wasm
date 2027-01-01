// Exchanges signatures with xmlsec1 1.2, in both directions. Without it on PATH, these tests are skipped, except in the job of CI that installs
// it. Version 1.3 has other options, messages and algorithms. The README says what to avoid under "If other software verifies the signature".
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createPublicKey } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { DIGEST, listSignatures, SIGNATURE, signXml, TRANSFORM, verifyXml, verifyXmlStream } from "../../src/index.ts";
import type { XmlSignatureError } from "../../src/index.ts";
import {
    caCertificate,
    elementNames,
    EXCLUSIVE_C14N,
    pemOf,
    secret,
    signerCertificate,
    signerKey,
    streamOf,
    idAttributes
} from "../support/helpers.ts";
import { otherCertificate } from "../support/key-info.ts";
import { canonicalizations, commonSignings, keyNames, keys, randomSignings, sign, toA, withDtd } from "./exchange.ts";
import type { KeyName, Signing } from "./exchange.ts";

const { C14N, C14N_11 } = TRANSFORM;

const { stdout: version } = spawnSync("xmlsec1", ["--version"], { encoding: "utf8" });
const isInstalled = version?.startsWith("xmlsec1 1.2.");

const options = { skip: isInstalled || process.env.REQUIRE_XMLSEC1 ? false : "needs xmlsec1 1.2" };

/** Runs one process for all documents. It stops at the first one that it rejects. */
function runXmlsec(command: "--sign" | "--verify", documents: string[], keyName: KeyName, { withKey = true, idAttribute = "Id" } = {}) {
    const directory = mkdtempSync(join(tmpdir(), "xmldsig-wasm-"));
    try {
        const files = documents.map((_, i) => `${i}.xml`);
        documents.forEach((xml, i) => writeFileSync(join(directory, files[i]), xml));
        writeFileSync(join(directory, "key"), keyName === "hmac" ? secret : keys[keyName].export({ format: "pem", type: "pkcs8" }));
        const key = withKey ? [keyName === "hmac" ? "--hmackey" : "--privkey-pem", "key"] : [];
        const ids = [...new Set(documents.flatMap(elementNames))].flatMap(element => [`--id-attr:${idAttribute}`, element]);
        const result = spawnSync("xmlsec1", [command, ...key, ...ids, ...files], { cwd: directory, encoding: "utf8", maxBuffer: 2 ** 30 });
        if (result.error) {
            throw result.error;
        }
        return result;
    } finally {
        rmSync(directory, { recursive: true });
    }
}

/** What xmlsec1 accepts, but not everyone else. */
const accepted: [name: string, signing: Signing][] = [
    ["SHA-1", { options: { ...toA([EXCLUSIVE_C14N], { digestAlgorithm: DIGEST.SHA1 }), signatureAlgorithm: SIGNATURE.RSA_SHA1 } }],
    ["HMAC with SHA-1", { options: { ...toA([EXCLUSIVE_C14N]), signatureAlgorithm: SIGNATURE.HMAC_SHA1 }, key: "hmac" }],
    ["100 references", { options: { references: Array(100).fill(toA([C14N]).references![0]) } }],
    ["names of the fifth edition of XML", { options: toA([C14N]), xml: '<r><a Id="a" \u{10000}="" \uffef=""><b\u{10000}/></a></r>' }],
    ["xml:base, C14N 1.1", { options: toA([C14N_11]), xml: '<r xml:base="http://h/a/b"><r xml:base="../c/"><a Id="a" xml:base="d"/></r></r>' }],
    ["an entity in an attribute", { options: { ...toA([C14N]), allowDtd: true }, xml: '<!DOCTYPE r [<!ENTITY e "x">]><r><a Id="a" b="&e;"/></r>' }]
];

const isPss = (name: string) => name.includes("rsa-MGF1");

/** What this library and xmlsec1 both sign and accept, for each key. */
function supported(): [key: KeyName, signings: [name: string, signing: Signing][]][] {
    const all = [...commonSignings(), ...randomSignings(true), ...accepted].filter(([name]) => !isPss(name));
    return keyNames.map(keyName => [keyName, all.filter(([, { key = "rsa" }]) => key === keyName)]);
}

const wrongDigest = /data and digest do not match/;

/** What the README says to avoid, except for RSA-PSS, and what xmlsec1 prints. */
const rejected: [name: string, signing: Signing, reason: RegExp][] = [
    ["xml:base with .., C14N 1.1", { options: toA([C14N_11]), xml: '<r xml:base="a"><a Id="a" xml:base=".."/></r>' }, wrongDigest],
    ["an empty xml:base, C14N 1.1", { options: toA([C14N_11]), xml: '<r><a Id="a" xml:base=""/></r>' }, wrongDigest],
    ["& in a namespace URI", { options: toA([EXCLUSIVE_C14N]), xml: '<r><a Id="a" xmlns="urn:a?b&amp;c"/></r>' }, wrongDigest],
    ["š in a namespace URI", { options: toA([EXCLUSIVE_C14N]), xml: '<r xmlns="urn:š"><a Id="a"/></r>' }, /'urn:š' is not a valid URI/],
    ["a default attribute", { options: withDtd, xml: '<!DOCTYPE r [<!ATTLIST a b CDATA "c">]><r><a Id="a"/></r>' }, wrongDigest],
    ["an entity in unsigned text", { options: withDtd, xml: '<!DOCTYPE r [<!ENTITY e "x">]><r><a Id="a"/>&e;</r>' }, /XML_ENTITY_REF_NODE is invalid/]
];

/** What is signed here, as a template for xmlsec1: without the values. */
const templateOf = (signing: Signing) =>
    sign(signing)
        .replace(/<(\w+:)?SignedInfo>.*?SignedInfo>/s, signedInfo => signedInfo.replace(/(DigestValue>)[^<]+/g, "$1"))
        .replace(/(SignatureValue>)[^<]+/, "$1");

/** What signXml() doesn't make, because not all verifiers accept it: two canonicalizations after enveloped-signature. */
const twoCanonicalizations = (first: (typeof canonicalizations)[number], second: string) =>
    templateOf({ options: { references: [{ target: "document", transforms: [TRANSFORM.ENVELOPED_SIGNATURE, first] }] } }).replace(
        "</Transforms>",
        `<Transform Algorithm="${second}"/>$&`
    );

describe("xmlsec1", () => {
    test("xmlsec1 accepts what this library signs, except for what the README says to avoid", options, () => {
        for (const [key, signings] of supported()) {
            const signed = signings.map(([, signing]) => sign(signing));
            const { status, stdout, stderr } = runXmlsec("--verify", signed, key);
            const [, failed] = /failed to verify file "(\d+)\.xml"/.exec(stderr) ?? [];
            assert.equal(status, 0, `${signings[Number(failed)]?.[0]}: ${stderr.slice(-5000)}`);
            assert.equal(`${stdout}${stderr}`.match(/^SignedInfo References/gm)?.length, signed.length);
        }
        const isRejected = (name: string, signing: Signing, reason: RegExp, more = {}) => {
            const { status, stderr } = runXmlsec("--verify", [sign(signing)], signing.key ?? "rsa", more);
            assert.match(stderr, reason, `${name}. If xmlsec1 has changed, update the README`);
            assert.notEqual(status, 0);
        };
        for (const [name, signing, reason] of rejected) {
            isRejected(name, signing, reason);
        }
        for (const [name, signing] of [...commonSignings()].filter(([name]) => isPss(name))) {
            isRejected(name, signing, /href=.*rsa-MGF1/);
        }
        isRejected("an ID in an attribute that it wasn't told", { options: toA([]) }, /xpointer\(id\('a'\)\)/, { idAttribute: "other" });
        const withKeyValue: Signing = { options: { ...toA([]), keyInfo: { keyValue: true } }, key: "P-256" };
        isRejected("the KeyValue of an EC key", withKeyValue, /key is not found/, { withKey: false });
    });

    test("finds a certificate by what the other one says about it", options, async () => {
        const key = { trustedCertificates: [otherCertificate.toString(), signerCertificate.toString()] };
        const directory = mkdtempSync(join(tmpdir(), "xmldsig-wasm-"));
        const run = (...args: string[]) => spawnSync("xmlsec1", args, { cwd: directory, encoding: "utf8" });
        try {
            writeFileSync(join(directory, "key"), signerKey);
            writeFileSync(join(directory, "signer"), signerCertificate.toString());
            writeFileSync(join(directory, "ca"), caCertificate.toString());
            writeFileSync(join(directory, "other"), otherCertificate.toString());
            for (const [item, name] of [
                ["issuerSerial", "X509IssuerSerial"],
                ["subjectKeyId", "X509SKI"],
                ["subjectName", "X509SubjectName"]
            ] as const) {
                const keyInfo = { certificates: [signerCertificate], x509Data: [item] };
                const signed = signXml("<r/>", { privateKey: signerKey, keyInfo });
                writeFileSync(join(directory, "signed"), signed);
                const verify = (certificate: string) => run("--verify", "--trusted-pem", "ca", "--untrusted-pem", certificate, "signed").status;
                assert.deepEqual([verify("signer"), verify("other")], [0, 1], name);

                const template = signed
                    .replace(/<X509Data>.*<\/X509Data>/, `<X509Data><${name}/></X509Data>`)
                    .replace(/(SignatureValue>)[^<]+/, "$1");
                writeFileSync(join(directory, "template"), template);
                const { status, stdout } = run("--sign", "--privkey-pem", "key,signer", "template");
                assert.equal(status, 0, name);
                const written = (xml: string) => listSignatures(xml)[0].keyInfo;
                assert.deepEqual(written(stdout), written(signed), name);
                // a name can be written in too many ways to look for it
                const expected = item !== "subjectName";
                assert.equal(verifyXml(stdout, { key }).valid, expected, name);
                assert.equal((await web.verifyXml(stdout, { key })).valid, expected, name);
            }
        } finally {
            rmSync(directory, { recursive: true });
        }
    });

    test("accepts what xmlsec1 signs, in Node.js, with streams and with the browser entry", options, async () => {
        const verifyAll = async (name: string, xml: string, key: KeyName, expected: boolean | string = true) => {
            const accepts = { allowSha1: true, allowXPath: true, allowDtd: true, idAttributes };
            const publicKey = key === "hmac" ? undefined : createPublicKey(keys[key]);
            const nodeKey = publicKey ? { publicKey } : { secret };
            const webKey = publicKey ? { publicKey: pemOf(publicKey) } : { secret };
            const results = [
                verifyXml(xml, { ...accepts, key: nodeKey }),
                await verifyXmlStream(streamOf(xml, 1000), { ...accepts, key: nodeKey }),
                await web.verifyXml(xml, { ...accepts, key: webKey })
            ];
            for (const result of results) {
                assert.equal(result.valid || (result.error as XmlSignatureError).code, expected, `${name}: ${result.valid || result.error.message}`);
            }
        };
        for (const [key, signings] of supported()) {
            const templates = signings.map(([name, signing]) => [name, templateOf(signing)]);
            if (key === "rsa") {
                templates.push(
                    ...canonicalizations.flatMap(first =>
                        canonicalizations.map(second => [`${first}, ${second}`, twoCanonicalizations(first, second)])
                    )
                );
            }
            const { status, stdout, stderr } = runXmlsec(
                "--sign",
                templates.map(([, xml]) => xml),
                key
            );
            assert.equal(status, 0, stderr.slice(-5000));
            const documents = stdout.split(/(?=<\?xml )/);
            assert.equal(documents.length, templates.length);
            for (const [i, xml] of documents.entries()) {
                await verifyAll(templates[i][0], xml, key);
            }
        }
        for (const [name, signing] of rejected.filter(([, , reason]) => reason === wrongDigest)) {
            await verifyAll(name, runXmlsec("--sign", [templateOf(signing)], "rsa").stdout, "rsa", "DIGEST_MISMATCH");
        }
    });
});
