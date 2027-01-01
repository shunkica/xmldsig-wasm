// Exchanges signatures with the JDK, in both directions. Without a JDK in JAVA_HOME or on PATH, these tests are skipped, except in CI. The
// README says what to avoid under "If other software verifies the signature".
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createPublicKey } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import * as web from "../../src/browser.ts";
import { DIGEST, SIGNATURE, signXml, TRANSFORM, verifyXml } from "../../src/index.ts";
import type { PublicJwk, VerifyResult, XmlSignatureError } from "../../src/index.ts";
import { iso20022 } from "../support/documents.ts";
import { EXCLUSIVE_C14N, idAttributes, namesOf, pemOf, privateKey, referencesOf, replace, secret } from "../support/helpers.ts";
import { canonicalizations, commonSignings, randomDocument, randomFrom, randomSignings, sign, toA, withDtd } from "./exchange.ts";
import type { Signing } from "./exchange.ts";

const { C14N, C14N_11 } = TRANSFORM;

const programOf = (name: string) => (process.env.JAVA_HOME ? join(process.env.JAVA_HOME, "bin", name) : name);

// a JRE has no compiler. Java 8 calls itself 1.8, and writes that to stderr.
const { stdout, stderr } = spawnSync(programOf("javac"), ["-version"], { encoding: "utf8" });
const version = Number(/^javac (?:1\.)?(\d+)/m.exec(`${stdout}\n${stderr}`)?.[1]);

const options = { skip: version >= 8 || process.env.CI ? false : "needs a JDK of version 8 or later" };

/** Runs all jobs in one process, which takes about a second to start. @returns the result of each, see Interop.java */
function runJava(jobs: string[][]): string[][] {
    const source = fileURLToPath(new URL("Interop.java", import.meta.url));
    const input = jobs.map(job => `${job.join("\t")}\n`).join("");
    const classes = mkdtempSync(join(tmpdir(), "xmldsig-wasm-"));
    try {
        // Java 8 can't run the source file itself
        execFileSync(programOf("javac"), ["-d", classes, source], { stdio: "pipe" });
        const lines = execFileSync(programOf("java"), ["-cp", classes, "Interop"], { input, encoding: "utf8", maxBuffer: 2 ** 30 })
            .trimEnd()
            .split("\n");
        assert.equal(lines.length, jobs.length);
        return lines.map(line => line.split("\t"));
    } finally {
        rmSync(classes, { recursive: true });
    }
}

const base64 = (text: string) => Buffer.from(text).toString("base64");

const nested = '<r xml:lang="en"><m xml:lang="hr"><a Id="a">1</a></m></r>';

/** Values of an entity that Java misreads. It reads "a&#13;b" as it should, but not with 64 characters before the &#13;. */
const misread = ["🚀", "&#13;x", "\n&#13;", "&amp;&#13;", `${"x".repeat(64)}&#13;`];

/** What the README says to avoid: what the JDK has to say about it, also without its secure validation if that differs. */
const rejected = new Map<string, Signing & { secure: RegExp; basic?: RegExp }>([
    ["nested xml:lang, C14N", { options: toA([C14N]), xml: nested, secure: /^wrong digest/ }],
    ["nested xml:lang, C14N 1.1", { options: toA([C14N_11]), xml: nested, secure: /^wrong digest/ }],
    [
        "nested xml:lang around SignedInfo",
        {
            options: {
                ...toA([EXCLUSIVE_C14N]),
                signedInfo: { canonicalizationAlgorithm: C14N },
                location: { element: { localName: "m", namespaceUri: null }, position: "append" }
            },
            xml: nested,
            secure: /^wrong signature value/
        }
    ],
    [
        "a name of the fifth edition of XML",
        { options: toA([EXCLUSIVE_C14N]), xml: '<r><a Id="a"><b\u{10000}/></a></r>', secure: /SAXParseException/ }
    ],
    ...misread.map(value => {
        const xml = `<!DOCTYPE r [<!ENTITY e "${value}">]><r><a Id="a">&e;</a></r>`;
        return [`the entity ${JSON.stringify(value)}`, { options: withDtd, xml, secure: /^wrong digest/ }] as const;
    }),
    ["31 references", { options: { references: Array(31).fill(toA([C14N]).references![0]) }, secure: /maxi\w+ of 30 references/, basic: /^valid$/ }],
    ["6 transforms", { options: toA(Array(6).fill(EXCLUSIVE_C14N)), secure: /maximum of 5 transforms/, basic: /^valid$/ }],
    [
        "SHA-1",
        {
            options: toA([C14N], { digestAlgorithm: DIGEST.SHA1 }),
            secure: version < 17 ? /^valid$/ : /forbidden to use algorithm .*#sha1/,
            basic: /^valid$/
        }
    ]
]);

describe("the JDK", () => {
    test("the JDK accepts what this library signs, except for what the README says to avoid", options, () => {
        const signings = new Map<string, Signing>([...commonSignings(), ...randomSignings(), ...rejected]);
        const entities = '<!DOCTYPE r [<!ENTITY e "a&#13;b"><!ENTITY rocket "&#x1F680;">]><r><a Id="a" b="&rocket;">&e;&rocket;</a></r>';
        signings.set("entities", { options: withDtd, xml: entities });
        const signed = [...signings.values()].map(({ options, xml, key }) =>
            sign({ options: key === "hmac" ? options : { ...options, keyInfo: { ...options.keyInfo, keyValue: true } }, xml, key })
        );
        const results = runJava(signed.map(xml => ["verify", base64(xml)]));
        [...signings.keys()].forEach((name, i) => {
            const { secure, basic = secure }: { secure: RegExp; basic?: RegExp } = rejected.get(name) ?? { secure: /^valid$/ };
            // only one if it can't be parsed
            const [secureResult, basicResult = secureResult] = results[i];
            assert.match(secureResult, secure, `${name}: ${results[i]}. If the JDK has changed, update the README`);
            assert.match(basicResult, basic, `${name}, without secure validation: ${results[i]}`);
        });
    });

    test("exchanges ISO 20022 messages, where the application knows what the references are to", options, async () => {
        const { messages, references, targets } = iso20022;
        const unsigned = Object.values(messages);
        const signed = unsigned.map(xml =>
            signXml(xml, {
                privateKey,
                references,
                keyInfo: { id: "key", keyValue: true },
                location: { element: { localName: "Sgntr", namespaceUri: iso20022.appHdr.namespaceUri }, position: "append" }
            })
        );
        const changed = signed.map(xml => replace(xml, ">1.00<", ">9.00<"));
        const results = runJava([
            ...[...signed, ...changed].map(xml => ["verify message", base64(xml)]),
            ...unsigned.map(xml => ["sign message", base64(xml)])
        ]);
        assert.deepEqual(results.slice(0, 4), [...signed.map(() => ["valid", "valid"]), ...changed.map(() => ["wrong digest", "wrong digest"])]);
        for (const [status, encoded] of results.slice(4)) {
            assert.equal(status, "signed");
            const xml = Buffer.from(encoded, "base64").toString();
            const findKey = ({ keyValue }: { keyValue?: PublicJwk }) => ({ publicKey: pemOf(createPublicKey({ key: keyValue!, format: "jwk" })) });
            const [root] = /\w+(?= )/.exec(xml.replace(/^<\w:/, "<"))!;
            const expected = [`${root}/AppHdr/Sgntr/Signature/KeyInfo`, `${root}/AppHdr`, `${root}/Document`];
            const pathsOf = (result: VerifyResult<unknown>) => referencesOf(result).map(({ path }) => namesOf(path));
            assert.deepEqual(pathsOf(verifyXml(xml, { key: { findKey }, references: targets })), expected);
            assert.deepEqual(pathsOf((await web.verifyXml(xml, { key: { findKey }, references: targets })) as VerifyResult<unknown>), expected);
        }
    });

    test("accepts what the JDK signs, in Node.js and with the browser entry", options, async () => {
        const random = randomFrom(2);
        const algorithms = [SIGNATURE.RSA_SHA256, SIGNATURE.RSA_PSS_SHA256, SIGNATURE.ECDSA_SHA256, SIGNATURE.HMAC_SHA512];
        const jobs = Array.from({ length: 200 }, () => {
            const { xml, count } = randomDocument(random);
            const canonicalization = random.pick(canonicalizations);
            const prefixes = canonicalization.startsWith(EXCLUSIVE_C14N) ? random.pick(["", ",p,#default"]) : "";
            return {
                xml,
                uri: random.pick(["", `#i${random.below(count)}`]),
                parentId: `i${random.below(count)}`,
                algorithm: random.pick(algorithms) as string,
                transforms: `${TRANSFORM.ENVELOPED_SIGNATURE} ${canonicalization}${prefixes}`,
                isValid: true
            };
        });
        jobs.push({ xml: nested, uri: "#a", parentId: "", algorithm: SIGNATURE.RSA_SHA256, transforms: C14N, isValid: false });
        const results = runJava(
            jobs.map(({ xml, uri, parentId, algorithm, transforms }) => ["sign", base64(xml), uri, parentId, algorithm, transforms])
        );
        for (const [i, { uri, algorithm, isValid }] of jobs.entries()) {
            const [status, encoded] = results[i];
            assert.equal(status, "signed");
            const xml = Buffer.from(encoded, "base64").toString();
            const publicKey = (jwk: PublicJwk | undefined) => createPublicKey({ key: jwk!, format: "jwk" });
            const isHmac = algorithm === SIGNATURE.HMAC_SHA512;
            for (const result of [
                verifyXml(xml, { key: isHmac ? { secret } : { findKey: ({ keyValue }) => ({ publicKey: publicKey(keyValue) }) }, idAttributes }),
                await web.verifyXml(xml, {
                    key: isHmac ? { secret } : { findKey: ({ keyValue }) => ({ publicKey: pemOf(publicKey(keyValue)) }) },
                    idAttributes
                })
            ]) {
                assert.equal(result.valid || (result.error as XmlSignatureError).code, isValid || "DIGEST_MISMATCH", xml);
                assert.ok(!result.valid || result.references![0].uri === uri);
            }
        }
    });
});
