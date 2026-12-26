// Bugs that were fixed once, here and in other libraries.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { describe, test } from "node:test";
import { CANONICALIZATION, canonicalizeXml, signXml, TRANSFORM, verifyXml } from "../../src/index.ts";
import type { ReferenceOptions } from "../../src/index.ts";
import { assertInvalid, soap } from "../support/documents.ts";
import {
    enveloped,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    replace,
    signerCertificate,
    signerKey,
    signStream,
    streamOf,
    trusted
} from "../support/helpers.ts";
import { ec, problemOf } from "../support/issuing.ts";
import { details, optionsFor, permissive, xpathTransform } from "../support/xpath.ts";

const { XPATH_FILTER } = TRANSFORM;

describe("vulnerabilities of other libraries", () => {
    // CVE-2025-29775
    test("reads the DigestValue that was signed, whatever else is in the element", () => {
        const [, digest] = /<ds:DigestValue>(.*?)</.exec(soap)!;
        const forged = Buffer.alloc(32).toString("base64");
        assert.ok(verifyXml(replace(soap, digest, `<!--${forged}-->${digest}`), trusted).valid);
        assertInvalid(replace(soap, digest, `${digest}<x/>`), /DigestValue has child elements/);
    });

    // CVE-2025-29774
    test("reads the same SignedInfo as was signed", () => {
        const [signedInfo] = /<ds:SignedInfo>.*<\/ds:SignedInfo>/.exec(soap)!;
        assertInvalid(replace(soap, signedInfo, signedInfo + signedInfo), /more than one SignedInfo/);
        assertInvalid(replace(soap, signedInfo, `<ds:Object>${signedInfo}</ds:Object>`), /has no SignedInfo/);
    });
});

describe("libxml2", () => {
    // XML only normalizes line breaks before it parses, so what a character reference in the value of an entity stands for stays
    test("keeps a carriage return that an entity contains", () => {
        const algorithm = CANONICALIZATION.C14N_WITH_COMMENTS;
        const long = "y".repeat(300);
        for (const [value, expected, declarations = ""] of [
            ["1&#13;2", "1&#xD;2"],
            ["&#13;", "&#xD;"],
            ["&#xD;&#xA;", "&#xD;\n"],
            ["\r1\r\n2\n&#13;\r\n", "\n1\n2\n&#xD;\n"],
            [`${long}&#13;&#10;š&#13;${long}`, `${long}&#xD;\nš&#xD;${long}`],
            ["1&f;2", "1&#xD;&#xD;\n2", '<!ENTITY f "&#13;&g;"><!ENTITY g "&#13;&#10;">'],
            ["<b>&#13;&#10;</b>", "<b>&#xD;\n</b>"],
            ["<!--1&#13;&#10;2-->", "<!--1&#xD;\n2-->"],
            ["<?p 1&#13;&#10;2?>", "<?p 1&#xD;\n2?>"],
            ["<![CDATA[1&#13;&#10;2]]>", "1&#xD;\n2"],
            // each white space character of the replacement text is a space here
            ["<b c='1&#13;&#10;2'/>", '<b c="1  2"></b>'],
            ["<b c='1&#38;#13;2'/>", '<b c="1&#xD;2"></b>']
        ]) {
            const xml = `<!DOCTYPE a [<!ENTITY e "${value}">${declarations}]><a>&e;\r\n&e;</a>`;
            const canonical = `<a>${expected}\n${expected}</a>`;
            assert.equal(canonicalizeXml(xml, { algorithm, allowDtd: true }).toString(), canonical, value);
        }
        const signed = signXml('<!DOCTYPE a [<!ENTITY e "1&#13;2">]><a>&e;</a>', {
            privateKey: signerKey,
            references: [{ target: "document", transforms: [ENVELOPED_SIGNATURE] }],
            allowDtd: true
        });
        const options = { key: { publicKey: signerCertificate }, allowDtd: true };
        assert.ok(verifyXml(signed, options).valid);
        assertInvalid(replace(signed, "&#13;", "&#10;"), /was changed/, options);
    });
});

describe("V8", () => {
    // Without AVX, the baseline compiler of V8 12.4 (Node.js 22) overwrote the table of the characters to escape, see wasm/c14n.c
    test("escapes long text and attribute values, also on processors without AVX", () => {
        const plain = Array.from({ length: 0x5f }, (_, i) => String.fromCharCode(0x20 + i)).filter(c => !'"&<>'.includes(c));
        const after = plain.join("");
        // at each position of the 64 bytes that are examined at a time
        const starts = Array.from({ length: 64 }, (_, i) => after.slice(0, i));
        let xml = "";
        let canonical = "";
        for (const [c, entity] of Object.entries({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })) {
            xml += starts.map(start => `<b><![CDATA[${start}${c}${after}]]></b>`).join("");
            canonical += starts.map(start => `<b>${start}${entity}${after}</b>`).join("");
        }
        for (const [c, entity] of Object.entries({ "&": "&amp;", "<": "&lt;", '"': "&quot;", "\t": "&#x9;", "\n": "&#xA;", "\r": "&#xD;" })) {
            xml += starts.map(start => `<b c="${start}&#${c.charCodeAt(0)};${after}"/>`).join("");
            canonical += starts.map(start => `<b c="${start}${entity}${after}"></b>`).join("");
        }
        const script = `
            import { readFileSync } from "node:fs";
            import { canonicalizeXml } from ${JSON.stringify(new URL("../../src/index.ts", import.meta.url).href)};
            process.stdout.write(canonicalizeXml(readFileSync(0), { algorithm: "${CANONICALIZATION.C14N}" }));`;
        for (const flags of [[], ["--no-enable-avx"], ["--no-enable-avx", "--no-liftoff"]]) {
            const args = ["--no-warnings", ...flags, "--input-type=module", "--eval", script];
            const output = execFileSync(process.execPath, args, { input: `<a>${xml}</a>`, encoding: "utf8" });
            assert.ok(output === `<a>${canonical}</a>`, `wrong canonical form with the flags [${flags.join(" ")}]`);
        }
    });
});

describe("this library", () => {
    test("doesn't make the next private key fail if a trusted key is of another type", () => {
        // in PEM, so that it is read each time
        const options = enveloped;
        const signed = signXml("<r/>", options);
        for (const { publicKey } of [generateKeyPairSync("rsa-pss", { modulusLength: 2048 }), ec, generateKeyPairSync("ed25519")]) {
            const type = publicKey.asymmetricKeyType;
            assert.match(problemOf(signed, { key: { trustedKeys: [publicKey] } }), /^UNTRUSTED_KEY/, type);
            assert.doesNotThrow(() => signXml("<r/>", options), type);
        }
    });

    test("lists more than 1000 elements that are left out", async () => {
        const transforms = [xpathTransform("not(ancestor-or-self::a)"), ENVELOPED_SIGNATURE];
        const signed = signXml(`<r>${"<a/>".repeat(1000)}</r>`, optionsFor(transforms));
        assert.equal(details(signed, permissive).omitted.length, 1000);
        assert.equal(details(signed.replace("<a/>", "<a/><a/>"), permissive).omitted.length, 1001);

        const several = [
            xpathTransform("not(ancestor-or-self::a)"),
            xpathTransform("//b", XPATH_FILTER),
            xpathTransform("not(ancestor-or-self::ds:Signature)"),
            EXCLUSIVE_C14N
        ];
        // of each reference, and without what is inside of an element that is left out
        const half = "<a><a/><b/></a><b/>".repeat(250);
        for (const [target, contents] of [
            ["document", [half + half]],
            ["root", [half, half]],
            [{ id: "s0" }, [half + half, half]]
        ] as [ReferenceOptions["target"], string[]][]) {
            const xml = `<r Id="r">${contents.map((content, i) => `<s Id="s${i}">${content}</s>`).join("")}</r>`;
            const references = [
                { target, transforms: several },
                { target: { id: "s0" }, transforms: several }
            ];
            const options = optionsFor([], { references });
            const accepted = signXml(xml, options);
            assert.equal(details(accepted, permissive).omitted.length, 1000);
            assert.equal(await signStream(streamOf(xml), options), accepted);
        }
    });
});
