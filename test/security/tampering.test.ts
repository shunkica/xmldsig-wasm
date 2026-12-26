// Changing what is signed, or what SignedInfo says about it.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { CANONICALIZATION, signXml, verifyXml } from "../../src/index.ts";
import type { SignOptions } from "../../src/index.ts";
import { assertInvalid, soap, withReference, xades } from "../support/documents.ts";
import { enveloped, ENVELOPED_SIGNATURE, outcome, replace, trusted, verify } from "../support/helpers.ts";

const exclusive = (...prefixes: string[]) => withReference({ id: "a" }, ...prefixes);

describe("signed content", () => {
    test("detects any change to what is signed", () => {
        assertInvalid(replace(soap, "Pošiljka", "Posiljka"), /reference "#id-1" was changed/);
        assertInvalid(replace(soap, "2026-01-01", "2026-01-02"), /reference "#TS-1" was changed/);
        assertInvalid(replace(xades, "1-1-1", "1-1-2"), /was changed/);
        assertInvalid(replace(xades, "<cbc:ID ", '<cbc:ID x="" '), /was changed/);
        assertInvalid(replace(xades, /SigningCertificateV2>/g, "SigningCertificateV3>"), /reference "#SP_1" was changed/);
    });

    test("allows changes that canonicalization evens out", () => {
        const rewritten = replace(replace(soap, 'xmlns:m="urn:m"', "\n xmlns:m = 'urn:m' "), "š", "&#x161;");
        assert.deepEqual(outcome(verifyXml(rewritten, trusted)), ["Envelope/Body", "Envelope/Header/Security/Timestamp"]);
        assert.ok(verifyXml(replace(soap, "zaprimljena", "zaprim<!-- -->ljena"), trusted).valid);
    });

    test("notices changes that only canonicalization can tell", () => {
        const inclusive: Partial<SignOptions> = { references: [{ target: { id: "a" }, transforms: [CANONICALIZATION.C14N] }] };
        const TYPED = '<r xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:q="urn:q"><a Id="a" xsi:type="q:T"/></r>';
        for (const [xml, options, search, replacement, isSigned = true] of [
            ['<r><a Id="a">a@b.example.org</a></r>', exclusive(), "a@b", "a@b<?pi?>"],
            ['<r><a Id="a" xmlnsRole="user"/></r>', exclusive(), "user", "admin"],
            ['<r><a Id="a" xmlnsRole="user"/></r>', exclusive(), ' xmlnsRole="user"', ""],
            ['<r xmlns:foo="urn:f" xmlns:bar="urn:b"><a Id="a"/></r>', exclusive("bar"), 'xmlns:bar="urn:b"', 'foo:bar="urn:b" xmlns:bar="urn:c"'],
            ['<r><a Id="a" xmlns="urn:t&quot; b=&quot;c"/></r>', exclusive(), "&quot; b=&quot;", '" b="'],
            ['<r><p:a Id="a" xmlns:p="urn:t&quot; b=&quot;c"/></r>', exclusive(), "&quot; b=&quot;", '" b="'],
            ['<r><a Id="a">1\n2</a></r>', exclusive(), "\n", "&#13;\n"],
            ['<r><a Id="a">1\n2</a></r>', exclusive(), "\n", "\r\n", false],
            ['<r><a Id="a">1</a></r>', exclusive(), "1", "<![CDATA[1]]>", false],
            // what an ancestor declares
            ['<r xml:lang="en"><a Id="a"/></r>', inclusive, '"en"', '"de"'],
            ['<r xmlns:q="urn:a"><a Id="a"/></r>', inclusive, "urn:a", "urn:b"],
            ['<r xmlns="urn:a"><a Id="a"/></r>', exclusive(), "urn:a", "urn:b"],
            ['<r xmlns="urn:a"><p:a Id="a" xmlns:p="urn:p"/></r>', exclusive("#default"), "urn:a", "urn:b"],
            // exclusive canonicalization leaves out what isn't used in the names of elements and attributes
            ['<r xmlns="urn:a"><p:a Id="a" xmlns:p="urn:p"/></r>', exclusive(), "urn:a", "urn:b", false],
            ['<r xml:lang="en"><a Id="a"/></r>', exclusive(), '"en"', '"de"', false],
            [TYPED, exclusive(), "urn:q", "urn:x", false],
            [TYPED, exclusive("q"), "urn:q", "urn:x"]
        ] as [string, Partial<SignOptions>, string, string, boolean?][]) {
            const signed = signXml(xml, { ...enveloped, ...options });
            assert.deepEqual(verify(signed, trusted.key), ["r/a"], xml);
            const result = verify(replace(signed, search, replacement), trusted.key);
            if (isSigned) {
                assert.match(result as string, /reference "#a" was changed/, `${xml}: ${replacement}`);
            } else {
                assert.deepEqual(result, ["r/a"], `${xml}: ${replacement}`);
            }
        }
    });
});

describe("SignedInfo and SignatureValue", () => {
    test("detects a changed character in a digest or in the signature value", () => {
        const digests = [...soap.matchAll(/<ds:DigestValue>(.*?)</g)].map(match => match[1]);
        const value = /<ds:SignatureValue>(.*?)</.exec(soap)![1];
        for (const base64 of [...digests, value]) {
            for (let i = 0; i < base64.length - 4; i += 7) {
                const changed = base64.slice(0, i) + (base64[i] === "A" ? "B" : "A") + base64.slice(i + 1);
                assertInvalid(replace(soap, base64, changed), /signature value doesn't match/);
            }
        }
    });

    test("detects a change of what is referenced, and how", () => {
        const signed = signXml('<r xmlns:q="urn:q"><a Id="a"/></r>', { ...enveloped, ...exclusive("q") });
        for (const [search, replacement] of [
            ['PrefixList="q"', 'PrefixList=""'],
            ['URI="#a"', 'URI=""'],
            ["<Transforms>", `<Transforms><Transform Algorithm="${ENVELOPED_SIGNATURE}"/>`]
        ]) {
            assert.match(verify(replace(signed, search, replacement), trusted.key) as string, /signature value doesn't match/);
        }
    });
});
