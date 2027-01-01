// Moving, copying and hiding what is signed, or the signature.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { listSignatures, NAMESPACES, signXml, TRANSFORM, verifyXml, verifyXmlStream } from "../../src/index.ts";
import type { ReferenceOptions, VerifyOptions } from "../../src/index.ts";
import { assertInvalid, samlResponse, signatureIn, signedContent, signTarget, soap } from "../support/documents.ts";
import { outcomes } from "../support/everywhere.ts";
import {
    enveloped,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    namesOf,
    outcome,
    replace,
    signerCertificate,
    signerPem,
    streamOf,
    trusted,
    verify
} from "../support/helpers.ts";

const DS = NAMESPACES.ds;

describe("signed elements that are moved", () => {
    test("rejects a second element with the signed ID, and shows where the signed one was moved", () => {
        const body = /<soapenv:Body .*<\/soapenv:Body>/.exec(soap)![0];
        const evil = body.replace("zaprimljena", "odbijena");
        assertInvalid(replace(soap, body, body + evil), /more than one element with the signed ID "id-1"/);
        assertInvalid(replace(soap, body, body + evil.replace("wsu:Id", "Id")), /more than one element with the signed ID/);
        // what isn't an ID doesn't make another body the signed one
        for (const name of ["ID", "soapenv:Id"]) {
            assert.match(signedContent(replace(soap, body, evil.replace("wsu:Id", name) + body)), /zaprimljena/);
        }
        // the signed body moved away
        const moved = replace(soap, body, evil.replace("id-1", "id-2")).replace("</soapenv:Header>", `<wrapper>${body}</wrapper></soapenv:Header>`);
        assert.deepEqual(outcome(verifyXml(moved, trusted)), ["Envelope/Header/wrapper/Body", "Envelope/Header/Security/Timestamp"]);
    });

    test("shows a wrapped SAML assertion for what it is", () => {
        const key = { trustedCertificates: [signerCertificate] };
        const assertion = /<saml:Assertion.*<\/saml:Assertion>/.exec(samlResponse)![0];
        const forged = '<saml:Assertion ID="_forged"><saml:Issuer>idp</saml:Issuer><saml:Subject>admin</saml:Subject></saml:Assertion>';
        const wrapped = replace(samlResponse, assertion, `${forged}<samlp:Extensions>${assertion}</samlp:Extensions>`);
        const [response, original] = listSignatures(wrapped).map(({ index }) =>
            verifyXml(wrapped, { key, signature: { index }, idAttributes: ["ID"] })
        );
        assert.match(String(outcome(response)), /reference "#_response" was changed/);
        assert.ok(original.valid);
        assert.equal(namesOf(original.references[0].path), "Response/Extensions/Assertion");
        assert.match(original.references[0].getSignedContent().toString(), /<saml:Subject>user</);

        const sameId = replace(samlResponse, assertion, forged.replace("_forged", "_assertion") + assertion);
        assert.match(verify(sameId, key, { signature: { index: 1 }, idAttributes: ["ID"] }) as string, /more than one element with the signed ID/);
    });

    test("finds a signed element that is hidden in an Object of the signature", () => {
        const signed = signTarget('<r><a Id="a"><n>1</n></a></r>', { id: "a" }, [EXCLUSIVE_C14N]);
        const hidden = (xml: string) => replace(xml, "</Signature>", '<Object><a xmlns="" Id="a"><n>1</n></a></Object></Signature>');
        assert.match(verify(hidden(replace(signed, "<n>1", "<n>2")), trusted.key) as string, /more than one element with the signed ID/);
        const moved = hidden(replace(signed, '<a Id="a"><n>1</n></a>', '<a Id="b"><n>2</n></a>'));
        assert.deepEqual(verify(moved, trusted.key), ["r/Signature/Object/a"]);
    });

    test("rejects a signed element that was moved into its own signature", async () => {
        const forged = '<a Id="b"><n>2</n></a>';
        const xpath = (algorithm: string, expression: string) => ({ algorithm, xpath: expression, namespaces: { ds: DS } });
        for (const transform of [
            ENVELOPED_SIGNATURE,
            xpath(
                TRANSFORM.XPATH,
                "count(ancestor-or-self::ds:Signature | here()/ancestor::ds:Signature[1]) > count(ancestor-or-self::ds:Signature)"
            ),
            xpath(TRANSFORM.XPATH_FILTER, "here()/ancestor::ds:Signature[1]")
        ]) {
            const signed = signXml('<r><a Id="a"><n>1</n></a></r>', {
                ...enveloped,
                references: [{ target: { id: "a" }, transforms: [transform, EXCLUSIVE_C14N] } as ReferenceOptions],
                location: { element: { id: "a" }, position: "append" }
            });
            assert.deepEqual(verify(signed, trusted.key), ["r/a"]);
            const signature = signatureIn(signed);
            const genuine = signed.slice(3, -4).replace(signature, "");
            // without the default namespace of the signature, so that only its place is wrong
            const inside = replace(genuine, "<a ", '<a xmlns="" ');
            const hiddenIn = (object: string) =>
                `<r>${replace(forged, "</a>", replace(signature, "</Signature>", `<Object>${object}</Object></Signature>`))}</a></r>`;
            const leavesNothing = 'A transform leaves out all of what the reference "#a" is to';
            for (const [moved, expected] of [
                [`<r>${forged}<x>${genuine}</x>${signature}</r>`, ["r/x/a"]],
                [hiddenIn(inside), leavesNothing],
                [hiddenIn(`<x>${inside}</x>`), leavesNothing]
            ] as const) {
                assert.deepEqual(await outcomes(moved, { trustedCertificates: [signerPem] }), Array(3).fill(expected));
            }
        }
    });
});

describe("signatures that are moved or copied", () => {
    const signed = signXml('<r Id="x"><n>1</n></r>', enveloped);
    const signature = signatureIn(signed);
    const changed = /reference "#x" was changed/;

    test("notices a signature that is moved into what it signs", () => {
        const detached = signTarget('<r><a Id="a"><n>1</n></a></r>', { id: "a" }, [EXCLUSIVE_C14N]);
        assert.match(verify(`<r><a Id="a"><n>1</n>${signatureIn(detached)}</a></r>`, trusted.key) as string, /reference "#a" was changed/);
    });

    test("only leaves out the signature itself, and no copy of it", () => {
        const copied = replace(signed, signature, signature + signature);
        for (const index of [0, 1]) {
            assert.match(verify(copied, trusted.key, { signature: { index } }) as string, changed);
        }
        const inside = replace(signed, "<n>1", `<n>${signature}1`);
        assert.match(verify(inside, trusted.key, { signature: { index: 0 } }) as string, changed);
    });

    test("ignores a SignatureValue in an Object", () => {
        const xml = replace(signed, "</Signature>", "<Object><SignatureValue>AAAA</SignatureValue></Object></Signature>");
        assert.deepEqual(verify(xml, trusted.key), ["r"]);
    });
});

describe("content after the signature", () => {
    test("notices what comes after the signature", async () => {
        const first = { ...enveloped, location: { element: "root", position: "prepend" } } as const;
        const signed = signXml('<r Id="1"><a/></r>', first);
        const signature = signatureIn(signed);
        const signedWithId = signXml('<r Id="1"><a/></r>', { ...first, id: "s" });
        const copied = replace(signed, "<a/>", `<a/>${signature}`);
        for (const [xml, options, expected] of [
            [signed, {}, ["r"]],
            [replace(signed, "<a/>", "text<a/>"), {}, /was changed/],
            [replace(signed, "<a/>", "<?pi?><a/>"), {}, /was changed/],
            [copied, {}, /more than one signature/],
            [copied, { signature: { index: 0 } }, /was changed/],
            [signedWithId, { signature: { id: "s" } }, ["r"]],
            [replace(signedWithId, "<a/>", `<a/>${signature}`), { signature: { id: "s" } }, /was changed/],
            [replace(signedWithId, "<a/>", `<a/><Signature xmlns="${DS}" Id="s"/>`), { signature: { id: "s" } }, /more than one signature/],
            [replace(signed, "<a/>", '<a Id="1"/>'), {}, /more than one element with the signed ID "1"/],
            [replace(signed, "</r>", "</s>"), {}, /tag mismatch/],
            [replace(signed, "</r>", ""), {}, /Premature end/],
            [`${signed}<r/>`, {}, /Extra content/],
            [`${signed}\n<!-- a -->`, {}, ["r"]]
        ] as [string, Partial<VerifyOptions>, string[] | RegExp][]) {
            const all = { ...trusted, ...options };
            for (const result of [verifyXml(xml, all), verifyXml(Buffer.from(xml), all), await verifyXmlStream(streamOf(xml, 100), all)]) {
                if (expected instanceof RegExp) {
                    assert.match(String(outcome(result)), expected, xml);
                } else {
                    assert.deepEqual(outcome(result), expected, xml);
                }
            }
        }
    });
});
