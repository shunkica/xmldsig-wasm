// XAdES: what its baseline levels (ETSI EN 319 132-1) need beyond a signature with SignedProperties.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { canonicalizeXml, NAMESPACES, signXml, verifyXml } from "../../src/index.ts";
import type { SignOptions } from "../../src/index.ts";
import { EXCLUSIVE_C14N, fixture, outcome, replace, trusted, UBL, verify, withoutSignature, xadesOptions } from "../support/helpers.ts";

const XADES = "http://uri.etsi.org/01903/v1.3.2#";
const CII = `<rsm:CrossIndustryInvoice xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100" xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100"><rsm:ExchangedDocument><ram:ID>1-1-1</ram:ID></rsm:ExchangedDocument></rsm:CrossIndustryInvoice>`;

describe("signing", () => {
    test("signs a UBL document with XAdES", () => {
        const signed = signXml(UBL, xadesOptions);
        assert.deepEqual(outcome(verifyXml(signed, trusted)), [
            "Invoice",
            "Invoice/UBLExtensions/SignatureInformation/Signature/Object/QualifyingProperties/SignedProperties"
        ]);
        assert.match(signed, /<sac:SignatureInformation><ds:Signature xmlns:ds="http:\/\/www\.w3\.org\/2000\/09\/xmldsig#" Id="SIG_1">/);
        const [, id] = /<Invoice [^>]* xml:id="(_[0-9a-f-]{36})">/.exec(signed)!;
        assert.ok(signed.includes(`<ds:Reference Id="REF_1" URI="#${id}">`));
        assert.ok(signed.includes(`<ds:Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#SP_1">`));
        assert.equal(
            withoutSignature(signed)
                .replace(` xml:id="${id}"`, "")
                .replace("<sac:SignatureInformation></sac:SignatureInformation>", "<sac:SignatureInformation/>"),
            UBL
        );
    });
});

describe("adding to a signature (levels T and above)", () => {
    const VALUE_ID = "SIG_1-value";

    /** Adds a property that isn't signed. */
    const withUnsigned = (signed: string, property: string) =>
        replace(
            signed,
            /(?=<\/xades:QualifyingProperties>)/,
            `<xades:UnsignedProperties><xades:UnsignedSignatureProperties>${property}</xades:UnsignedSignatureProperties></xades:UnsignedProperties>`
        );

    test("signs invoices, and adds a timestamp of the signature value afterwards", () => {
        for (const [xml, options, path] of [
            [UBL, xadesOptions, "Invoice/UBLExtensions/SignatureInformation"],
            [CII, { ...xadesOptions, location: undefined }, "CrossIndustryInvoice"]
        ] as [string, SignOptions, string][]) {
            const signed = signXml(xml, { ...options, signatureValueId: VALUE_ID });
            const imprint = canonicalizeXml(signed, { algorithm: EXCLUSIVE_C14N, element: { id: VALUE_ID } }).toString();
            const value = /<ds:SignatureValue Id="SIG_1-value">([^<]+)</.exec(signed)![1];
            assert.equal(imprint, `<ds:SignatureValue xmlns:ds="${NAMESPACES.ds}" Id="${VALUE_ID}">${value}</ds:SignatureValue>`);

            const stamped = withUnsigned(
                signed,
                `<xades:SignatureTimeStamp><ds:CanonicalizationMethod Algorithm="${EXCLUSIVE_C14N}"/><xades:EncapsulatedTimeStamp>AAAA</xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>`
            );
            assert.deepEqual(verify(stamped, trusted.key), [path.split("/")[0], `${path}/Signature/Object/QualifyingProperties/SignedProperties`]);
            assert.equal(canonicalizeXml(stamped, { algorithm: EXCLUSIVE_C14N, element: { id: VALUE_ID } }).toString(), imprint);
        }
    });

    test("countersigns a signature value within the signature", () => {
        const signed = withUnsigned(signXml(UBL, { ...xadesOptions, signatureValueId: VALUE_ID }), "<xades:CounterSignature/>");
        const countersigned = signXml(signed, {
            privateKey: fixture("other.key.pem"),
            prefix: "ds",
            id: "SIG_2",
            references: [{ target: { id: VALUE_ID }, type: "http://uri.etsi.org/01903#CountersignedSignature", transforms: [EXCLUSIVE_C14N] }],
            location: { element: { localName: "CounterSignature", namespaceUri: XADES }, position: "append" }
        });
        const other = { publicKey: fixture("other.crt.pem") };
        assert.deepEqual(verify(countersigned, other, { signature: { id: "SIG_2" } }), [
            "Invoice/UBLExtensions/SignatureInformation/Signature/SignatureValue"
        ]);
        assert.equal((verify(countersigned, trusted.key, { signature: { id: "SIG_1" } }) as string[]).length, 2);
    });
});
