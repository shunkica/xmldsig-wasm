// XMLDSig 1.1, sections 4.2 to 4.4: the structure of a Signature, and the canonicalization of its SignedInfo.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { ANY_NAMESPACE, CANONICALIZATION, canonicalizeXml, DIGEST, NAMESPACES, SIGNATURE, signXml, TRANSFORM, verifyXml } from "../../src/index.ts";
import type { CanonicalizationUri, SignOptions } from "../../src/index.ts";
import { nodeHash } from "../../src/node-crypto.ts";
import { SignatureBuilder } from "../../src/sign.ts";
import { prepareVerification } from "../../src/verify.ts";
import { hmacKey, resigned, signatureOf, SIGNED, SIGNED_INFO, verifyHmac } from "../support/by-hand.ts";
import { verifyEverywhere } from "../support/everywhere.ts";
import {
    enveloped,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    replace,
    rootReferences,
    sha256,
    signerCertificate,
    signerKey,
    trusted,
    verify,
    idAttributes
} from "../support/helpers.ts";

const { ds, dsigMore2007, ec, wsse, wsu } = NAMESPACES;

const foreign = `<x xmlns="urn:x"></x>`;

/** The document element, with the signature in it, for `verifyEverywhere`. */
const envelopedHmac: SignOptions = { ...hmacKey, references: rootReferences, idAttributes };

describe("Signature (4.2)", () => {
    const withContent = (content: (signedInfo: string, value: string) => string) =>
        verifyHmac(`<r>${SIGNED}${signatureOf(SIGNED_INFO, { content })}</r>`);

    test("requires the structure that the schema gives a signature", () => {
        for (const [content, message] of [
            [(info, value) => value + info, /Signature can't have the element SignedInfo there/],
            [info => info, /Signature has no SignatureValue/],
            [(info, value) => info + value + value, /Signature has more than one SignatureValue/],
            [(info, value) => `<KeyInfo/>${info}${value}`, /Signature can't have the element SignedInfo there/],
            [(info, value) => `${info}${value}<KeyInfo/><KeyInfo/>`, /Signature has more than one KeyInfo/],
            [(info, value) => `${info}${value}<Object/><KeyInfo/>`, /Signature can't have the element KeyInfo there/],
            [(info, value) => `${info}<Object/>${value}`, /Signature can't have the element SignatureValue there/],
            [(info, value) => `${info}${value}<Other/>`, /Signature can't have the element Other there/],
            [(info, value) => `${info}${value}${foreign}`, /Signature can't have the element x there/],
            [(info, value) => `<x xmlns="">${info}</x>${info}${value}`, /Signature can't have the element x there/]
        ] as [Parameters<typeof withContent>[0], RegExp][]) {
            assert.match(withContent(content) as string, message);
        }
        assert.deepEqual(
            withContent((info, value) => `text<!-- -->${info}<?pi?>${value}text<KeyInfo/><Object/>text<Object/>`),
            ["r/a"]
        );
    });
});

describe("SignedInfo (4.4)", () => {
    const [canonicalization, method] = SIGNED_INFO.match(/<(\w+Method) .*?<\/\1>/g)!;
    const [reference] = /<Reference .*<\/Reference>/.exec(SIGNED_INFO)!;
    const [transforms] = /<Transforms>.*<\/Transforms>/.exec(SIGNED_INFO)!;
    const [transform] = /<Transform .*<\/Transform>/.exec(SIGNED_INFO)!;
    const [digestMethod] = /<DigestMethod .*<\/DigestMethod>/.exec(SIGNED_INFO)!;
    const [digestValue] = /<DigestValue>.*<\/DigestValue>/.exec(SIGNED_INFO)!;
    const transformWith = (algorithm: string, content: string) => `<Transform Algorithm="${algorithm}">${content}</Transform>`;

    test("requires the structure that the schema gives SignedInfo", () => {
        const pss = (parameters: string) =>
            `<SignatureMethod Algorithm="${dsigMore2007}rsa-pss"><p:RSAPSSParams xmlns:p="${dsigMore2007}">${parameters}</p:RSAPSSParams></SignatureMethod>`;
        for (const [search, replacement, message] of [
            [canonicalization, "", /SignedInfo has no CanonicalizationMethod/],
            [canonicalization, canonicalization.repeat(2), /SignedInfo has more than one CanonicalizationMethod/],
            [canonicalization + method, method + canonicalization, /SignedInfo can't have the element CanonicalizationMethod there/],
            ["</CanonicalizationMethod>", `${foreign}</CanonicalizationMethod>`, /CanonicalizationMethod can't have the element x there/],
            [method, "", /SignedInfo has no SignatureMethod/],
            [method, method.repeat(2), /SignedInfo has more than one SignatureMethod/],
            [method + reference, reference + method, /SignedInfo can't have the element SignatureMethod there/],
            [method, `<Other></Other>${method}`, /SignedInfo can't have the element Other there/],
            ["</SignatureMethod>", `${foreign}</SignatureMethod>`, /SignatureMethod can't have the element x there/],
            [method, pss(digestMethod.replace("></", `>${foreign}</`)), /DigestMethod can't have the element x there/],
            [method, pss(`<p:MaskGenerationFunction>${foreign}</p:MaskGenerationFunction>`), /MaskGenerationFunction can't have the element x there/],
            [reference, "", /SignedInfo has no Reference/],
            [reference, reference + foreign, /SignedInfo can't have the element x there/],
            [transforms, transforms.repeat(2), /Reference has more than one Transforms/],
            [transform, transform.replaceAll("Transform", "Other"), /Transforms can't have the element Other there/],
            [transform, transform.replace(" ", ' xmlns="urn:x" '), /Transforms can't have the element Transform there/],
            [transform, transformWith(EXCLUSIVE_C14N, foreign), /Transform can't have the element x there/],
            [transform, transformWith(TRANSFORM.BASE64, foreign), /Transform can't have the element x there/],
            [transform, transformWith(ENVELOPED_SIGNATURE, foreign) + transform, /Transform can't have the element x there/],
            [digestMethod, "", /Reference has no DigestMethod/],
            [digestMethod, digestMethod.repeat(2), /Reference has more than one DigestMethod/],
            ["</DigestMethod>", `${foreign}</DigestMethod>`, /DigestMethod can't have the element x there/],
            [digestValue, "", /Reference has no DigestValue/],
            [digestValue, digestValue.repeat(2), /Reference has more than one DigestValue/],
            [digestMethod + digestValue, digestValue + digestMethod, /Reference can't have the element DigestMethod there/],
            [digestValue, digestValue + foreign, /Reference can't have the element x there/]
        ] as const) {
            assert.match(resigned(search, replacement) as string, message);
        }
        for (const [search, replacement] of [
            [transforms, ""],
            [transforms, "<Transforms></Transforms>"],
            [method, `text ${method}<?pi?>`],
            [transform, `text${transform}`]
        ]) {
            assert.deepEqual(resigned(search, replacement), ["r/a"], replacement);
        }
    });

    test("checks each Reference", () => {
        assert.deepEqual(resigned(reference, reference.repeat(2)), ["r/a", "r/a"]);
        const changed = reference.replace(digestValue, `<DigestValue>${sha256("")}</DigestValue>`);
        assert.match(resigned(reference, reference + changed) as string, /was changed/);
    });

    // some signers write it for every algorithm, and with the URI of that as the namespace
    test("accepts one PrefixList as the parameter of any canonicalization, and of enveloped-signature", () => {
        const prefixList = (namespaceUri: string, content = "") =>
            `<InclusiveNamespaces xmlns="${namespaceUri}" PrefixList="p">${content}</InclusiveNamespaces>`;
        const parameter = prefixList(ec);
        for (const algorithm of [ENVELOPED_SIGNATURE, ...Object.values(CANONICALIZATION)]) {
            for (const content of [parameter, prefixList(algorithm)]) {
                assert.deepEqual(resigned(transform, transformWith(algorithm, content) + transform), ["r/a"]);
            }
        }
        assert.deepEqual(resigned(transform, transformWith(EXCLUSIVE_C14N, parameter)), ["r/a"]);
        // without the attribute, it is empty
        assert.deepEqual(resigned(transform, transformWith(EXCLUSIVE_C14N, parameter.replace(' PrefixList="p"', ""))), ["r/a"]);
        for (const content of [parameter, prefixList(EXCLUSIVE_C14N)]) {
            assert.deepEqual(resigned("</CanonicalizationMethod>", `${content}</CanonicalizationMethod>`), ["r/a"]);
        }
        for (const [search, replacement, message] of [
            ["</CanonicalizationMethod>", `${parameter.repeat(2)}</CanonicalizationMethod>`, /CanonicalizationMethod has more than one Inclusive/],
            [transform, transformWith(CANONICALIZATION.C14N, parameter.repeat(2)), /Transform has more than one InclusiveNamespaces/],
            [transform, transformWith(CANONICALIZATION.C14N, parameter + prefixList(CANONICALIZATION.C14N)), /can't have the element InclusiveNam/],
            [transform, transformWith(EXCLUSIVE_C14N, prefixList("urn:x")), /Transform can't have the element InclusiveNamespaces there/],
            [transform, transformWith(EXCLUSIVE_C14N, prefixList(ec, foreign)), /InclusiveNamespaces can't have the element x there/],
            [transform, transformWith(EXCLUSIVE_C14N, parameter + foreign), /Transform can't have the element x there/]
        ] as const) {
            assert.match(resigned(search, replacement) as string, message);
        }
    });

    test("rejects algorithms that it doesn't implement", () => {
        for (const [search, replacement, message] of [
            [SIGNATURE.HMAC_SHA256, "http://www.w3.org/2001/04/xmldsig-more#rsa-md5", /Unsupported signature algorithm: .*#rsa-md5$/],
            [SIGNATURE.HMAC_SHA256, ` ${SIGNATURE.HMAC_SHA256}`, /Unsupported signature algorithm/],
            [SIGNATURE.HMAC_SHA256, SIGNATURE.HMAC_SHA256.toUpperCase(), /Unsupported signature algorithm/],
            [SIGNATURE.HMAC_SHA256, "", /Unsupported signature algorithm: $/],
            [DIGEST.SHA256, "http://www.w3.org/2001/04/xmldsig-more#md5", /Unsupported digest algorithm: .*#md5$/],
            [DIGEST.SHA256, `${DIGEST.SHA256} `, /Unsupported digest algorithm/],
            [`Method Algorithm="${EXCLUSIVE_C14N}`, `Method Algorithm="&#xA;${EXCLUSIVE_C14N}`, /Unsupported canonicalization algorithm/],
            [transform, transformWith("http://www.w3.org/TR/1999/REC-xslt-19991116", foreign), /Unsupported transforms: .*xslt/],
            [transform, "<Transform></Transform>", /Transform has no Algorithm/]
        ] as const) {
            assert.match(resigned(search, replacement) as string, message);
        }
    });

    test("rejects what doesn't belong into SignedInfo, also if it is known elsewhere", async () => {
        const signed = signXml("<r/>", envelopedHmac);
        const [written] = /<Reference .*<\/Reference>/s.exec(signed)!;
        for (const content of [
            `<w:BinarySecurityToken xmlns:w="${wsse}" xmlns:u="${wsu}" u:Id="t">AAAA</w:BinarySecurityToken>`,
            `<Signature><SignedInfo>${written}</SignedInfo></Signature>`,
            "<KeyInfo><KeyName>a</KeyName></KeyInfo>",
            "<X509Data/>"
        ]) {
            for (const name of ["SignedInfo", "Reference", "Transforms", "Transform", "DigestMethod", "DigestValue", "SignatureMethod"]) {
                const open = signed.replace(new RegExp(`(<${name}(?: [^>]*[^/>])?)/>`), `$1></${name}>`);
                assert.match(
                    (await verifyEverywhere(replace(open, `</${name}>`, `${content}</${name}>`))) as string,
                    /can't have the element|has child elements instead of text|more than one signature/,
                    `${content} in ${name}`
                );
            }
        }
    });
});

describe("base64 in SignatureValue, DigestValue and X509Certificate (4.3, 4.4.3.6, 4.5.4)", () => {
    test("reads base64 strictly, except for white space", () => {
        const digest = sha256(SIGNED);
        const bytes = Buffer.from(digest, "base64");
        for (const value of [digest.replace(/.{10}/g, "$&\n\t "), ` ${digest}\n`]) {
            assert.deepEqual(resigned(digest, value), ["r/a"]);
        }
        for (const value of ["", "=", digest.replace("=", ""), digest.replace(/^./, "-"), `${digest}\u00a0`, `${digest}AAAA`, `${digest}!`]) {
            assert.match(resigned(digest, value) as string, /DigestValue is not valid base64/, value);
        }
        for (const value of [bytes.subarray(0, 24), Buffer.concat([bytes, Buffer.alloc(1)]), Buffer.alloc(32)]) {
            assert.match(resigned(digest, value.toString("base64")) as string, /was changed/);
        }

        const signed = signXml("<r/>", enveloped);
        const spaced = signed.replace(/(?<=<(SignatureValue|X509Certificate)>)[^<]+/g, value => ` \t${[...value].join("\r\n \t")}\n`);
        assert.equal(spaced.split("> \t").length, 3);
        assert.deepEqual(verify(spaced, trusted.key), ["r"]);
        // what else is a space in Unicode, or nothing at all
        for (const other of ["\u00a0", "\u2028", "&#65279;"]) {
            assert.match(verify(signed.replace("<SignatureValue>", `$&${other}`), trusted.key) as string, /SignatureValue is not valid base64/);
        }
    });
});

describe("canonicalization of SignedInfo (4.4.1)", () => {
    test("only accepts a canonicalization as the CanonicalizationMethod", async () => {
        const unsupported = /Unsupported canonicalization algorithm: .*#base64/;
        const canonicalizationAlgorithm = TRANSFORM.BASE64 as string as CanonicalizationUri;
        assert.throws(() => signXml("<r/>", { ...envelopedHmac, signedInfo: { canonicalizationAlgorithm } }), unsupported);

        // with base64, the text of a signed SignedInfo would be a signature of other content
        const other = "<other>content</other>";
        const digest = sha256(other);
        const signed = signXml(`<r Id="${digest}"/>`, envelopedHmac);
        const signedInfo = canonicalizeXml(signed, {
            algorithm: EXCLUSIVE_C14N,
            element: { localName: "SignedInfo", namespaceUri: NAMESPACES.ds }
        }).toString();
        const [before, after] = signedInfo.split(digest).map(text => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;"));
        const forged = replace(
            other,
            "</",
            `<Signature xmlns="${ds}"><SignedInfo><CanonicalizationMethod Algorithm="${TRANSFORM.BASE64}"/>` +
                `<SignatureMethod Algorithm="${SIGNATURE.HMAC_SHA256}"/><Reference URI=""><Transforms>` +
                `<Transform Algorithm="${ENVELOPED_SIGNATURE}"/><Transform Algorithm="${EXCLUSIVE_C14N}"/></Transforms>` +
                `<DigestMethod Algorithm="${DIGEST.SHA256}"/>${before}<DigestValue>${digest}</DigestValue></Reference>${after}</SignedInfo>` +
                `${/<SignatureValue>.*<\/SignatureValue>/s.exec(signed)![0]}</Signature></`
        );
        assert.match((await verifyEverywhere(forged)) as string, unsupported);
    });

    test("canonicalizes SignedInfo with what it inherits at its place in the document", () => {
        const xml = `<a xmlns:p="urn:p" xml:base="http://h/x/" xml:id="a" xml:lang="en"><b xmlns:p="urn:q" xml:base="y/" xml:id="b"><c xmlns="urn:c" xml:base="../z" xml:lang="hr"/></b></a>`;
        for (const canonicalizationAlgorithm of Object.values(CANONICALIZATION)) {
            const signed = signXml(xml, {
                privateKey: signerKey,
                signedInfo: { canonicalizationAlgorithm },
                references: Object.values(CANONICALIZATION).flatMap(algorithm => [
                    { target: "root", transforms: [TRANSFORM.ENVELOPED_SIGNATURE, algorithm] },
                    { target: { id: "o" }, transforms: [algorithm] }
                ]),
                keyInfo: { certificates: [signerCertificate] },
                objects: ['<o Id="o" xml:base="w"/>'],
                location: { element: { localName: "c", namespaceUri: "urn:c" }, position: "append" },
                idAttributes
            });
            const result = verifyXml(signed, trusted);
            assert.ok(result.valid, `${canonicalizationAlgorithm}: ${!result.valid && result.error.message}`);
        }
    });

    test("gives the same octets to sign each time, with what SignedInfo inherits", () => {
        const builder = new SignatureBuilder(
            { signedInfo: { canonicalizationAlgorithm: CANONICALIZATION.C14N }, idAttributes },
            SIGNATURE.RSA_SHA256,
            []
        );
        const prepared = builder.prepare('<r xml:lang="hr"/>', { references: enveloped.references }, nodeHash);
        const digests = prepared.hashes.map(hash => hash.digest("base64"));
        const [first, second] = [1, 2].map(() => Buffer.from(prepared.signedInfo(digests).data).toString());
        assert.match(first, /^<SignedInfo [^>]*xml:lang="hr"/);
        assert.equal(second, first);
    });

    test("reads the octets that are signed as if SignedInfo was canonicalized in its document", () => {
        // xorshift, so that a failure can be repeated
        let state = 1;
        const random = (count: number) => {
            state ^= state << 13;
            state ^= state >>> 17;
            state ^= state << 5;
            return (state >>> 0) % count;
        };
        const pick = <T>(values: readonly T[]) => values[random(values.length)];
        const attributes = () => {
            const chosen = new Set<string>();
            for (let i = random(4); i > 0; i--) {
                chosen.add(pick(["xmlns:p", "xmlns:p", "xmlns:q", "xmlns:unused", "xml:lang", "xml:space", "xml:base", "xml:id", "xml:other"]));
            }
            const uris = random(12) === 0 ? ["./x"] : ["urn:1", "urn:2"];
            return [...chosen]
                .map(name => ` ${name}="${name.startsWith("xmlns") ? pick(uris) : pick(["x", "../y/", "http://h/a/b", "&#13;&lt;"])}"`)
                .join("");
        };
        const between = () => pick(["", "", "\r\n ", "<!-- 1 -->", "<?p i?>"]);
        const outcomes = { same: 0, failed: 0 };
        for (let i = 0; i < 3000; i++) {
            const prefix = pick(["", "ds:"]);
            const element = (name: string, own: string, ...content: string[]) =>
                `<${prefix}${name}${attributes()}${own}>${between()}${content.map(child => child + between()).join("")}</${prefix}${name}>`;
            const [name, algorithm] = pick(Object.entries(CANONICALIZATION));
            const inclusiveNamespaces =
                name.startsWith("EXCLUSIVE") && random(2) === 1 ? pick([["p"], ["#default", "q"], ["ds", "p", "none"]]) : undefined;
            const list = inclusiveNamespaces
                ? [`<e:InclusiveNamespaces xmlns:e="${CANONICALIZATION.EXCLUSIVE_C14N}" PrefixList="${inclusiveNamespaces.join(" ")}"/>`]
                : [];
            const signedInfo = element(
                "SignedInfo",
                "",
                element("CanonicalizationMethod", ` Algorithm="${algorithm}"`, ...list),
                element("SignatureMethod", ` Algorithm="${SIGNATURE.RSA_SHA256}"`),
                element(
                    "Reference",
                    pick([' URI=""', ' Type="t" URI="" Id="&#9;"']),
                    element("Transforms", "", element("Transform", ` Algorithm="${ENVELOPED_SIGNATURE}"`)),
                    element("DigestMethod", ` Algorithm="${DIGEST.SHA256}"`),
                    `<${prefix}DigestValue${attributes()}>AA<![CDATA[AA]]></${prefix}DigestValue>`
                )
            );
            const signature = `<${prefix}Signature${attributes()}${pick(["", ` xmlns="${NAMESPACES.ds}" xmlns:ds="${NAMESPACES.ds}"`])}>`;
            const around = `<r xmlns="${NAMESPACES.ds}" xmlns:ds="${NAMESPACES.ds}"${attributes()}><a${attributes()}>`;
            const xml = `${around}${signature}${signedInfo}<${prefix}SignatureValue>AAAA</${prefix}SignatureValue></${prefix}Signature></a></r>`;
            const attempt = (run: () => Uint8Array) => {
                try {
                    return Buffer.from(run()).toString();
                } catch (error) {
                    return String(error);
                }
            };
            const signed = attempt(() => prepareVerification(xml, {}, () => ({ update() {} })).data);
            const separate = attempt(() =>
                canonicalizeXml(xml, { algorithm, inclusiveNamespaces, element: { localName: "SignedInfo", namespaceUri: NAMESPACES.ds } })
            );
            assert.equal(signed, separate, xml);
            outcomes[separate.startsWith("<") ? "same" : "failed"]++;
            assert.ok(separate.startsWith("<") || separate.startsWith("XmlSignatureError: A relative namespace URI"), separate);
        }
        assert.ok(outcomes.same > 1000 && outcomes.failed > 100, JSON.stringify(outcomes));
    });

    describe("relative namespace URIs", () => {
        const xml = '<r xmlns:x="relative"><h/><b Id="b">1</b></r>';
        const options: SignOptions = {
            ...hmacKey,
            references: [{ target: { id: "b" }, transforms: [EXCLUSIVE_C14N] }],
            idAttributes,
            location: { element: { localName: "h", namespaceUri: ANY_NAMESPACE }, position: "append" }
        };
        const fails = /relative namespace URI/;

        test("doesn't mind a relative namespace URI around the signature that exclusive canonicalization leaves out", async () => {
            const content = '<b Id="b">1</b>';
            assert.deepEqual(await verifyEverywhere(signXml(xml, options)), [{ uri: "#b", names: ["r", "b"], content }]);
            // these declare it in SignedInfo
            for (const signedInfo of [{ canonicalizationAlgorithm: CANONICALIZATION.C14N }, { inclusiveNamespaces: ["x"] }]) {
                assert.throws(() => signXml(xml, { ...options, signedInfo }), fails);
                const signed = signXml(xml.replace("relative", "urn:x"), { ...options, signedInfo });
                assert.match(verifyHmac(replace(signed, "urn:x", "relative")) as string, fails);
            }
        });

        test("fails on a relative namespace URI that SignedInfo declares again", async () => {
            const signed = signXml(xml, options);
            const prefixed = signXml('<r><h xmlns="relative"/><b Id="b">1</b></r>', { ...options, prefix: "d" });
            assert.deepEqual(verifyHmac(prefixed), ["r/b"]);
            // the copy of SignedInfo that is canonicalized leaves out a declaration that repeats what is in scope
            for (const changed of [
                replace(signed, "<SignedInfo", '<SignedInfo xmlns:x="relative"'),
                replace(signed, "<Reference", '<Reference xmlns:x="relative"'),
                replace(prefixed, "<d:SignedInfo", '<d:SignedInfo xmlns="relative"')
            ]) {
                assert.match((await verifyEverywhere(changed)) as string, fails);
            }
            // an XPath transform declares its prefixes in SignedInfo, also one that the expression does not use
            const xpath = { algorithm: TRANSFORM.XPATH, xpath: "not(ancestor-or-self::open)", namespaces: { x: "relative" } };
            assert.throws(() => signXml(xml, { ...options, references: [{ target: { id: "b" }, transforms: [xpath, EXCLUSIVE_C14N] }] }), fails);
        });
    });
});
