// Elements that are chosen by a path, where a name alone matches several.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as web from "../../src/browser.ts";
import { ANY_NAMESPACE, canonicalizeXml, canonicalizeXmlStream, NAMESPACES, signXml, signXmlStream, verifyXml } from "../../src/index.ts";
import type { ElementSelector, SignOptions } from "../../src/index.ts";
import { refusesToSign, SAML, SAMLP, signBoth, signedContent, withReference } from "../support/documents.ts";
import { signEverywhere } from "../support/everywhere.ts";
import {
    enveloped,
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_C14N,
    namesOf,
    readAll,
    referencesOf,
    signerKey,
    streamOf,
    trusted,
    verify,
    withoutSignature
} from "../support/helpers.ts";

/** An element without a namespace. */
const at = (localName: string, index?: number) => ({ localName, namespaceUri: null, ...(index === undefined ? {} : { index }) });

const pathOf = (...path: unknown[]) => ({ path }) as unknown as ElementSelector;

/** Signs the whole document, which needs no ID. */
const placeIn = (element: ElementSelector): SignOptions => ({ ...enveloped, references: undefined, location: { element, position: "append" } });

/** The name and the `n` attribute of what the selector finds, in all ways to canonicalize. */
async function find(xml: string, element: ElementSelector): Promise<string> {
    const options = { algorithm: EXCLUSIVE_C14N, element, idAttributes: ["Id"] };
    const found = canonicalizeXml(xml, options).toString();
    assert.equal(await readAll(canonicalizeXmlStream(streamOf(xml, 7), options)), found);
    assert.equal(Buffer.from(await web.canonicalizeXml(xml, options)).toString(), found);
    return /^<(\w+)/.exec(found)![1] + (/^<[^>]* n="(\w+)"/.exec(found)?.[1] ?? "");
}

/** Nothing finds a single element with it: not as a target, as the location, or to canonicalize. */
async function findsNone(xml: string, element: ElementSelector, error: RegExp, idAttributes: SignOptions["idAttributes"] = ["Id"]): Promise<void> {
    await refusesToSign(xml, { ...enveloped, ...withReference(element), idAttributes }, error);
    await refusesToSign(xml, { ...placeIn(element), idAttributes }, error);
    const options = { algorithm: EXCLUSIVE_C14N, element, idAttributes };
    assert.throws(() => canonicalizeXml(xml, options), error);
    await assert.rejects(readAll(canonicalizeXmlStream(streamOf(xml), options)), error);
    await assert.rejects(web.signXml(xml, { privateKey: signerKey, ...withReference(element), idAttributes } as web.SignOptions), error);
}

describe("a path", () => {
    test("finds the element of a SAML response whose name others have too", async () => {
        const issuer = { localName: "Issuer", namespaceUri: SAML };
        const assertion = { localName: "Assertion", namespaceUri: SAML };
        const response = { localName: "Response", namespaceUri: SAMLP };
        const xml = `<samlp:Response xmlns:samlp="${SAMLP}" xmlns:saml="${SAML}" ID="_r"><saml:Issuer>idp</saml:Issuer><saml:Assertion ID="_a"><saml:Issuer>idp</saml:Issuer></saml:Assertion></samlp:Response>`;
        const options = (target: ElementSelector, element: ElementSelector): SignOptions => ({
            ...enveloped,
            idAttributes: ["ID"],
            references: [{ target, transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N] }],
            location: { element, position: "after" }
        });
        await refusesToSign(xml, options(assertion, issuer), /The location of the signature is ambiguous/);
        for (const path of [
            [assertion, issuer],
            [response, assertion, issuer],
            ["document", response, assertion, issuer],
            [{ id: "_a" }, issuer]
        ] as const) {
            const all = options({ path: ["document", response, assertion] }, { path });
            for (const signed of await signEverywhere(xml, all)) {
                assert.match(signed, /<saml:Assertion ID="_a"><saml:Issuer>idp<\/saml:Issuer><Signature /);
                assert.equal(withoutSignature(signed), xml);
                assert.deepEqual(verify(signed, trusted.key, { idAttributes: ["ID"] }), ["Response/Assertion"]);
            }
        }
        const ofResponse = options(response, { path: [response, issuer] });
        for (const signed of await signBoth(xml, ofResponse)) {
            assert.match(signed, /ID="_r"><saml:Issuer>idp<\/saml:Issuer><Signature /);
        }
    });

    test("takes one of several siblings by its index, as invoices in Colombia and Peru need it", async () => {
        const ext = (localName: string, index?: number) => ({ ...at(localName, index), namespaceUri: "urn:ext" });
        const extension = "<e:UBLExtension><e:ExtensionContent/></e:UBLExtension>";
        // neither the other name nor the other namespace counts
        const xml = `<Invoice xmlns:e="urn:ext"><e:UBLExtensions>${extension}<e:Other/><UBLExtension/>${extension}</e:UBLExtensions></Invoice>`;
        const element = pathOf("document", at("Invoice"), ext("UBLExtensions"), ext("UBLExtension", 1), ext("ExtensionContent"));
        for (const signed of await signBoth(xml, placeIn(element))) {
            assert.match(signed, /<UBLExtension\/><e:UBLExtension><e:ExtensionContent><Signature /);
            assert.deepEqual(verify(signed, trusted.key), ["(document)"]);
        }
        await findsNone(xml, pathOf(ext("UBLExtension", 2), ext("ExtensionContent")), /with the index 2 > \{urn:ext\}ExtensionContent$/);
    });

    test("leads to every element of a document, with document and the indices", async () => {
        const xml =
            '<a n="0"><b n="1"><a n="2"/><b n="3"><b n="4"/>text<b n="5"><c n="6"/></b></b><a n="7"/></b><!-- c --><c n="8"/><b n="9"><b n="a"><b n="b"/></b></b><b n="d"/></a>';
        const open: { name: string; children: Map<string, number> }[] = [];
        const paths: unknown[][] = [];
        const steps: unknown[] = ["document"];
        for (const [, isEnd, name, isEmpty] of xml.replace(/<!--.*?-->/g, "").matchAll(/<(\/?)(\w+)[^>]*?(\/?)>/g)) {
            if (!isEnd) {
                const siblings = open.at(-1)?.children ?? new Map<string, number>();
                const index = siblings.get(name) ?? 0;
                siblings.set(name, index + 1);
                steps.push(at(name, index));
                open.push({ name, children: new Map() });
                paths.push([...steps]);
            }
            if (isEnd || isEmpty) {
                steps.pop();
                open.pop();
            }
        }
        const all = [...xml.matchAll(/<(\w+) n="(\w+)"/g)].map(([, name, n]) => name + n);
        assert.equal(paths.length, all.length);
        for (const [i, path] of paths.entries()) {
            assert.equal(await find(xml, pathOf(...path)), all[i]);
        }
    });

    test("can start anywhere, so that it doesn't matter what is around", async () => {
        const inner = '<a n="1"><b n="2"><c n="3"/></b></a>';
        for (const xml of [inner, `<w>${inner}<b/></w>`, `<w><w><c/>${inner}</w></w>`]) {
            assert.equal(await find(xml, pathOf(at("a"), at("b"))), "b2");
            assert.equal(await find(xml, pathOf(at("b"), at("c"))), "c3");
            assert.equal(await find(xml, pathOf(at("b", 0), at("c"))), "c3");
        }
    });

    test("that starts with document names all elements above", async () => {
        const path = pathOf("document", at("a"), at("b"));
        assert.equal(await find('<a><b n="1"/><c><a><b/></a></c></a>', path), "b1");
        for (const xml of ["<w><a><b/></a></w>", "<w><b/></w>", "<a><c><b/></c></a>", "<b/>"]) {
            await findsNone(xml, path, /: an element at the path document > a without a namespace > b without a namespace$/);
        }
        assert.equal(await find('<a n="1"><a/></a>', pathOf("document", at("a"))), "a1");
        assert.equal(await find('<a n="1"><a/></a>', pathOf("document", at("a", 0))), "a1");
        await findsNone("<a><a/></a>", pathOf("document", at("a", 1)), /a without a namespace with the index 1$/);
    });

    test("can be the one of a result", () => {
        const xml = '<r><a><b Id="b"/></a><b/></r>';
        const [{ path }] = referencesOf(verifyXml(signXml(xml, { ...enveloped, ...withReference({ id: "b" }) }), trusted));
        assert.equal(namesOf(path), "r/a/b");
        const signed = signXml(xml, { ...enveloped, ...withReference({ path: ["document", ...path] }) });
        assert.deepEqual(verify(signed, trusted.key), ["r/a/b"]);
    });

    test("can't be the one of a result if siblings have the same one", async () => {
        const xml = '<r><a/><a Id="a"/></r>';
        const [{ path }] = referencesOf(verifyXml(signXml(xml, { ...enveloped, ...withReference({ id: "a" }) }), trusted));
        await findsNone(xml, pathOf("document", ...path), /(more than one|exactly once, not 2 times): an element at the path document > r/);
    });

    test("only goes from parents to children", async () => {
        await findsNone("<a><x><b/></x></a>", pathOf(at("a"), at("b")), /a without a namespace > b without a namespace$/);
        assert.equal(await find('<a><x><b/></x><b n="1"/></a>', pathOf(at("a"), at("b"))), "b1");
    });

    test("needs the namespace of each element, or any", async () => {
        const xml = '<a xmlns:p="urn:p"><p:b><c n="1"/></p:b><b><c n="2"/></b></a>';
        const inNamespace = (namespaceUri: unknown) => pathOf({ localName: "b", namespaceUri }, at("c"));
        assert.equal(await find(xml, inNamespace("urn:p")), "c1");
        assert.equal(await find(xml, inNamespace(null)), "c2");
        await findsNone(xml, inNamespace(ANY_NAMESPACE), /b in any namespace > c without a namespace$/);
        assert.equal(await find(xml, pathOf({ localName: "b", namespaceUri: ANY_NAMESPACE, index: 1 }, at("c"))), "c2");
    });
});

describe("a path that several elements match", () => {
    const ambiguous = /(more than one|exactly once, not 2 times): an element at the path /;

    test("is an error, also if only one of them has an ID, or none of them has one", async () => {
        for (const xml of [
            "<r><a><b/></a><a><b/></a></r>",
            '<r><a><b Id="1"/></a><a><b/></a></r>',
            '<r><a><b/></a><a><b Id="1"/></a></r>',
            '<r><a Id="1"><b/><b/></a></r>',
            "<r><a><b/><a><b/></a></a></r>"
        ]) {
            await findsNone(xml, pathOf(at("a"), at("b")), ambiguous);
        }
        // the first one in each of the two
        await findsNone("<r><a><b/><b/></a><a><b/></a></r>", pathOf(at("b", 0)), ambiguous);
        await findsNone("<a><a><a/></a></a>", pathOf(at("a"), at("a")), ambiguous);
    });

    test("is an error if it starts with an ID that two elements have, whatever is in them", async () => {
        const path = pathOf({ id: "x" }, at("b"));
        assert.equal(await find('<r><a Id="x"><b n="1"/></a><b/><a Id="y"><b/></a></r>', path), "b1");
        for (const xml of [
            '<r><a Id="x"><b/></a><a Id="x"/></r>',
            '<r><a Id="x"/><a Id="x"><b/></a></r>',
            '<r><a Id="x"><b/></a><a Id="x"><b/></a></r>',
            '<r><a Id="x"><b><c Id="x"/></b></a></r>'
        ]) {
            await findsNone(xml, path, /^XmlSignatureError: A path starts with an ID that is not unique, "x": an element at the path the ID "x" > b/);
        }
    });

    test("doesn't find the ID without idAttributes", async () => {
        const hint = /the ID "x" > b without a namespace\. Set idAttributes to the attribute/;
        await findsNone('<r><a Id="x"><b/></a></r>', pathOf({ id: "x" }, at("b")), hint, []);
    });
});

describe("a path in the new signature", () => {
    const ds = (localName: string, index?: number) => ({ ...at(localName, index), namespaceUri: NAMESPACES.ds });
    const sign = (xml: string, path: unknown[], id = "sig") =>
        signBoth(xml, { ...enveloped, ...withReference(pathOf(...path)), id, objects: ['<a xmlns=""><b Id="new"/></a>'] });

    test("can start with the signature", async () => {
        for (const path of [
            [at("a"), at("b")],
            [ds("Object"), at("a", 0), at("b", 0)],
            [ds("Signature"), ds("Object"), at("a"), at("b")],
            [{ id: "sig" }, ds("Object"), at("a"), at("b")]
        ]) {
            for (const signed of await sign("<r><b/></r>", path)) {
                assert.deepEqual(verify(signed, trusted.key), ["r/Signature/Object/a/b"]);
                assert.equal(signedContent(signed), '<b Id="new"></b>');
            }
        }
    });

    test("doesn't start above it, or count the signatures", async () => {
        for (const path of [
            ["document", at("r"), ds("Signature"), ds("Object"), at("a"), at("b")],
            [at("r"), ds("Signature"), ds("Object"), at("a"), at("b")],
            [ds("Signature", 0), ds("Object"), at("a"), at("b")]
        ]) {
            for (const xml of ["<r/>", `<r><Signature xmlns="${NAMESPACES.ds}"/></r>`]) {
                await assert.rejects(sign(xml, path), /The document doesn't contain what is to be signed: an element at the path /);
            }
        }
    });

    test("is an error if the document has the element or the ID as well", async () => {
        const error = (message: string) => new RegExp(`^XmlSignatureError: ${message}`);
        await assert.rejects(sign("<r><a><b/></a></r>", [at("a"), at("b")]), error("What is to be signed is ambiguous"));
        const path = [{ id: "sig" }, ds("Object"), at("a"), at("b")];
        await assert.rejects(sign('<r Id="sig"/>', path), error('A path starts with an ID that is not unique, "sig"'));
    });
});

describe("an ID that the new signature has as well", () => {
    const xml = '<r><a Id="x"><b Id="b"/></a></r>';
    const additions: [string, (id: string) => Partial<SignOptions>][] = [
        ["Signature", id => ({ id })],
        ["SignatureValue", signatureValueId => ({ signatureValueId })],
        ["KeyInfo", id => ({ keyInfo: { id, keyValue: true } })],
        ["in an Object", id => ({ objects: [`<o xmlns="" Id="${id}"/>`] })]
    ];

    test("can't be the start of a path to what is signed", async () => {
        const options = { ...enveloped, ...withReference(pathOf({ id: "x" }, at("b"))) };
        const error = /^XmlSignatureError: A path starts with an ID that is not unique, "x": an element at the path the ID "x" > b/;
        for (const [name, add] of additions) {
            await refusesToSign(xml, { ...options, ...add("x") }, error, name);
            await signBoth(xml, { ...options, ...add("y") });
        }
        const references = options.references!.map(reference => ({ ...reference, id: "x" }));
        await refusesToSign(xml, { ...options, references }, error, "Reference");
    });

    test("can't be that of the location", async () => {
        const error = /^XmlSignatureError: The new signature can't have the ID that its location is found by, "x"$/;
        for (const element of [{ id: "x" }, pathOf({ id: "x" }, at("b"))]) {
            const options = placeIn(element);
            for (const [name, add] of additions) {
                await refusesToSign(xml, { ...options, ...add("x") }, error, name);
                await signBoth(xml, { ...options, ...add("y") });
            }
            await refusesToSign(xml, { ...options, references: [{ target: "document", id: "x" }] }, error, "Reference");
        }
    });
});

describe("the option path", () => {
    test("has to be a list of steps", async () => {
        const steps = "has to be an array with the steps to an element";
        for (const [path, message] of [
            ["a/b", " has to be an array"],
            [at("a"), " has to be an array"],
            [[], ` ${steps}`],
            [["document"], ` ${steps}`],
            [["root", at("a")], '[0] has to be one of "document", an object with id or localName'],
            [[{ id: "a", localName: "a", namespaceUri: null }], '[0] has to be one of "document", an object with id or localName'],
            [[{ id: "a", index: 1 }, at("a")], "[0].index is only for a localName"],
            [[{ localName: "a" }], "[0].namespaceUri has to be the URI of a namespace, null for none, or ANY_NAMESPACE"],
            [[at("a"), { localName: "a" }], "[1].namespaceUri has to be the URI of a namespace, null for none, or ANY_NAMESPACE"],
            [[at("a"), "document"], "[1] has to be an object with localName, namespaceUri, index"],
            [[at("a"), { namespaceUri: null }], "[1].localName is missing"],
            [[at("a"), { id: "a" }], "[1].id is only for the first step of a path"],
            [[at("a"), at("b", -1)], "[1].index has to be a whole number, from 0"],
            [[at("a"), { ...at("b"), position: 1 }], "[1].position: there are only localName, namespaceUri, index"]
        ] as [unknown, string][]) {
            for (const [options, place] of [
                [withReference({ path } as ElementSelector), "references[0].target"],
                [{ location: { element: { path }, position: "append" } }, "location.element"]
            ] as [Partial<SignOptions>, string][]) {
                const error = ({ name, message: actual }: Error) => {
                    assert.equal(name, "TypeError");
                    assert.ok(actual.endsWith(`${place}.path${message}`), actual);
                    return true;
                };
                await refusesToSign("<r/>", { ...enveloped, ...options }, error);
            }
        }
        const both = { ...at("a"), path: [at("a")] } as ElementSelector;
        assert.throws(
            () => canonicalizeXml("<r/>", { algorithm: EXCLUSIVE_C14N, element: both }),
            /^TypeError: element has to be one of "root", an object/
        );
    });

    test("with one step is the same as that step", async () => {
        const xml = '<r><a Id="x"/></r>';
        for (const [step, text] of [
            [{ id: "y" }, 'an element with the ID "y"\\. If the ID is in an attribute that is missing in idAttributes, add it there'],
            [at("y"), "an element y without a namespace"]
        ] as const) {
            await findsNone(xml, pathOf(step), new RegExp(`: ${text}$`));
        }
        const [signed] = await signBoth(xml, { ...enveloped, ...withReference(pathOf({ id: "x" })) });
        assert.deepEqual(verify(signed, trusted.key), ["r/a"]);
    });

    test("can be changed after the call", async () => {
        const path: ["document" | { id: string }, ReturnType<typeof at>, ReturnType<typeof at>] = ["document", at("r"), at("a")];
        const stream = signXmlStream(streamOf("<r><a/><b/></r>"), { ...enveloped, ...withReference({ path }) });
        path[0] = { id: "x" };
        path[2].localName = "b";
        assert.deepEqual(verify(await readAll(stream), trusted.key), ["r/a"]);
    });
});
