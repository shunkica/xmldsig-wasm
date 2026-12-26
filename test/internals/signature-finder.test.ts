// SignatureFinder in src/signature.ts: what is kept of a Signature while a document is read.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { NAMESPACES } from "../../src/index.ts";
import { parse, readSource } from "../../src/parse.ts";
import { SignatureFinder } from "../../src/signature.ts";
import type { Fragment } from "../../src/signature.ts";

describe("SignatureFinder", () => {
    test("keeps nothing of the SignedInfo in the document but the CanonicalizationMethod", () => {
        const method = "<ds:CanonicalizationMethod><p>1<ds:Reference/></p></ds:CanonicalizationMethod>";
        const others = `2<ds:Reference>${method}</ds:Reference><CanonicalizationMethod/><ds:SignatureMethod/>`;
        const signedInfo = `<ds:SignedInfo>${others}${method}${others}</ds:SignedInfo>`;
        const finder = new SignatureFinder("only");
        parse(readSource(`<ds:Signature xmlns:ds="${NAMESPACES.ds}">${signedInfo}<ds:SignatureValue/></ds:Signature>`), finder);
        const namesIn = ({ children }: Fragment): string[] => children.flatMap(child => [child.element.localName, ...namesIn(child)]);
        assert.deepEqual(namesIn(finder.find().signedInfo), ["CanonicalizationMethod", "p", "Reference"]);
    });
});
