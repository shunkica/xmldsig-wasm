// getSignedContent(): the octets that a reference of a valid signature covers.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { CANONICALIZATION, signXml, TRANSFORM, Verifier, verifyXml, verifyXmlStream } from "../../src/index.ts";
import type { SignOptions, VerifyOptions, XmlStream } from "../../src/index.ts";
import { soap } from "../support/documents.ts";
import { pool, readContent, verifyEverywhere } from "../support/everywhere.ts";
import type { AnyResult } from "../support/everywhere.ts";
import {
    canonicalForms,
    ENVELOPED_SIGNATURE,
    fixture,
    privateKey,
    publicPem,
    readAll,
    referencesOf,
    replace,
    sha256,
    signerCertificate,
    streamOf,
    trusted,
    withoutKeyInfo,
    idAttributes
} from "../support/helpers.ts";
import { observedAndSigned } from "../support/observed.ts";

const { BASE64, C14N } = TRANSFORM;

const key = { publicKey: signerCertificate };

/** What `getSignedContent` gives for each reference, however the document is verified. */
async function contentsOf(xml: string, options: Partial<VerifyOptions> = {}): Promise<string[]> {
    const references = await verifyEverywhere(xml, { ...options, key: { publicKey: publicPem } });
    return typeof references === "string" ? assert.fail(references) : references.map(({ content }) => content);
}

describe("the octets", () => {
    test("returns exactly what was signed", () => {
        const contents = (xml: string) => referencesOf(verifyXml(xml, trusted)).map(reference => reference.getSignedContent().toString());
        const [body, timestamp] = contents(soap);
        assert.equal(
            body,
            '<soapenv:Body xmlns:soapenc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" wsu:Id="id-1"><m:Ack xmlns:m="urn:m">Pošiljka zaprimljena</m:Ack></soapenv:Body>'
        );
        assert.match(timestamp, /^<wsu:Timestamp .*2026-01-01T00:00:00\.000Z<\/wsu:Created><\/wsu:Timestamp>$/);

        // also with a forged element next to the signed one
        const signedBody = /<soapenv:Body .*<\/soapenv:Body>/.exec(soap)![0];
        const forgedBody = signedBody.replace("zaprimljena", "odbijena").replace("id-1", "id-2");
        assert.deepEqual(contents(replace(soap, signedBody, `${forgedBody}<wrapper>${signedBody}</wrapper>`)), [body, timestamp]);
    });

    test("gives the same signed content however the document is verified", async () => {
        const algorithms = [CANONICALIZATION.C14N, CANONICALIZATION.C14N_11, CANONICALIZATION.EXCLUSIVE_C14N] as const;
        for (const [i, { xml, allowDtd, prefixes: inclusiveNamespaces, element }] of canonicalForms.entries()) {
            const options: SignOptions = {
                privateKey,
                idAttributes: ["n"],
                allowDtd,
                references: [
                    { target: "document", transforms: [ENVELOPED_SIGNATURE, algorithms[i % 3]], inclusiveNamespaces },
                    { target: { id: "o" }, transforms: [algorithms[i % 3], algorithms[(i + 1) % 3]], inclusiveNamespaces },
                    ...(element ? [{ target: { id: element }, transforms: [ENVELOPED_SIGNATURE, algorithms[i % 3]], inclusiveNamespaces }] : [])
                ],
                objects: ['<o xmlns:o="urn:o" n="o" xml:lang="hr"><o:o b="" a=""/></o>']
            };
            const signed = signXml(xml, options);
            const contents = await contentsOf(signed, { idAttributes: ["n"], allowDtd });
            assert.deepEqual(
                [...signed.matchAll(/<DigestValue>(.*?)</g)].map(([, digest]) => digest),
                contents.map(sha256),
                xml
            );
        }
        for (const name of ["interop-base64.xml", "interop-two-c14n.xml"]) {
            assert.equal((await contentsOf(fixture(name))).length, 1);
        }
        const long = `<r Id="1">${"š".repeat(50_000)}</r>`;
        assert.deepEqual(await contentsOf(signXml(long, withoutKeyInfo)), [long]);
        const empty = signXml('<r><a Id="a"/></r>', { privateKey, references: [{ target: { id: "a" }, transforms: [BASE64] }], idAttributes });
        assert.deepEqual(await contentsOf(empty), [""]);
    });

    test("doesn't show the method in a result, so that it can be compared, serialized and cloned", async () => {
        const signed = signXml('<r Id="1"/>', withoutKeyInfo);
        const result = verifyXml(signed, { key, idAttributes });
        const [reference] = referencesOf(result);
        assert.deepEqual(Object.keys(reference), ["uri", "type", "digestAlgorithm", "path", "omitted"]);
        assert.deepEqual(structuredClone(reference), reference);
        assert.deepEqual(await verifyXmlStream(streamOf(signed), { key, idAttributes }), result);
        const { getSignedContent } = reference;
        assert.equal(getSignedContent().toString(), '<r Id="1"></r>');
    });
});

describe("reading them from a stream", () => {
    test("only reads a stream while the content is being read", async () => {
        const block = Buffer.from(`<b>${"x".repeat(10_000)}</b>`);
        const { state, stream } = await observedAndSigned(1000, block);
        const [reference] = referencesOf(await verifyXmlStream(stream, { key, idAttributes }));
        assert.deepEqual([state.opened, state.closed], [2, 2]);

        const content = reference.getSignedContent();
        assert.equal(state.opened, 2);
        const { value } = await content.next();
        assert.ok(value instanceof Buffer && value.length > 0);
        assert.equal(state.opened, 3);
        assert.ok(state.read <= 3, `read ${state.read} blocks for the first chunk`);
        await content.return(undefined);
        assert.equal(state.closed, 3);

        // as often as wanted, also at the same time
        const [first, second] = await Promise.all([readAll(reference.getSignedContent()), readAll(reference.getSignedContent())]);
        assert.ok(first === second && first.length > 10_000_000);
        assert.deepEqual([state.opened, state.closed], [5, 5]);

        const [pooled] = referencesOf(await pool.verifyXmlStream(stream, { key, idAttributes }));
        assert.equal(await readAll(pooled.getSignedContent()), first);
    });

    test("lets go of a stream and a worker as soon as the content isn't read any more", async () => {
        const signed = signXml(`<r><a Id="a">${"x".repeat(1_000_000)}</a></r>`, {
            privateKey,
            references: [{ target: { id: "a" }, transforms: [C14N] }],
            idAttributes
        });
        let opened = 0;
        let resume = () => {};
        const stalled = new Promise<void>(resolve => (resume = resolve));
        const stream: XmlStream = async function* () {
            opened++;
            yield Buffer.from(signed);
            // the pass that gives the content is the fourth one
            if (opened === 4) {
                await stalled;
            }
        };
        const [reference] = referencesOf(await pool.verifyXmlStream(stream, { key, idAttributes }));
        for await (const chunk of reference.getSignedContent()) {
            assert.ok(chunk.length > 0);
            break;
        }
        assert.equal(opened, 4);
        // the document hasn't ended, but the only worker is free
        assert.ok((await pool.verifyXml(signed, { key, idAttributes })).valid);
        resume();
    });

    test("passes on an error that the reader throws into the content", async () => {
        const signed = streamOf(signXml('<r Id="1">text</r>', withoutKeyInfo));
        const [reference] = referencesOf(await verifyXmlStream(signed, { key, idAttributes }));
        const content = reference.getSignedContent();
        await content.next();
        const error = new Error("mine");
        await assert.rejects(content.throw(error), error);
    });
});

describe("changes since the document was verified", () => {
    test("notices that the document has changed since it was verified", async () => {
        const mismatch = { name: "XmlSignatureError", code: "DIGEST_MISMATCH" };
        const signed = signXml('<r Id="1">one<a/></r>', withoutKeyInfo);
        const other = signXml('<r Id="1">two<a/></r>', withoutKeyInfo);
        const changed = signed.replace("one", "two");
        /** Gives the second document from the given time on. */
        const switching = (after: number, second: string): XmlStream => {
            let count = 0;
            return () => streamOf(count++ < after ? signed : second)();
        };

        const bytes = Buffer.from(signed);
        const [inMemory] = referencesOf(verifyXml(bytes, { key, idAttributes }));
        bytes.write(changed);
        assert.throws(() => inMemory.getSignedContent(), mismatch);

        const [streamed] = referencesOf(await verifyXmlStream(switching(2, changed), { key, idAttributes }));
        const chunks: Buffer[] = [];
        await assert.rejects(async () => {
            for await (const chunk of streamed.getSignedContent()) {
                chunks.push(chunk);
            }
        }, mismatch);
        // the digest is only known at the end
        assert.equal(Buffer.concat(chunks).toString(), '<r Id="1">two<a></a></r>');
        const [longer] = referencesOf(await verifyXmlStream(switching(2, `${signed} `), { key, idAttributes }));
        await assert.rejects(readAll(longer.getSignedContent()), /didn't give the same document again/);

        // these are complete signatures, but not the one that was verified
        for (const [second, message] of [
            [changed, /was changed after it was signed/],
            [other, /was changed after it was verified/]
        ] as const) {
            const pooledBytes = Buffer.from(signed);
            const [pooled] = referencesOf(await pool.verifyXml(pooledBytes, { key, idAttributes }));
            pooledBytes.write(second);
            await assert.rejects(pooled.getSignedContent(), { ...mismatch, message });
            const [fromStream] = referencesOf(await pool.verifyXmlStream(switching(2, second), { key, idAttributes }));
            await assert.rejects(readAll(fromStream.getSignedContent()), { ...mismatch, message });
        }
    });

    test("reads the content of the signature that was verified, whatever happens to the options", async () => {
        const signed = signXml('<r><a Id="a">1</a><b Id="b">2</b></r>', {
            privateKey,
            id: "s1",
            references: [{ target: { id: "a" }, transforms: [C14N] }],
            idAttributes
        });
        const twice = signXml(signed, { privateKey, id: "s2", references: [{ target: { id: "b" }, transforms: [C14N] }], idAttributes });
        const verifier = new Verifier({ key, idAttributes });
        const ways: ((options: VerifyOptions) => AnyResult | Promise<AnyResult>)[] = [
            options => verifyXml(twice, options),
            ({ signature }) => verifier.verifyXml(twice, { signature }),
            options => verifyXmlStream(streamOf(twice), options),
            options => pool.verifyXml(twice, options),
            options => pool.verifyXmlStream(streamOf(twice), options)
        ];
        for (const verify of ways) {
            const signature = { id: "s2" };
            const idAttributes = ["Id"];
            const result = await verify({ key, signature, idAttributes });
            signature.id = "s1";
            idAttributes[0] = "x";
            assert.ok(result.valid);
            assert.equal(await readContent(result.references[0]), '<b Id="b">2</b>');
        }
    });
});
