// Signs and verifies with each function that can, and compares what they say.
import assert from "node:assert/strict";
import type { X509Certificate } from "node:crypto";
import { test } from "node:test";
import * as web from "../../src/browser.ts";
import { signXml, signXmlAsync, signXmlStream, verifyXml, verifyXmlAsync, verifyXmlStream } from "../../src/index.ts";
import type { SignOptions, VerifyOptions, VerifyResult } from "../../src/index.ts";
import { WorkerPool } from "../../src/pool.ts";
import { hmacKey } from "./by-hand.ts";
import { idAttributes, outcome, readAll, streamOf } from "./helpers.ts";

/** What any of the functions gives: they differ in how they give the signed content. */
export type AnyResult = VerifyResult<Uint8Array | Promise<Uint8Array> | AsyncIterable<Uint8Array>> | web.VerifyResult;

export const pool = new WorkerPool({ maxWorkers: 1 });

// otherwise the process of a test file wouldn't end
test.after(() => pool.close());

/** The ways to sign, with a key that all of them take. Browsers get the certificates in DER. */
export function waysToSign(xml: string, options: SignOptions): [name: string, run: () => Promise<string>][] {
    const certificates = options.keyInfo?.certificates?.map(certificate => new Uint8Array((certificate as X509Certificate).raw));
    const forWeb = { ...options, keyInfo: options.keyInfo && { ...options.keyInfo, certificates } } as web.SignOptions;
    return [
        ["signXml", async () => signXml(xml, options)],
        ["signXmlAsync", () => signXmlAsync(xml, options)],
        ["signXmlStream", () => readAll(signXmlStream(streamOf(xml, 7), options))],
        ["WorkerPool", () => pool.signXml(xml, options)],
        ["in browsers", () => web.signXml(xml, forWeb)]
    ];
}

/** What all of them give. */
export const signEverywhere = (xml: string, options: SignOptions): Promise<string[]> => Promise.all(waysToSign(xml, options).map(([, run]) => run()));

/** What each function for Node.js gives. A pool can't look up keys. */
export const nodeResultsOf = async (xml: string, options: VerifyOptions) => [
    verifyXml(xml, options),
    verifyXml(Buffer.from(xml), options),
    await verifyXmlAsync(xml, options),
    await verifyXmlStream(streamOf(xml, 7), options),
    ...("findKey" in options.key ? [] : [await pool.verifyXml(xml, options), await pool.verifyXmlStream(streamOf(xml, 100), options)])
];

/** Also what the browser entry gives, so the key has to be one that both take. */
export const resultsOf = async (xml: string, options: VerifyOptions): Promise<AnyResult[]> => [
    ...(await nodeResultsOf(xml, options)),
    await web.verifyXml(xml, options as web.VerifyOptions)
];

export async function readContent(reference: { getSignedContent(): Uint8Array | Promise<Uint8Array> | AsyncIterable<Uint8Array> }): Promise<string> {
    const content = await reference.getSignedContent();
    return content instanceof Uint8Array ? Buffer.from(content).toString() : readAll(content);
}

/**
 * Verifies a signature in every way, which has to give the same.
 *
 * @param options default for the key: `hmacKey`
 * @returns the references with their content, or the error
 */
export async function verifyEverywhere(
    xml: string,
    options: Partial<VerifyOptions> = {}
): Promise<{ uri: string | undefined; names: string[]; content: string }[] | string> {
    const read = async (result: AnyResult) => {
        if (!result.valid) {
            return result.error.message;
        }
        return Promise.all(
            result.references.map(async reference => ({
                uri: reference.uri,
                names: reference.path.map(({ localName }) => localName),
                content: await readContent(reference)
            }))
        );
    };
    const [first, ...others] = await resultsOf(xml, { key: hmacKey, idAttributes, ...options });
    const expected = await read(first);
    for (const result of others) {
        assert.deepEqual(await read(result), expected);
    }
    return expected;
}

/** The outcome in memory, in a stream and in browsers. */
export async function outcomes(
    xml: string,
    key: web.KeySource,
    options: Omit<web.VerifyOptions, "key"> = {},
    chunkSize = 100
): Promise<(string[] | string)[]> {
    const all = { idAttributes, ...options, key } as VerifyOptions & web.VerifyOptions;
    const results = [verifyXml(xml, all), await verifyXmlStream(streamOf(xml, chunkSize), all), await web.verifyXml(xml, all)];
    return results.map(result => outcome(result as VerifyResult<unknown>));
}

/** The option externalContent for these URIs. */
export const external = (entries: Record<string, string | Uint8Array>): Pick<VerifyOptions, "externalContent"> => ({
    externalContent: new Map(Object.entries(entries).map(([uri, content]) => [uri, Buffer.from(content as string)]))
});
