// What takes too much work or memory.
import { verifyXmlStream } from "../../src/index.ts";
import type { ReferenceOptions, TransformUri, VerifyOptions } from "../../src/index.ts";
import { outcomes } from "./everywhere.ts";
import { idAttributes, outcome, publicPem, streamOf, verify } from "./helpers.ts";

export const tooComplex = /The document is too complex: it would take /;
export const tooMuchMemory = /it would take too much memory/;

/** Joins what `item` gives for each number. */
export const many = (count: number, item: (i: number) => string): string => Array.from({ length: count }, (_, i) => item(i)).join("");

export const nested = (depth: number, content = ""): string => "<a>".repeat(depth) + content + "</a>".repeat(depth);

export const manyNamespaces = (count: number, uri = (i: number) => `u:${i}`): string => many(count, i => ` xmlns:n${i}="${uri(i)}"`);

/** To the elements with the IDs "i0", "i1" and so on. */
export const referencesTo = (count: number, transforms: TransformUri[]): ReferenceOptions[] =>
    Array.from({ length: count }, (_, i) => ({ target: { id: `i${i}` }, transforms }));

/** The outcome in memory and in a stream. */
export const inMemoryAndStreamed = async (xml: string, key: VerifyOptions["key"], options: Partial<VerifyOptions> = {}) => [
    verify(xml, key, options),
    outcome(await verifyXmlStream(streamOf(xml), { idAttributes, ...options, key }))
];

/** Why a document is invalid, from each entry and as a stream. */
export const messagesOf = async (xml: string) => (await outcomes(xml, { publicKey: publicPem }, {}, 64 * 1024)) as string[];
