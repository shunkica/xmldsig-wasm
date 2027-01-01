// What java.test.ts and xmlsec.test.ts sign here, and give to other implementations.
import { generateKeyPairSync } from "node:crypto";
import { CANONICALIZATION, DIGEST, NAMESPACES, SIGNATURE, signXml, TRANSFORM } from "../../src/index.ts";
import type { ReferenceOptions, SignatureUri, SignOptions } from "../../src/index.ts";
import { idAttributes, privateKey, secret, SOAP, soapOptions, UBL, xadesOptions } from "../support/helpers.ts";

const { C14N, EXCLUSIVE_C14N } = CANONICALIZATION;
const { BASE64, ENVELOPED_SIGNATURE, XPATH, XPATH_FILTER } = TRANSFORM;
export const canonicalizations = Object.values(CANONICALIZATION);
export const keys = {
    "rsa": privateKey,
    "P-256": generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey,
    "P-384": generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey,
    "P-521": generateKeyPairSync("ec", { namedCurve: "P-521" }).privateKey
};
export type KeyName = keyof typeof keys | "hmac";
export const keyNames: KeyName[] = [...(Object.keys(keys) as KeyName[]), "hmac"];
type Transforms = ReferenceOptions["transforms"];

/** What to sign, and how. */
export interface Signing {
    options: Omit<SignOptions, "privateKey" | "secret">;
    /** Default: `DOCUMENT`. */
    xml?: string;
    /** Default: "rsa". */
    key?: KeyName;
}

const ds = { ds: NAMESPACES.ds };
const DOCUMENT = `<!-- a --><r xmlns="urn:r" xmlns:p="urn:p" xml:lang="hr"><a Id="a" p:z="1" b="&#9;&quot;"><!-- b --><p:b>š&amp;&#13;🚀</p:b><?c d?></a>
<b Id="b"><![CDATA[<x>]]></b><c/></r><!-- e -->`;
export const toA = (transforms: Transforms, more: Partial<ReferenceOptions> = {}): Signing["options"] => ({
    references: [{ target: { id: "a" }, transforms, ...more }]
});
export const withDtd = { ...toA([EXCLUSIVE_C14N]), allowDtd: true };
const toDocument = (transforms: Transforms): Signing["options"] => ({ references: [{ target: "document", transforms }] });

export const sign = ({ options, xml = DOCUMENT, key = "rsa" }: Signing): string =>
    signXml(xml, { idAttributes, ...options, ...(key === "hmac" ? { secret } : { privateKey: keys[key] }) });

export function randomFrom(seed: number) {
    // mulberry32
    const next = () => {
        seed = (seed + 0x6d2b79f5) | 0;
        let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
    };
    const below = (limit: number) => Math.floor(next() * limit);
    return { below, pick: <Item>(items: readonly Item[]): Item => items[below(items.length)] };
}
type Random = ReturnType<typeof randomFrom>;

/**
 * Each element has the Id "i" and its number.
 *
 * @param nestsXml whether any element can have xml:* attributes, and not only the document element. Java gets those wrong.
 */
export function randomDocument({ below, pick }: Random, nestsXml = false): { xml: string; count: number } {
    let count = 0;
    const text = () =>
        pick(["x", " ", "\n", "š", "🚀", "&#13;", "&#9;", "&amp;", "&lt;", "&gt;", '"', "'", "<!-- c -->", "<?p i?>", "<![CDATA[&<]]>"]);
    const element = (depth: number): string => {
        const id = count++;
        const prefix = pick(["", "", "p:", "q:"]);
        const declarations = ["p", "q", "unused"].filter(() => depth === 0 || below(4) === 0).map(name => ` xmlns:${name}="urn:${below(3)}/${name}"`);
        const byDefault = below(3) === 0 ? ` xmlns="${pick(["", "urn:0/p", "urn:d"])}"` : "";
        const attributes = ["b", "a", "p:b", "q:a"]
            .filter(() => below(3) === 0)
            .map(name => ` ${name}="${pick(["", "&#9;&#10;", "&quot;&lt;>", "š"])}"`);
        const inherited = depth === 0 || nestsXml ? pick(["", ' xml:lang="hr"', ' xml:space="preserve" xml:lang="en"']) : "";
        const children = Array.from({ length: 1 + below(5) }, () => (depth < 5 && below(5) < 2 ? element(depth + 1) : text())).join("");
        const name = `${prefix}${pick(["e", "f"])}`;
        return `<${name}${byDefault}${attributes.join("")} Id="i${id}"${inherited}${declarations.join("")}>${children}</${name}>`;
    };
    return { xml: element(0), count };
}

/** Random documents, each signed in a random way. @param nestsXml see randomDocument() */
export function randomSignings(nestsXml = false): Map<string, Signing> {
    const random = randomFrom(1);
    const signings = Array.from({ length: 300 }, (_, i): [string, Signing] => {
        const { xml, count } = randomDocument(random, nestsXml);
        const target = random.pick(["document", "root", { id: `i${random.below(count)}` }] as const);
        const transforms = [ENVELOPED_SIGNATURE, random.pick(canonicalizations)];
        const options: Signing["options"] = {
            references: [{ target, transforms, inclusiveNamespaces: random.pick([[], ["p", "#default"]]) }],
            location: { element: { id: `i${random.below(count)}` }, position: random.pick(["append", "prepend"]) },
            signedInfo: { canonicalizationAlgorithm: random.pick(canonicalizations) },
            prefix: random.pick([undefined, "ds", "p"])
        };
        return [`random document ${i}: ${xml}`, { options, xml }];
    });
    return new Map(signings);
}

/** What the others accept, by name. Only Java supports RSA-PSS. */
export function commonSignings(): Map<string, Signing> {
    const signings = new Map<string, Signing>();
    const add = (name: string, options: Signing["options"], more: Omit<Signing, "options"> = {}) => signings.set(name, { options, ...more });
    for (const signatureAlgorithm of Object.values(SIGNATURE).filter(uri => !uri.endsWith("sha1")) as Exclude<
        SignatureUri,
        typeof SIGNATURE.DSA_SHA1
    >[]) {
        for (const key of keyNames) {
            if (signatureAlgorithm.includes("hmac") === (key === "hmac") && signatureAlgorithm.includes("ecdsa") === key.startsWith("P-")) {
                add(`${signatureAlgorithm} ${key}`, { ...toA([EXCLUSIVE_C14N]), signatureAlgorithm }, { key });
            }
        }
    }
    for (const digestAlgorithm of [DIGEST.SHA256, DIGEST.SHA384, DIGEST.SHA512]) {
        add(digestAlgorithm, toA([EXCLUSIVE_C14N], { digestAlgorithm }));
    }
    for (const algorithm of canonicalizations) {
        for (const prefix of [undefined, "ds"]) {
            const name = `${algorithm} ${prefix}`;
            const location = { element: { id: "b" }, position: "append" } as const;
            add(`SignedInfo ${name}`, { ...toA([EXCLUSIVE_C14N]), signedInfo: { canonicalizationAlgorithm: algorithm }, prefix, location });
            add(`document ${name}`, { ...toDocument([ENVELOPED_SIGNATURE, algorithm]), prefix });
            add(`root ${name}`, { references: [{ target: "root", transforms: [ENVELOPED_SIGNATURE, algorithm] }], prefix });
            add(`element ${name}`, { ...toA([algorithm]), prefix });
            add(`twice ${name}`, { ...toA([algorithm, EXCLUSIVE_C14N]), prefix });
            const objects = [{ id: "o", xml: "<x xmlns=''><!-- y --></x>" }];
            add(`object ${name}`, { references: [{ target: { id: "o" }, transforms: [algorithm] }], objects, prefix });
        }
    }
    const inclusiveNamespaces = ["#default", "p", "none"];
    add("PrefixList", { ...toA([EXCLUSIVE_C14N], { inclusiveNamespaces }), signedInfo: { inclusiveNamespaces } });
    add("default transforms", toA([]));
    add("30 references", { references: Array(30).fill(toA([EXCLUSIVE_C14N]).references![0]) });
    add("5 transforms", toA(Array(5).fill(EXCLUSIVE_C14N)));
    for (const position of ["append", "prepend", "before", "after"] as const) {
        add(position, {
            ...toDocument([ENVELOPED_SIGNATURE, EXCLUSIVE_C14N]),
            location: { element: { localName: "c", namespaceUri: "urn:r" }, position }
        });
    }
    const encoded = `<r><a Id="a">${Buffer.from("<x>š<!-- --></x>").toString("base64")}</a></r>`;
    add("base64", toA([BASE64]), { xml: encoded });
    add("base64, canonicalized", toA([BASE64, C14N]), { xml: encoded });
    for (const [name, algorithm, xpath, namespaces] of [
        ["XPath", XPATH, "not(ancestor-or-self::ds:Signature)", ds],
        [
            "XPath with here()",
            XPATH,
            "count(ancestor-or-self::ds:Signature | here()/ancestor::ds:Signature[1]) > count(ancestor-or-self::ds:Signature)",
            ds
        ],
        ["XPath of another element", XPATH, "not(ancestor-or-self::ds:Signature or ancestor-or-self::r:b[@Id='b'])", { ...ds, r: "urn:r" }],
        ["Filter", XPATH_FILTER, "/descendant::ds:Signature", ds],
        ["Filter with here()", XPATH_FILTER, "here()/ancestor::ds:Signature[1]", ds]
    ] as const) {
        add(name, toDocument([{ algorithm, xpath, namespaces }, EXCLUSIVE_C14N]));
    }
    add("WS-Security", soapOptions, { xml: SOAP });
    add("XAdES", xadesOptions, { xml: UBL });
    return signings;
}
