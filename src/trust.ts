// Decides who may have signed: which keys KeyInfo gives, which of them are accepted, and which error is reported. Shared by Node.js and
// browsers, which only supply `KeyTools` for node:crypto and Web Crypto. Make all decisions here, not in those.
import { findDigestName, MIN_LEGACY_RSA_BITS, MIN_RSA_BITS, rejectSmallKey } from "./algorithms.ts";
import type { SignatureMethod } from "./algorithms.ts";
import type { Budget } from "./budget.ts";
import { equalBytes } from "./bytes.ts";
import { signatureMismatch, toError, XmlSignatureError } from "./errors.ts";
import { describeKeyInfo, KeyLookupError, noKeyFound, readIdentifiers, readKeySource, rejectValidityOptions } from "./key-info.ts";
import type { KeyInfoDetails, KeyOptions, KeyOptionsOrLookup, ValidityOptions } from "./key-info.ts";
import { qualifiedName } from "./parse.ts";
import { base64Content, CERTIFICATE_SIZE, certificateElements, childrenNamed, noKeyIn } from "./signature.ts";
import type { Fragment, IdentifierElements, SignatureFinder } from "./signature.ts";
import { useEach, useOption } from "./snapshot.ts";
import { DIGEST } from "./uris.ts";
import { brokenHashes, readCertificateIds } from "./x509.ts";
import type { CertificateIds } from "./x509.ts";

/** The fields of a certificate that are used, as in an X509Certificate of node:crypto. */
export interface CertificateFields {
    /** In DER. */
    readonly raw: Uint8Array;
    /** Only compared, so any form will do. An X509Certificate has undefined for an empty one, despite its type. */
    readonly subject: string;
    readonly issuer: string;
    /** Whether it says that it can issue others. */
    readonly ca: boolean;
    /** Dates that `timeOf` can read. */
    readonly validFrom: string;
    readonly validTo: string;
}

/** Web Crypto only gives promises. */
type Answer<Value> = Value | Promise<Value>;

/** What needs cryptography, or a type that only Node.js or only browsers have. */
export interface KeyTools<Key, Certificate extends CertificateFields> {
    /** @param bytes the content of an X509Certificate or a security token */
    readonly parseCertificate: (bytes: Uint8Array<ArrayBuffer>) => Certificate;
    /** Throws if the key isn't supported, unless `load` finds that out. */
    readonly keyOf: (certificate: Certificate) => Key;
    readonly readKeyValue: (element: Fragment) => Key;
    /** Fails if the key can't be used at all, which Web Crypto only finds out by importing it. */
    readonly load?: (key: Key) => Promise<unknown>;
    /** Whether the key made the signature, or why it can't be used with the algorithm. */
    readonly verify: (
        method: SignatureMethod,
        key: Key,
        data: Uint8Array<ArrayBuffer>,
        signature: Uint8Array<ArrayBuffer>
    ) => Answer<boolean | string>;
    /** Whether a key is the same as a `trusted` one, and that may be used with the algorithm. */
    readonly isSameKey: (key: Key, trusted: Key, algorithm: string) => Answer<boolean>;
    /** Size of the modulus of an RSA key, undefined for others. */
    readonly rsaBits: (key: Key) => Answer<number | undefined>;
    /** Whether the key made the signature of the certificate. */
    readonly isSignedBy: (certificate: Certificate, key: Key) => Answer<boolean>;
    /** A certificate in DER, which nobody else can change, unlike the `raw` of one that the caller has too. */
    readonly der: (certificate: Certificate) => Uint8Array<ArrayBuffer>;
    /** @param name such as "SHA-256" */
    readonly hash: (name: string, data: Uint8Array<ArrayBuffer>) => Answer<Uint8Array>;
}

/** Read what the option `key` can have. All of them throw if it is unusable. */
export interface KeyReaders<Key, Certificate extends CertificateFields, PublicKeyInput, SecretInput, CertificateInput> {
    /** With the certificate, if it was given as one. The key has to be that of the certificate then. */
    readonly readPublicKey: (input: PublicKeyInput) => { readonly key: Key; readonly certificate?: Certificate | undefined };
    /** Those that the keys in KeyInfo are compared with: one, or that of each certificate if PEM has several. */
    readonly readTrustedKeys: (input: PublicKeyInput) => Key[];
    readonly readSecret: (input: SecretInput) => Key;
    readonly readCertificates: (input: CertificateInput) => Certificate[];
}

/**
 * Yields each answer that can be a promise, and gets its value back. Use `run` to wait for the promises, or `runNow` where that isn't
 * possible.
 */
type Steps<Result> = Generator<unknown, Result, unknown>;

function* valueOf<Value>(answer: Answer<Value>): Steps<Value> {
    return (yield answer) as Value;
}

/** For `verifyXml` in Node.js, where only `findKey` can give a promise. */
export function runNow<Result>(steps: Steps<Result>): Result {
    let step = steps.next();
    while (!step.done) {
        const answer = step.value;
        if (isPromise(answer)) {
            // nobody else handles its error
            Promise.resolve(answer).catch(() => {});
            step = steps.throw(new TypeError("verifyXml can't wait for findKey; use verifyXmlAsync or verifyXmlStream"));
        } else {
            step = steps.next(answer);
        }
    }
    return step.value;
}

export async function run<Result>(steps: Steps<Result>): Promise<Result> {
    let step = steps.next();
    while (!step.done) {
        let answer: unknown;
        try {
            answer = await step.value;
        } catch (error) {
            step = steps.throw(error);
            continue;
        }
        step = steps.next(answer);
    }
    return step.value;
}

/** Takes any thenable. */
const isPromise = (value: unknown): value is Promise<unknown> => typeof (value as Promise<unknown> | undefined)?.then === "function";

/** Keys that are known without the document. */
type KnownTrust<Key, Certificate> = (
    | { readonly kind: "key"; readonly key: Key; readonly certificate?: Certificate | undefined }
    | {
          readonly kind: "trusted";
          readonly certificates: readonly Certificate[];
          /** Each with the name of the option that it is from, for errors. */
          readonly keys: readonly (readonly [name: string, key: Key])[];
      }
    | { readonly kind: "any" }
) & { readonly validity: ValidityOptions };

/** The option `key`, read once. */
export type Trust<Key, Certificate> =
    | KnownTrust<Key, Certificate>
    | {
          readonly kind: "lookup";
          /** Calls `findKey`, and reads what it returns. */
          readonly find: (details: KeyInfoDetails, algorithm: string) => Steps<KnownTrust<Key, Certificate> | undefined>;
      };

/** Reads the option `key`, and copies what the caller may change. Throws if it is unusable, but a `load` can still fail. */
export function readTrust<Key, Certificate extends CertificateFields, PublicKeyInput, SecretInput, CertificateInput>(
    option: KeyOptionsOrLookup<KeyOptions<PublicKeyInput, SecretInput, CertificateInput>>,
    readers: KeyReaders<Key, Certificate, PublicKeyInput, SecretInput, CertificateInput>
): Trust<Key, Certificate> {
    const source = readKeySource(option);
    const { findKey } = source;
    if (findKey === undefined) {
        return readKnownTrust(source, readers);
    }
    return {
        kind: "lookup",
        *find(details, algorithm) {
            const found = yield* valueOf(findKey(details, algorithm));
            return found && readKnownTrust(readKeySource(found), readers);
        }
    };
}

function readKnownTrust<Key, Certificate extends CertificateFields, PublicKeyInput, SecretInput, CertificateInput>(
    source: KeyOptionsOrLookup<KeyOptions<PublicKeyInput, SecretInput, CertificateInput>>,
    readers: KeyReaders<Key, Certificate, PublicKeyInput, SecretInput, CertificateInput>
): KnownTrust<Key, Certificate> {
    if (source.findKey !== undefined) {
        throw new TypeError("findKey can't return another findKey");
    }
    const { publicKey, secret, trustedCertificates, trustedKeys, acceptAnyCertificate, checkValidity, validAt } = source;
    const validity = { checkValidity, validAt };
    if (publicKey !== undefined) {
        const { key, certificate } = useOption("key.publicKey", publicKey, readers.readPublicKey);
        if (!certificate) {
            rejectValidityOptions(validity);
        }
        return { kind: "key", key, certificate, validity };
    }
    if (secret !== undefined) {
        return { kind: "key", key: useOption("key.secret", secret, readers.readSecret), validity };
    }
    if (acceptAnyCertificate === true) {
        return { kind: "any", validity };
    }
    if (trustedCertificates === undefined && trustedKeys === undefined) {
        throw new TypeError("key needs one of publicKey, secret, trustedCertificates, trustedKeys, findKey and acceptAnyCertificate: true");
    }
    const certificates = useEach("key.trustedCertificates", trustedCertificates, readers.readCertificates);
    const keys = (trustedKeys ?? []).flatMap((input, i) => {
        const name = `key.trustedKeys[${i}]`;
        return useOption(name, input, readers.readTrustedKeys).map(key => [name, key] as const);
    });
    if (certificates.length + keys.length === 0) {
        throw new TypeError("trustedCertificates and trustedKeys are empty, so no signature could be valid");
    }
    return { kind: "trusted", certificates, keys, validity };
}

/** Fails if a key in the option `key` can't be used. One of the `trustedCertificates` never matches then, which doesn't affect the others. */
export function* loadKeys<Key, Certificate extends CertificateFields>(
    trust: Trust<Key, Certificate>,
    { load }: KeyTools<Key, Certificate>
): Steps<void> {
    const trusted = trust.kind === "trusted" ? trust.keys : [];
    // loading a secret never fails
    const keys = trust.kind === "key" ? [["key.publicKey", trust.key] as const] : trusted;
    for (const [name, key] of load ? keys : []) {
        yield* valueOf(useOption(name, key, load!));
    }
}

/** A signature in a document whose references haven't been checked. */
interface Signed {
    readonly finder: SignatureFinder;
    readonly keyInfo: Fragment | undefined;
    readonly method: SignatureMethod;
    readonly data: Uint8Array<ArrayBuffer>;
    readonly signature: Uint8Array<ArrayBuffer>;
}

/** What the options accept, although it is weak. */
interface Weak {
    readonly allowSha1Certificates?: boolean | undefined;
    readonly allowRsa1024?: boolean | undefined;
}

/** Who made a signature, as far as the option `key` accepts it. */
export interface Signer<Certificate> {
    /** Undefined if nothing vouches for what a certificate says, even if its key is trusted. */
    readonly certificate?: Certificate | undefined;
    /** With `acceptAnyCertificate`. */
    readonly unverifiedCertificate?: Certificate | undefined;
    /**
     * That the certificate or its CA is outside its validity period. Throw it only after the digests have been checked: callers can rely on
     * nothing else being wrong then.
     */
    readonly problem?: XmlSignatureError | undefined;
}

/**
 * Finds out who made a signature. Throws if nobody did whom the option `key` accepts. An error of `findKey`, or of what it returned, is a
 * `KeyLookupError`.
 */
export function* findSigner<Key, Certificate extends CertificateFields>(
    trust: Trust<Key, Certificate>,
    signed: Signed,
    weak: Weak,
    tools: KeyTools<Key, Certificate>
): Steps<Signer<Certificate>> {
    const known = trust.kind === "lookup" ? yield* lookUp(trust.find, signed, tools) : trust;
    const { method, data, signature } = signed;
    const { candidates, hint = "" } = yield* readCandidates(known, signed, tools);
    const signers: (Signer<Certificate> & { readonly key: Key })[] = [];
    const failures: (false | string)[] = [];
    for (const candidate of candidates) {
        const answer = yield* valueOf(tools.verify(method, candidate.key, data, signature));
        if (answer === true) {
            const signer = { key: candidate.key, ...(yield* judge(candidate, known, method.algorithm, weak, tools)) };
            signers.push(signer);
            if (signer.certificate && !signer.problem) {
                // preferred to any other
                break;
            }
        } else {
            failures.push(answer);
        }
    }
    if (signers.length === 0) {
        const { message } = signatureMismatch(failures.includes(false) ? undefined : (failures[0] as string));
        throw signatureMismatch(message + hint);
    }
    // several certificates can have the key
    const signer =
        signers.find(({ problem, certificate }) => !problem && certificate) ??
        signers.find(({ problem }) => !problem) ??
        signers.find(({ problem }) => problem!.code === "CERTIFICATE_PERIOD");
    if (!signer) {
        throw signers[0].problem!;
    }
    rejectSmallKey(method, yield* valueOf(tools.rsaBits(signer.key)));
    const { key: _, ...accepted } = signer;
    return accepted;
}

function* lookUp<Key, Certificate extends CertificateFields>(
    find: (Trust<Key, Certificate> & { kind: "lookup" })["find"],
    { finder, keyInfo, method }: Signed,
    tools: KeyTools<Key, Certificate>
): Steps<KnownTrust<Key, Certificate>> {
    const details = describeKeyInfo(keyInfo, finder.budget, finder.tokens);
    // findKey may read them with OpenSSL
    finder.budget.keep(details.certificates.reduce((size, { length }) => size + length, 0) * CERTIFICATE_SIZE);
    let found: KnownTrust<Key, Certificate> | undefined;
    try {
        found = yield* find(details, method.algorithm);
        if (found) {
            yield* loadKeys(found, tools);
        }
    } catch (error) {
        throw new KeyLookupError(error);
    }
    if (!found) {
        throw noKeyFound();
    }
    return found;
}

/** A key that may have made the signature, and the certificate that it is from. */
interface Candidate<Key, Certificate> {
    readonly key: Key;
    readonly certificate?: Certificate | undefined;
    /** Whether the certificate is from `trustedCertificates`, so that it isn't looked for there again. */
    readonly isTrusted?: true;
}

interface Candidates<Key, Certificate> {
    readonly candidates: readonly Candidate<Key, Certificate>[];
    /** Why another certificate can't be read. */
    readonly unreadable?: Error | undefined;
}

/**
 * All certificates that KeyInfo has or refers to, which may be in any order (https://www.w3.org/TR/xmldsig-core1/#sec-X509Data). Without one, the
 * trusted ones that it identifies, and its KeyValue.
 *
 * @returns with a hint for the error if the signature is by none of them
 */
function* readCandidates<Key, Certificate extends CertificateFields>(
    trust: KnownTrust<Key, Certificate>,
    { keyInfo, finder, data, signature }: Signed,
    tools: KeyTools<Key, Certificate>
): Steps<{ readonly candidates: readonly Candidate<Key, Certificate>[]; readonly hint?: string }> {
    if (trust.kind === "key") {
        return { candidates: [trust] };
    }
    if (!keyInfo) {
        throw new XmlSignatureError("The signature has no KeyInfo");
    }
    const { elements, additional, identifiers, problem } = certificateElements(keyInfo, finder.tokens, finder.budget);
    const own = yield* readCertificates(elements, finder.budget, tools);
    const others = yield* readCertificates(additional, finder.budget, tools);
    // a token doesn't replace the following if KeyInfo has certificates that can't be read: it may be somebody else's
    const usesTrusted = own.candidates.length === 0 && trust.kind === "trusted";
    const identified: Identified<Key, Certificate> = usesTrusted
        ? yield* readIdentified(identifiers, trust.certificates, data.length + signature.length, finder.budget, tools)
        : { candidates: [] };
    const candidates = [...own.candidates, ...others.candidates, ...identified.candidates];
    const [keyValue] = usesTrusted ? childrenNamed(keyInfo, "KeyValue") : [];
    if (keyValue) {
        try {
            candidates.push(yield* readKeyValue(keyValue, tools));
        } catch (error) {
            if (candidates.length === 0) {
                throw error;
            }
        }
    }
    const unreadable = own.unreadable ?? others.unreadable;
    if (candidates.length === 0) {
        throw unreadable ?? identified.problem ?? problem ?? noKeyIn(keyInfo, usesTrusted ? "certificate or KeyValue" : "certificate");
    }
    // the certificate that can't be read may be the one of the signer
    const missing = unreadable ?? (identified.hint === undefined ? problem : undefined);
    return { candidates, hint: missing ? `. Another certificate in KeyInfo can't be read: ${missing.message}` : identified.hint };
}

interface Identified<Key, Certificate> {
    readonly candidates: readonly Candidate<Key, Certificate>[];
    /** Why there is none, if KeyInfo identifies any. */
    readonly problem?: XmlSignatureError | undefined;
    /** If there are any. */
    readonly hint?: string;
}

/**
 * The trusted certificates that KeyInfo identifies. That is only a hint, which anyone can write and which can also fit others: the signature
 * shows whether it is right. So the name of the issuer, which can be written in many ways, doesn't have to fit.
 *
 * @param work what it takes to verify with each of them: SignedInfo is hashed, and Web Crypto copies the signature value
 */
function* readIdentified<Key, Certificate extends CertificateFields>(
    identifiers: IdentifierElements,
    trusted: readonly Certificate[],
    work: number,
    budget: Budget,
    tools: KeyTools<Key, Certificate>
): Steps<Identified<Key, Certificate>> {
    const { issuerSerials, subjectKeyIds, thumbprints, digests } = readIdentifiers(identifiers, budget);
    const hashes = [...thumbprints.map(value => ({ algorithm: DIGEST.SHA1, value })), ...digests];
    const supported = hashes.flatMap(({ algorithm, value }) => {
        const name = findDigestName(algorithm);
        return name === undefined ? [] : [{ name, value }];
    });
    const names = [
        ...(issuerSerials.length > 0 ? ["serial number"] : []),
        ...(subjectKeyIds.length > 0 ? ["SubjectKeyIdentifier"] : []),
        ...(hashes.length > 0 ? ["hash"] : [])
    ].join(" and ");
    if (trusted.length === 0 || names === "") {
        return { candidates: [] };
    }
    const serialNumbers = issuerSerials.map(({ serialNumber }) => shortest(serialNumber));
    const candidates: (Candidate<Key, Certificate> & { readonly fits: number })[] = [];
    let problem = untrusted(`None of the trustedCertificates has the ${names} that KeyInfo identifies the certificate by`);
    for (const certificate of trusted) {
        const { serialNumber, subjectKeyId } = idsOf(certificate, tools);
        const fits = [
            serialNumber !== undefined && serialNumbers.includes(serialNumber),
            subjectKeyId !== undefined && subjectKeyIds.some(id => equalBytes(id, subjectKeyId)),
            yield* hasHash(certificate, supported, tools)
        ].filter(Boolean).length;
        if (fits > 0) {
            // any number of them can have the same serial number
            budget.spend(work);
            try {
                candidates.push({ key: yield* loadKeyOf(certificate, tools), certificate, isTrusted: true, fits });
            } catch (error) {
                problem = new XmlSignatureError(`The trusted certificate has a key that isn't supported: ${toError(error).message}`);
            }
        }
    }
    // the one that fits best is tried first: several can have the same key, and then usually also the same SubjectKeyIdentifier
    candidates.sort((a, b) => b.fits - a.fits);
    return candidates.length === 0
        ? { candidates, problem }
        : { candidates, hint: `. KeyInfo only has the ${names} of the certificate, so it may be another one than in trustedCertificates` };
}

/** A decimal number as `readCertificateIds` writes it. Not with BigInt, which takes quadratic time for one that has many digits. */
const shortest = (number: string) => number.replace(/^(?:\+|(-))?0*(?=\d)/, "$1").replace(/^-0$/, "0");

/** Throws if the key can't be used. */
function* loadKeyOf<Key, Certificate extends CertificateFields>(certificate: Certificate, tools: KeyTools<Key, Certificate>): Steps<Key> {
    const key = tools.keyOf(certificate);
    yield* valueOf(tools.load?.(key));
    return key;
}

type KnownIds = Partial<Pick<CertificateIds, "serialNumber" | "subjectKeyId">>;

// of the trusted certificates, which a Verifier compares with every document
const knownIds = new WeakMap<CertificateFields, KnownIds>();
const knownHashes = new WeakMap<CertificateFields, Map<string, Uint8Array>>();

/** Empty if they can't be read. */
function idsOf<Key, Certificate extends CertificateFields>(certificate: Certificate, { der }: KeyTools<Key, Certificate>): KnownIds {
    let found = knownIds.get(certificate);
    if (!found) {
        try {
            const { serialNumber, subjectKeyId } = readCertificateIds(der(certificate));
            // otherwise it would keep a copy of the whole certificate
            found = { serialNumber, subjectKeyId: subjectKeyId?.slice() };
        } catch {
            found = {};
        }
        knownIds.set(certificate, found);
    }
    return found;
}

function* hashOf<Key, Certificate extends CertificateFields>(
    certificate: Certificate,
    name: string,
    tools: KeyTools<Key, Certificate>
): Steps<Uint8Array> {
    const known = knownHashes.get(certificate) ?? new Map<string, Uint8Array>();
    knownHashes.set(certificate, known);
    const hash = known.get(name) ?? (yield* valueOf(tools.hash(name, tools.der(certificate))));
    known.set(name, hash);
    return hash;
}

/** @param hashes with the names of their algorithms */
function* hasHash<Key, Certificate extends CertificateFields>(
    certificate: Certificate,
    hashes: readonly { readonly name: string; readonly value: Uint8Array }[],
    tools: KeyTools<Key, Certificate>
): Steps<boolean> {
    for (const { name, value } of hashes) {
        if (equalBytes(value, yield* hashOf(certificate, name, tools))) {
            return true;
        }
    }
    return false;
}

/** @returns those that can be read, and why the first of the others can't, which may not matter */
function* readCertificates<Key, Certificate extends CertificateFields>(
    elements: readonly Fragment[],
    budget: Budget,
    tools: KeyTools<Key, Certificate>
): Steps<Candidates<Key, Certificate>> {
    const candidates: Candidate<Key, Certificate>[] = [];
    let unreadable: Error | undefined;
    for (const element of elements) {
        budget.keep(element.text.bytes.length * CERTIFICATE_SIZE);
        try {
            candidates.push(yield* readCertificate(element, tools));
        } catch (error) {
            unreadable ??= toError(error);
        }
    }
    return { candidates, unreadable };
}

function* readKeyValue<Key, Certificate extends CertificateFields>(
    element: Fragment,
    tools: KeyTools<Key, Certificate>
): Steps<Candidate<Key, Certificate>> {
    const key = tools.readKeyValue(element);
    try {
        yield* valueOf(tools.load?.(key));
    } catch (error) {
        throw new XmlSignatureError(`${qualifiedName(element.element)} is not a valid key: ${toError(error).message}`);
    }
    return { key };
}

function* readCertificate<Key, Certificate extends CertificateFields>(
    element: Fragment,
    tools: KeyTools<Key, Certificate>
): Steps<Candidate<Key, Certificate>> {
    const bytes = base64Content(element);
    let problem = "is not a certificate";
    try {
        const certificate = tools.parseCertificate(bytes);
        problem = "has a key that isn't supported";
        return { key: yield* loadKeyOf(certificate, tools), certificate };
    } catch (error) {
        throw new XmlSignatureError(`${qualifiedName(element.element)} ${problem}: ${toError(error).message}`);
    }
}

/** Whether a key is accepted that made the signature. @returns any problem, also other ones than those of a validity period */
function* judge<Key, Certificate extends CertificateFields>(
    { key, certificate, isTrusted }: Candidate<Key, Certificate>,
    trust: KnownTrust<Key, Certificate>,
    algorithm: string,
    weak: Weak,
    tools: KeyTools<Key, Certificate>
): Steps<Signer<Certificate>> {
    const { validity } = trust;
    const outdated = certificate && validityProblem(certificate, validity);
    if (trust.kind === "key") {
        return { certificate, problem: outdated };
    }
    if (trust.kind === "any") {
        return { unverifiedCertificate: certificate, problem: outdated };
    }
    const untrustedCertificate = certificate && !isTrusted ? yield* trustProblem(certificate, trust, weak, tools) : undefined;
    if (certificate && !untrustedCertificate) {
        return { certificate, problem: outdated };
    }
    for (const [, trusted] of trust.keys) {
        if (yield* valueOf(tools.isSameKey(key, trusted, algorithm))) {
            // without the certificate: anyone can make one with this key and any name
            return { problem: outdated };
        }
    }
    if (certificate) {
        return { problem: untrustedCertificate };
    }
    // a KeyValue
    let found: Signer<Certificate> | undefined;
    for (const trusted of trust.certificates) {
        if (yield* answersYes(() => tools.isSameKey(key, tools.keyOf(trusted), algorithm))) {
            const problem = validityProblem(trusted, validity);
            if (!problem) {
                return { certificate: trusted };
            }
            found ??= { certificate: trusted, problem };
        }
    }
    return found ?? { problem: untrusted("The signing key is not trusted") };
}

/**
 * For questions about one of the `trustedCertificates`. Also false if its key isn't supported, such as one for GOST: that shouldn't affect the
 * other certificates.
 */
function* answersYes(ask: () => Answer<boolean>): Steps<boolean> {
    try {
        return (yield* valueOf(ask())) === true;
    } catch {
        return false;
    }
}

/**
 * The time of a date in a certificate, or NaN if it can't be read. Takes the text, because only an X509Certificate also has validFromDate and
 * validToDate, and not a certificate in browsers.
 */
function timeOf(text: string): number {
    const date = new Date(text);
    // Date takes these years for 1950 to 2049
    const [, year] = / (\d{1,2}) GMT$/.exec(text) ?? [];
    return year === undefined ? date.getTime() : date.setUTCFullYear(Number(year), date.getUTCMonth(), date.getUTCDate());
}

/** Why a certificate is outside its validity period. Undefined if it isn't, or if that isn't to be checked. */
export function validityProblem(
    { validFrom, validTo }: Pick<CertificateFields, "validFrom" | "validTo">,
    { checkValidity, validAt }: ValidityOptions = {},
    name = "The signing certificate"
): XmlSignatureError | undefined {
    if (checkValidity === false) {
        return undefined;
    }
    const time = validAt?.getTime() ?? Date.now();
    const problem = (message: string) => new XmlSignatureError(message, { code: "CERTIFICATE_PERIOD" });
    // a date that can't be read fails both comparisons
    if (!(time <= timeOf(validTo))) {
        return problem(`${name} expired on ${validTo}`);
    }
    if (!(time >= timeOf(validFrom))) {
        return problem(`${name} is not valid before ${validFrom}`);
    }
    return undefined;
}

/**
 * Why a certificate isn't trusted, or undefined if it is one of the trusted ones, or was issued directly by a trusted CA. One with only
 * the same key isn't trusted: anyone can make a certificate with someone else's public key and any name.
 */
function* trustProblem<Key, Certificate extends CertificateFields>(
    certificate: Certificate,
    { certificates: trusted, validity }: KnownTrust<Key, Certificate> & { kind: "trusted" },
    weak: Weak,
    tools: KeyTools<Key, Certificate>
): Steps<XmlSignatureError | undefined> {
    // the signature of a certificate that is itself trusted doesn't matter
    if (trusted.some(other => equalBytes(tools.der(other), certificate.raw))) {
        return undefined;
    }
    const issuer = simplified(certificate.issuer);
    // several if a CA was renewed with the same key
    const problems: (XmlSignatureError | undefined)[] = [];
    for (const ca of trusted) {
        const mayBeIssuer = ca.ca && simplified(ca.subject) === issuer;
        if (mayBeIssuer && (yield* answersYes(() => tools.isSignedBy(certificate, tools.keyOf(ca))))) {
            const bits = yield* valueOf(tools.rsaBits(tools.keyOf(ca)));
            problems.push(issuerProblem(certificate, bits, weak) ?? validityProblem(ca, validity, "The CA of the signing certificate"));
        }
    }
    if (problems.length === 0) {
        return untrusted("The signing certificate is not trusted");
    }
    return problems.includes(undefined) ? undefined : problems[0];
}

/**
 * The same for names that differ only in case and white space, which Node.js escapes at the ends. Equal names don't prove anything: check the
 * signature. Don't use checkIssued() instead, which can take gigabytes of memory.
 */
const simplified = (name = "") => name.toLowerCase().replace(/[\\\s]+/g, "");

const untrusted = (message: string) => new XmlSignatureError(message, { code: "UNTRUSTED_KEY" });

/** Why the signature of a trusted CA is too weak. @param bits size of the CA's key if that is one for RSA */
function issuerProblem(
    { raw }: CertificateFields,
    bits: number | undefined,
    { allowSha1Certificates, allowRsa1024 }: Weak
): XmlSignatureError | undefined {
    if (bits !== undefined && bits < (allowRsa1024 ? MIN_LEGACY_RSA_BITS : MIN_RSA_BITS)) {
        const exception = bits >= MIN_LEGACY_RSA_BITS ? " unless allowRsa1024 is set" : "";
        return untrusted(`The CA of the signing certificate has an RSA key of ${bits} bits, which is not accepted${exception}`);
    }
    let hashes: string[];
    try {
        hashes = brokenHashes(raw);
    } catch {
        // OpenSSL also reads some encodings that aren't DER
        return untrusted("The signature algorithm of the signing certificate can't be read");
    }
    // first the one that no option allows
    const hash = hashes.find(name => name !== "SHA-1") ?? hashes[0];
    if (hash && !(hash === "SHA-1" && allowSha1Certificates)) {
        const exception = hash === "SHA-1" ? " and has to be allowed with allowSha1Certificates" : "";
        return untrusted(`The CA signed the signing certificate with ${hash}, which is broken${exception}`);
    }
    return undefined;
}
