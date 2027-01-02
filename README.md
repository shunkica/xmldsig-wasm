# xmldsig-wasm

Signs and verifies XML documents ([XMLDSig 1.1](https://www.w3.org/TR/xmldsig-core1/)) in Node.js and [browsers](#browsers). Also makes and
verifies the signatures of WS-Security, SAML and XAdES, if you supply their additional elements as XML.

- **Strict by default**: you always say which keys you trust. DTDs, malformed documents and RSA keys of less than 2048 bits are rejected,
  and so is SHA-1 when verifying.
- **Shows what was signed**: the result of verifying names each signed element, and reads its content for you.
- **Documents of any size in Node.js**: streams are signed, verified and canonicalized, and their signed content is read, without holding
  the document in memory.
- **Any key**: PEM, DER, a `KeyObject` or, in browsers, a `CryptoKey`. Or a function that asks a smart card, an HSM or a cloud service.
- **No dependencies**: the parser is libxml2 in WebAssembly, which can't access files or the network. TypeScript types are included.

Nobody outside the project has reviewed the code yet.

## Contents

- [Installation](#installation)
- [Quick start](#quick-start)
- [Signing](#signing), also for [WS-Security](#ws-security), [XAdES](#xades) and
  [receivers with other software](#if-other-software-verifies-the-signature)
- [Verifying](#verifying), also of [files outside of the document](#files-outside-of-the-document), and
  [using only what was signed](#use-only-what-was-signed)
- [Many documents with the same key](#many-documents-with-the-same-key)
- [Streams](#streams)
- [Worker threads](#worker-threads)
- [DTDs](#dtds)
- [Limits](#limits)
- [Browsers](#browsers)
- [What is supported](#what-is-supported)
- [Contributing](#contributing)

## Installation

```sh
npm install xmldsig-wasm
```

Requires Node.js 22 (22.23.4 or later), 24 (24.22.1 or later) or 26.12.1 and later, or a browser with WebAssembly SIMD and Web Crypto (Chrome
and Edge 115 or later).

The package is an ES module, which `require` can also load. For that, TypeScript needs `module` to be `node20` or `nodenext`. If you bundle an
application for Node.js, mark the package as external: it loads its WebAssembly module and its worker from files.

## Quick start

Make a key and a certificate to try it with:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=test" -days 30 -addext basicConstraints=critical,CA:FALSE \
    -keyout key.pem -out certificate.pem
```

```ts
import { readFileSync } from "node:fs";
import { requireSigned, signXml, verifyXml } from "xmldsig-wasm";

const privateKey = readFileSync("key.pem", "utf8");
const certificate = readFileSync("certificate.pem", "utf8");

const signed = signXml("<invoice><total>42</total></invoice>", {
    privateKey,
    keyInfo: { certificates: [certificate] }
});

const result = verifyXml(signed, { key: { trustedCertificates: [certificate] } });
// throws unless the signature is valid, and of an invoice
const [invoice] = requireSigned(result, [{ localName: "invoice", namespaceUri: null }]);
console.log(invoice.getSignedContent().toString()); // <invoice><total>42</total></invoice>
```

This signs the whole document. Use the option [`references`](#signing) to sign something else.

When verifying, always give `requireSigned` the elements that you expect: the same key may have signed other documents, such as a receipt.
[Take the data from the result](#use-only-what-was-signed), not from the document.

## Signing

`signXml(xml, options)` returns the document with the signature inserted, as a string. `xml` is a string, or bytes in UTF-8 or in
UTF-16 with a byte order mark. If you have the bytes, pass those: a large string with characters beyond ASCII can take several times as
long.

Only the signature and missing IDs are inserted. Everything else stays as it is, also the XML declaration, so write the returned string in the
encoding that the declaration names.

| Option               |                                                                                                                    |
| -------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `privateKey`         | RSA key of at least 2048 bits or EC key, as PEM, PKCS #8 in DER or a `KeyObject`                                   |
| `secret`             | for HMAC, instead of `privateKey`: bytes or a `KeyObject`                                                          |
| `publicKey`, `sign`  | instead of `privateKey`, if only a [device or service](#keys-on-smart-cards-in-hsms-and-in-the-cloud) can use that |
| `references`         | what to sign, see below                                                                                            |
| `location`           | where to put the signature, see below; by default at the end of the document element                               |
| `keyInfo`            | content of the KeyInfo, see below                                                                                  |
| `objects`            | `Object` elements: their content as XML, or `{ xml, id, mimeType, encoding }`                                      |
| `id`                 | `Id` of the signature                                                                                              |
| `signatureValueId`   | `Id` of the `SignatureValue`                                                                                       |
| `prefix`             | namespace prefix of the signature elements, such as `"ds"`; can't start with `xml`; none by default                |
| `signatureAlgorithm` | one of `SIGNATURE`; see below for the default                                                                      |
| `signedInfo`         | canonicalization of the SignedInfo element, see below                                                              |
| `idAttributes`       | attributes that hold the [IDs](#ids) of the document; needed to sign an element, but not the whole document        |
| `allowDtd`           | see [DTDs](#dtds)                                                                                                  |
| `limits`             | what is rejected as too much, see [Limits](#limits)                                                                |

Each of the `references` has:

| Option                |                                                                                                                            |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `target`              | `"document"` (`URI=""`), or an element: `"root"`, `{ id }`, `{ localName, namespaceUri }`, `{ path }`, see [Names](#names) |
| `transforms`          | any of `TRANSFORM`, in order, see below; also [XPath](#leaving-out-elements-with-xpath)                                    |
| `digestAlgorithm`     | one of `DIGEST`; SHA-256 by default                                                                                        |
| `inclusiveNamespaces` | PrefixList for exclusive canonicalization                                                                                  |
| `id`, `type`          | attributes of the `Reference`                                                                                              |
| `uri`                 | `""` or `null`, for an element without an ID, see [below](#references-with-an-empty-uri-or-none)                           |

- `transforms` are exclusive C14N by default, for `"document"` and `"root"` after `ENVELOPED_SIGNATURE`. If you give your own, begin with
  `ENVELOPED_SIGNATURE` for any target that contains the signature, and end with a canonicalization. Without one, and without `BASE64`,
  C14N 1.0 applies.
- `signatureAlgorithm` uses SHA-256 by default, or SHA-384 for a key on P-384 and SHA-512 on P-521. An
  [RSASSA-PSS key](#what-is-supported) signs with RSA-PSS and its own hash.
- `signedInfo` is `{ canonicalizationAlgorithm, inclusiveNamespaces }`: one of `CANONICALIZATION`, by default exclusive C14N, and the
  PrefixList for that. Both only apply to the `SignedInfo` element. For what the references sign, use their `transforms`.
- `location` is `{ element, position }`: `"append"`, `"prepend"`, `"before"` or `"after"` an element. `element` is written like a `target`, and
  there has to be exactly one that matches, too.
- `keyInfo` can have `certificates`, [`x509Data`](#identifying-the-certificate) for what to write of them, `keyValue: true` for the public
  key (RSA, P-256, P-384 or P-521), `xml` for anything else, and an `id`. Each of the `certificates` is PEM, which can also have a whole
  chain, DER or an `X509Certificate`. One of them has to belong to the key that signs, otherwise signing throws an error. That isn't checked
  with a `secret`, which no certificate is for.
- A target has to match exactly one element, which may also be in the `keyInfo` or `objects` of the new signature. An element of the
  document that has no ID gets a random one. If its schema doesn't allow an ID, use the target `"document"`.
- `keyInfo.xml` and `objects` are inserted as they are, so **escape the values that you put into them**. They can use the namespace
  prefixes that are declared where the signature goes, and the `prefix` of the signature. Elements in them that have neither a prefix nor an
  `xmlns` get the default namespace of that place: that of XMLDSig without a `prefix`, otherwise that of the document, if it has one. Write
  `xmlns=""` if they are to be in none.
- An `id` has to be an XML name without a colon, so it can't start with a digit.
- In TypeScript, write `satisfies SignOptions` or `as const` after options in a variable. Otherwise they don't compile.

### Names

Wherever you choose an element by its name, **say which namespace it is in**. `namespaceUri` can't be left out:

| `namespaceUri`  |                                                                                              |
| --------------- | -------------------------------------------------------------------------------------------- |
| a string        | the URI of the namespace, not the prefix                                                     |
| `null`          | no namespace; an element without a prefix is only in none if no `xmlns="…"` applies to it    |
| `ANY_NAMESPACE` | any namespace or none, if you can't know it; this constant is exported next to the functions |

```ts
import { ANY_NAMESPACE, signXml } from "xmldsig-wasm";

signXml(xml, { privateKey, location: { element: { localName: "Signatures", namespaceUri: ANY_NAMESPACE }, position: "append" } });
```

- If several elements match, that is always an error, and none of them is used. Give a [path](#paths) then.
- It is the same for the [ID attributes](#ids), and for `canonicalizeXml`. Only [`requireSigned`](#use-only-what-was-signed) doesn't accept
  `ANY_NAMESPACE`: the same name in another namespace is another element, which the signer may have meant as something else.

### Paths

Where a name alone matches several elements, use `{ path }`. Each element in it is directly in the one before, and the last one is the one that
you want. In SAML, for example, both the response and the assertion have an `Issuer`, and the signature goes after the right one:

```ts
const SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
const ASSERTION = { localName: "Assertion", namespaceUri: SAML };
const ISSUER = { localName: "Issuer", namespaceUri: SAML };

signXml(response, {
    privateKey,
    idAttributes: ["ID"],
    references: [{ target: ASSERTION, transforms: [TRANSFORM.ENVELOPED_SIGNATURE, TRANSFORM.EXCLUSIVE_C14N] }],
    location: { element: { path: [ASSERTION, ISSUER] }, position: "after" }
});
```

| The path starts with |                                                                                                            |
| -------------------- | ---------------------------------------------------------------------------------------------------------- |
| a name               | an element anywhere in the document, so you don't have to know what is around it                           |
| `{ id }`             | the only element with that ID                                                                              |
| `"document"`         | what is above the document element, so the path has all elements from the top: `["document", RESPONSE, …]` |

- For one of several elements with the same name in the same parent, add an `index`, from 0. The second `UBLExtension` of an invoice, which is
  `UBLExtension[2]` in XPath, is `{ localName: "UBLExtension", namespaceUri: EXT, index: 1 }`. Without an `index`, all of them match.
- **An `index` is only a position.** If an optional element before it is missing, it selects another one, and that is no error. Use a name or an
  ID instead if the format has one for what you want.
- The whole path has to match exactly one element, and an ID at the start can't be there twice. Otherwise it is an error.
- If someone else writes the document, start with `"document"`. Otherwise they can put the element somewhere else.
- The `path` of a signed element in a [result](#verifying) works too, as `{ path: ["document", ...reference.path] }`, but only if no other element
  has the same one: it has no `index`.
- To sign an element in the `keyInfo` or `objects` of the new signature, a path can start at its `Signature`, but not above it, and without an
  `index` for that.

### IDs

A signature refers to an element by its ID. Which attribute holds that depends on the format of the document, so there is no default: **look it
up in the specification or schema, and give it as `idAttributes`**, both for signing and for verifying. Only list what the format uses.

| Format                 | `idAttributes`                                                       |
| ---------------------- | -------------------------------------------------------------------- |
| SAML 2.0               | `["ID"]`                                                             |
| SAML 1.1               | `["AssertionID", "ResponseID"]`                                      |
| WS-Security            | `[{ localName: "Id", namespaceUri: NAMESPACES.wsu, prefix: "wsu" }]` |
| a format with `xml:id` | `[{ localName: "id", namespaceUri: NAMESPACES.xml }]`                |

A string is the name of an attribute without a namespace: `"Id"` is neither `ID` nor `wsu:Id`. Write one that is in a namespace as
`{ localName, namespaceUri, prefix }`, where the `prefix` is only for signing. For a message of the Croatian eFiskalizacija (F2), which has an
`efis:id`:

```ts
const efis = "http://www.porezna-uprava.gov.hr/fin/2024/types/eFiskalizacija";
const idAttributes = [{ localName: "id", namespaceUri: efis, prefix: "efis" }];

const signed = signXml(xml, { privateKey, references: [{ target: "root" }], keyInfo: { certificates: [certificate] }, idAttributes });
const result = verifyXml(signed, { key: { trustedCertificates: [certificate] }, idAttributes });
```

- When signing, the first one is added to an element that has no ID.
- `{ localName: "Id", namespaceUri: ANY_NAMESPACE }` finds an `Id` in any namespace or none. It is never added to an element: for that, the
  first one in a certain namespace, or in none, is used, and without one it is an error. So is an element to sign that has several such IDs.
- They are needed for any target other than `"document"`, because the signature refers to it by its ID, and wherever you choose an element by
  `{ id }`. Without them, signing throws an error, and a signature that refers to an element is invalid. A reference with an
  [empty `URI` or none](#references-with-an-empty-uri-or-none) needs no ID.
- You don't need them for the elements that have an `Id` by the schema of XMLDSig, such as `Object`, `KeyInfo` and `SignatureValue`, but not
  `X509Data`. You do for those of any other standard in the signature, such as `"Id"` for the `SignedProperties` of XAdES. If a signature
  that you verify may have that, list it as well, next to the ID attribute of the document: `[{ localName: "id", namespaceUri: efis }, "Id"]`.

### References with an empty URI or none

By the standard, a reference with `URI=""` is to the whole document, and one without a `URI` is to something that the receiver has to know. If
one of these is to a certain element instead, say which one, both for signing and for verifying:

```ts
// <message><header/><body/></message>
const header = { uri: "", target: { localName: "header", namespaceUri: null } } as const;
const body = { uri: null, target: { localName: "body", namespaceUri: null } } as const;

const signed = signXml(xml, { privateKey, references: [header, body], keyInfo: { certificates: [certificate] } });
const result = verifyXml(signed, { key: { trustedCertificates }, references: [header, body] });
```

- `uri` is `""`, or `null` for a reference without one. The `target` is [any element](#names), and has to match exactly one, or `"document"`.
  Unlike `"root"`, that also covers the processing instructions before and after the document element.
- When signing, the element needs no ID, and gets none. Only one reference can be without a `URI`, and if an empty one is to an element, no other
  reference can have that.
- The new signature counts as well: a `target` that it or anything in it would also match is an error, and an `index` has to be the one that the
  element has afterwards.
- When verifying, each one that you give has to be in the signature, and applies to all references with that `uri`. Still
  [use `requireSigned`](#use-only-what-was-signed), because a signature may cover only a part of the element. Without the option, `URI=""` is the
  whole document, and a reference without a `URI` is rejected.
- Other software can only verify such a signature if it has been told the same.

### Identifying the certificate

Some receivers already have your certificate, and only want to know which one it is. `keyInfo.x509Data` says what to write instead of it, or
next to it:

```ts
const signed = signXml(xml, { privateKey, keyInfo: { certificates: [certificate], x509Data: ["issuerSerial"] } });
```

| In `x509Data`    |                                                                                         |
| ---------------- | --------------------------------------------------------------------------------------- |
| `"certificate"`  | all of the `certificates`; the default                                                  |
| `"issuerSerial"` | the name of its issuer and its serial number, as an `X509IssuerSerial`                  |
| `"subjectKeyId"` | its SubjectKeyIdentifier, as an `X509SKI`; an error if the certificate doesn't have one |
| `"subjectName"`  | its name, as an `X509SubjectName`                                                       |

- All but `"certificate"` are for the first of the `certificates`, which has to belong to the key that signs then. Each can only be there once.
- Names are written as RFC 4514 says: `CN=Ana,O=Example,C=HR`. What that has no short name for, such as an e-mail address, is written as an OID
  and a value in hexadecimal.
- In WS-Security, this has to be in a `SecurityTokenReference`, so write that with `keyInfo.xml`.
- For how these signatures are verified, see [Where the key is read from](#verifying).

### Keys on smart cards, in HSMs and in the cloud

If only a device or service can use the private key, give a `sign` function, and the `publicKey` or certificate that belongs to it:

```ts
const signed = await signXmlAsync(xml, {
    publicKey: certificate,
    sign: async (data, { algorithm, hash }) => device.sign(data, hash),
    references,
    keyInfo: { certificates: [certificate] }
});
```

- `sign` gets the data to sign, and returns the signature value. The data isn't hashed yet: if the device or service wants the hash, compute
  it with `hash`, such as `"SHA-256"`. For RSA-PSS, use a salt as long as the hash.
- For ECDSA, return r and s concatenated. If the value is in DER (AWS KMS, Google Cloud KMS), set `dsaEncoding: "der"`.
- Signing fails if the value doesn't match the `publicKey`.
- In Node.js, use `signXmlAsync` or `signXmlStream`: `signXml` doesn't accept `sign`. In browsers, `signXml` does.

### WS-Security

```ts
signXml(xml, {
    privateKey,
    prefix: "ds",
    references: [
        { target: { localName: "Body", namespaceUri: "http://schemas.xmlsoap.org/soap/envelope/" } },
        { target: { localName: "Timestamp", namespaceUri: NAMESPACES.wsu } }
    ],
    keyInfo: { xml: securityTokenReference },
    location: { element: { localName: "Timestamp", namespaceUri: NAMESPACES.wsu }, position: "after" },
    idAttributes: [{ localName: "Id", namespaceUri: NAMESPACES.wsu, prefix: "wsu" }]
});
```

- Give the same `idAttributes` to verify the message.
- To sign a security token, use the ID of the `BinarySecurityToken`. The STR-Transform isn't supported, so signatures that cover the token
  through its `SecurityTokenReference` are rejected.

### XAdES

```ts
signXml(xml, {
    privateKey,
    prefix: "ds",
    id: signatureId,
    references: [
        { target: "root" },
        { target: { id: signedPropertiesId }, type: "http://uri.etsi.org/01903#SignedProperties" }
    ],
    keyInfo: { certificates: [certificate] },
    objects: [qualifyingProperties],
    idAttributes: ["Id"] // of the SignedProperties, and here also of the document element
});
```

`qualifyingProperties` is XML that you write. If the document has another ID attribute, put that first. Give the same `idAttributes` to verify
the signature.

Add the unsigned properties after signing. For a timestamp of the signature value, give that an `Id` with `signatureValueId`, and get what has
to be timestamped with `canonicalizeXml`:

```ts
const signed = signXml(xml, { ...options, signatureValueId });
const octets = canonicalizeXml(signed, { algorithm: CANONICALIZATION.EXCLUSIVE_C14N, element: { id: signatureValueId } });
const unsignedProperties = await requestTimestamp(octets); // yours: asks the timestamp service, and writes the UnsignedProperties
const stamped = signed.replace("</xades:QualifyingProperties>", end => unsignedProperties + end);
```

- The last line changes the first signature that has such properties. If there are several, add the timestamp to the right one.
- `canonicalizeXml(xml, { algorithm, element })` returns the canonical form of a document, or of the only element in it that matches,
  as a `Buffer`. Unlike in references, comments are kept if the algorithm does that. For a document that is large or that you don't
  trust, use [`canonicalizeXmlStream`](#streams).
- For a countersignature, use the target `{ id: signatureValueId }`, and put it into the `CounterSignature` element of the first signature.
- Verifying only checks the signature. Check yourself whether the properties name the right certificate, and whether timestamps and revocation
  data are valid.

### Signing a document that is signed already

**A new signature breaks an earlier one that covers the place where it goes**, such as one of the whole document, and so does an ID that is
added to an element there. `signXml` doesn't notice. The earlier one is only valid again if the verifier takes out both. To keep both valid
without that, do one of these, and add no ID to what an earlier one covers:

- Sign another element with each signature, and use `location` to put none of them into what another one covers.
- Leave out all signatures from each one with [XPath](#leaving-out-elements-with-xpath). The verifier needs `allowXPath` for that.
- Make the new one a countersignature: its target is the `signatureValueId` of the first one, and its `location` is in an `Object` of that.
  The first one needs the enveloped-signature transform.

### Leaving out elements with XPath

An XPath transform leaves out elements that have to stay changeable:

```ts
const transform = {
    algorithm: TRANSFORM.XPATH,
    xpath: "not(ancestor-or-self::ext:UBLExtensions)",
    namespaces: { ext: "urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2" }
};
const references: ReferenceOptions[] = [{ target: "document", transforms: [transform, TRANSFORM.EXCLUSIVE_C14N] }];
```

To sign, put XPath transforms before the canonicalization. If they leave out the place of the signature, you don't need `ENVELOPED_SIGNATURE`. Only
expressions that leave out whole elements by name or attribute are supported:

| Transform      | Expression                                                                                                                           |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `XPATH`        | `not(ancestor-or-self::x)`, `count(ancestor-or-self::x) = 0`, and several of these with `and`                                        |
|                | `not(ancestor-or-self::x or ancestor-or-self::y)`, also with <code>&#124;</code> instead of `or`                                     |
|                | <code>count(ancestor-or-self::x &#124; here()/ancestor::x[1]) > count(ancestor-or-self::x)</code>: only the `x` around the signature |
| `XPATH_FILTER` | `/descendant::x`, `//x`, `here()/ancestor::x[1]`, and several of these with <code>&#124;</code>; always with `Filter="subtract"`     |

- `x` is a name with or without a prefix. Without one, it is in no namespace, whatever the document declares. Except after `here()`,
  it can also have the conditions `[@a='v']`, `[local-name()='x']` and `[namespace-uri()='u']`, and be `*` if they name something.
- To sign with `here()`, the document can have only one `x`.
- To let several parties sign the same document independently, have everyone leave out all signatures:
  `{ algorithm: TRANSFORM.XPATH_FILTER, xpath: "/descendant::ds:Signature", namespaces: { ds: NAMESPACES.ds } }`.

**What is left out isn't protected**, so whoever verifies the signature has to [accept that](#what-was-left-out).

### If other software verifies the signature

Not all software accepts every valid signature. If you don't know what the receiver uses, keep to these rules:

- **Use exclusive C14N**, the default, also for `SignedInfo`. With C14N 1.0 and 1.1, `xml:*` attributes that are inherited, such as `xml:lang` and
  `xml:base`, may be digested in another way than the standard says. Signatures that were made that way are rejected here too.
- Use at most 30 references with at most 5 transforms each, and no SHA-1.
- Only use RSA-PSS if you know that the receiver supports it.
- For an EC key, include the certificate, and not only a `KeyValue`.
- If the receiver can't find a signed element, it has to be told which attribute is the [ID](#ids). The target `"document"` needs no ID.
- Don't put two canonicalizations after each other if both keep comments, or if the second one has `inclusiveNamespaces`.
- In XPath, only use `here()` if you know that the receiver allows it, and don't leave out an element that has a CDATA section next to text.
- Don't use names with characters that XML 1.0 only allows since its fifth edition, such as those beyond U+FFFF, or namespace URIs with `&` or
  with characters that a URI can't have, such as `š`.
- Avoid [DTDs](#dtds). If you need one, write a character beyond U+FFFF in an entity as a character reference, and don't use `&#13;` there.

## Verifying

`verifyXml(xml, options)` returns `{ valid: true, references, certificate, signatureAlgorithm }` or `{ valid: false, error }`. **Check
`valid`**, not the result itself: `if (verifyXml(xml, options))` is always true. It only throws if the arguments are unusable or `findKey`
fails.

`key` says who may have signed:

| `key`                            | Accepts                                                                                         |
| -------------------------------- | ----------------------------------------------------------------------------------------------- |
| `{ trustedCertificates }`        | the certificate in KeyInfo, if it is one of these or was issued directly by one of them (a CA)  |
| `{ trustedKeys }`                | the key in KeyInfo, in a certificate or a `KeyValue`, if it is one of these                     |
| `{ publicKey }`                  | this key, or that of this certificate; KeyInfo is ignored                                       |
| `{ secret }`                     | this HMAC secret; KeyInfo is ignored                                                            |
| `{ acceptAnyCertificate: true }` | any certificate in KeyInfo: shows that the document wasn't changed, but **not who signed it**   |
| `{ findKey }`                    | what this function returns, by what KeyInfo says; see [Looking up the key](#looking-up-the-key) |

**Choosing what to trust**

- You can combine `trustedCertificates` and `trustedKeys`. Write the certificates like those for signing; PEM can also be a bundle of CAs. One
  with a key that Node.js can't read, such as a key for GOST, never matches, but doesn't affect the others. In `trustedKeys`, PEM with several
  certificates gives the key of each.
- **A trusted certificate that is marked as a CA can issue others, with any name.** If you trust a CA, `valid` only means that somebody with a
  certificate from it has signed, so check in `result.certificate` who that was. `openssl req -x509` marks certificates that way unless
  you tell it otherwise, as in the [quick start](#quick-start). Check with `new X509Certificate(pem).ca`. To accept nothing but the
  certificates themselves, compare `result.certificate.raw` with them. If only their keys matter, and not when they expire, use
  `trustedKeys`.
- Add intermediate CAs to `trustedCertificates`: other certificates in KeyInfo aren't used to find a way to a CA.
- When a certificate is renewed, add the new one to `trustedCertificates`, even if it has the same key. With `trustedKeys`, the key is enough.
- What a CA has issued is only accepted while the CA's own certificate is valid. An RSA key of the CA needs at least 2048 bits. MD5 and older
  hashes in the CA's signature are never accepted, and SHA-1 only with `allowSha1Certificates`, also for the mask of RSASSA-PSS. None of
  this applies to a certificate that is itself one of the `trustedCertificates`.
- **Not checked:** revocation, the key usage of the signing certificate, name constraints of the CA, and unknown critical extensions.

**Where the key is read from**

- The certificate is read from `X509Data`, or from a `SecurityTokenReference` that has it in `X509Data` or a `KeyIdentifier`, or points to
  a `BinarySecurityToken`. If there are several, they are tried until one is accepted. If it isn't clear which token is meant, that is an
  error, but next to other certificates the token is only ignored.
- A `KeyValue` only counts if there is no certificate that can be read, not counting a token next to others. It is also accepted if it is
  the key of one of the `trustedCertificates`, but not if that is only its CA.
- Some signatures don't have the certificate, but only [identify](#identifying-the-certificate) it: by its serial number, its
  SubjectKeyIdentifier or a hash, in `X509Data` or a `SecurityTokenReference`. That finds one of the `trustedCertificates`, but not one that a
  trusted CA has issued, so you need the certificate of each signer. `trustedKeys` and `acceptAnyCertificate` don't work with these signatures.
- The name of the issuer next to a serial number is ignored, because it can be written in many ways. If several of the `trustedCertificates`
  have the number, they are tried in the same way. A `KeyName` or `X509SubjectName` finds none of them: use
  [`findKey`](#looking-up-the-key) for these.
- If PEM that you give has both a certificate and a key, only the certificate counts, also in `trustedKeys`.

**Using the certificate in the result**

- `certificate` is undefined if only the key is trusted, as with `trustedKeys` or a `publicKey` that isn't a certificate. **Don't rely on the
  names in the certificate in KeyInfo then**: anyone can make one with that key and any name.
- With `acceptAnyCertificate`, `certificate` is undefined too, and the one from KeyInfo is `unverifiedCertificate`. Don't rely on its names
  either.

**Validity period**

- It is checked for the certificate in KeyInfo and its CA, and for a certificate that you give as the `publicKey`.
- To verify an older document, say when they had to be valid: `{ trustedCertificates, validAt: receivedAt }`, with a `Date`. **Take it from
  your own records, not from the document**: whoever gets the key of an expired certificate can write any date. `checkValidity: false` turns
  the check off.
- Don't rely on it with `trustedKeys`: anyone can replace an expired certificate by another one with the same key, or by a `KeyValue`.

**Other options**

| Option                  |                                                                                                        |
| ----------------------- | ------------------------------------------------------------------------------------------------------ |
| `signature`             | `{ id }` or `{ index }`, from 0 in document order. By default, there has to be exactly one signature   |
| `idAttributes`          | attributes that hold the [IDs](#ids) of the document; needed if an element is signed by its ID         |
| `allowSha1`             | accept SHA-1 in signatures and digests                                                                 |
| `allowSha1Certificates` | accept certificates that a trusted CA signed with SHA-1                                                |
| `allowRsa1024`          | accept signatures by RSA keys of 1024 to 2047 bits, also those of a trusted CA; smaller ones never are |
| `allowDtd`              | see [DTDs](#dtds)                                                                                      |
| `limits`                | what is rejected as too much, see [Limits](#limits)                                                    |
| `allowXPath`            | see [What was left out](#what-was-left-out)                                                            |
| `references`            | what an [empty or missing `URI`](#references-with-an-empty-uri-or-none) stands for                     |
| `externalContent`       | see [Files outside of the document](#files-outside-of-the-document)                                    |

### Why a signature is invalid

`error` is an `XmlParseError` if the document, or a file in `externalContent`, is not well-formed or beyond a limit of libxml2, and otherwise
an `XmlSignatureError`. If it is `instanceof` that, its `code` is one of these, or undefined for anything else, such as what isn't supported or
not written as the standard says:

| `code`                 |                                                                                                                          |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `"NO_SIGNATURE"`       | the document isn't signed, or doesn't have the `signature` that you asked for                                            |
| `"SEVERAL_SIGNATURES"` | the option `signature` has to say which one to verify                                                                    |
| `"NOT_ALLOWED"`        | it needs an option: for SHA-1, a small RSA key, a DTD, XPath, a missing URI, a file outside of the document, or its size |
| `"NOT_SIGNED"`         | it doesn't cover all of `externalContent` or `references`                                                                |
| `"SIGNATURE_MISMATCH"` | the signature wasn't made with the key, or its `SignedInfo` was changed                                                  |
| `"UNTRUSTED_KEY"`      | the key isn't one that you trust, the signature of its CA is too weak, or `findKey` returned none                        |
| `"DIGEST_MISMATCH"`    | something that the signature covers was changed after it was signed                                                      |
| `"CERTIFICATE_PERIOD"` | the signing certificate or its CA has expired, or isn't valid yet; nothing else is wrong                                 |

- The last four are checked in this order. So `"CERTIFICATE_PERIOD"` means that the content wasn't changed, while those above
  `"DIGEST_MISMATCH"` say nothing about it.
- For a `"DIGEST_MISMATCH"`, check that you verify the bytes that you received. Usually the document was changed on its way: indented, parsed and
  written again, or converted to other line ends or another encoding. To compare with what other software has digested, use `canonicalizeXml`.
- **Anyone can write a part of the message**, because it can quote names and URIs of the document. Line breaks in them are escaped, and long
  messages are shortened, but characters such as `<` are kept.
- To accept only some algorithms, check `signatureAlgorithm`, and `digestAlgorithm` of each reference, in the valid result.

### Looking up the key

If the key depends on the document, such as on the sender of a message, `findKey` gets what KeyInfo says and returns any other `key`,
or `undefined` to reject the signature:

```ts
const result = await verifyXmlAsync(xml, {
    key: {
        async findKey({ keyNames, issuerSerials, subjectKeyIds, certificates }, signatureAlgorithm) {
            const partner = await partners.findByKeyName(keyNames[0]);
            return partner && { publicKey: partner.certificate };
        }
    }
});
```

- **Anyone can write a KeyInfo.** Use it to choose among keys that you already trust, and never return a certificate or key from it as
  it is.
- `publicKey` works with whatever is in KeyInfo. Return the certificate, not only its key, so that its validity period is checked.
  `trustedCertificates` needs the certificate, something that identifies it, or a `KeyValue` in the document, and not only a name.
- `issuerSerials` has `issuerName` and `serialNumber`, which is decimal, unlike that of an `X509Certificate`. `certificates` are in
  DER. There are also `subjectNames`, `thumbprints` (SHA-1 of the certificate), `digests` (other hashes of it, each with `algorithm` and
  `value`) and `keyValue`, a public key as a JSON Web Key.
- `certificates` has those in DER that `trustedCertificates` would try. What can't be read is left out. Expect that importing `certificates` and
  `keyValue` can fail, because they aren't checked.
- Of the security tokens, only a `BinarySecurityToken` that is a single certificate adds to `certificates`, and not a `UsernameToken`, a
  Kerberos ticket or a PkiPath. Its `ValueType` is ignored: what counts is how its content begins.
- To find the CA of one of the `certificates`, return `{ trustedCertificates }` and leave it to the library, or compare its `issuer` with the
  `subject` of the CA. **Don't call `checkIssued()`**: with a malicious certificate, it can take over 1 GB of memory.
- An error in `findKey` is thrown, and doesn't make the signature invalid.

### Documents with several signatures

Choose which one to verify with `listSignatures(xml)`, which returns the `index`, `id`, `path`, `signatureAlgorithm`, `references` and `keyInfo`
of each signature, and an `error` if one of the last three is malformed. Such a signature isn't always invalid, as `verifyXml` ignores the
`KeyInfo` if you give it a `publicKey` or `secret`. For a SAML response in which the assertion is signed, or also the response:

```ts
const isAssertion = ({ path: [response, assertion, ...more] }: VerifiedReference) =>
    response?.localName === "Response" &&
    assertion?.localName === "Assertion" &&
    assertion.namespaceUri === "urn:oasis:names:tc:SAML:2.0:assertion" &&
    more.length === 0;

const assertions = [];
for (const { index } of listSignatures(xml)) {
    const result = verifyXml(xml, { key, signature: { index }, idAttributes: ["ID"] });
    if (!result.valid) {
        throw result.error;
    }
    assertions.push(...result.references.filter(isAssertion));
}
if (assertions.length !== 1) {
    throw new Error(`The response has to have one signed assertion, not ${assertions.length}`);
}
const assertion = assertions[0].getSignedContent();
```

**Always check at the end that you have found what has to be signed.** If the response has no signature, or if the signed assertion was moved
to another place, the loop ends without an error. This example also rejects a response that is only signed as a whole.

**Nothing in the list is verified**, not even that a signature is valid. Take what you rely on from the result of `verifyXml`.
`listSignaturesStream` does the same without holding the document in memory.

### Files outside of the document

A signature can cover files that aren't in its document, as in the containers of ASiC and ODF. Give the bytes of each one, by the URI in its
`Reference`:

```ts
// files: what you have read from the container, by name
const result = verifyXml(files["META-INF/signatures0.xml"], {
    key: { trustedCertificates },
    externalContent: new Map([["contract.pdf", files["contract.pdf"]]])
});
```

- **Nothing is ever looked up**, neither files nor addresses. A signature with a reference to something that isn't in the `Map` is rejected.
- The URI has to be exactly as in the document: `my%20file.pdf` isn't decoded, and `./contract.pdf` is another one than `contract.pdf`.
  `listSignatures` returns the URIs. **Take the names from the container, not from the signature**: it could name any other file.
- **The signature has to cover all that you give**, otherwise it is rejected. So leave out what it doesn't have to cover, such as the
  `mimetype` in ASiC, which ODF signs, or what other signatures cover.
- **Go on with what `getSignedContent()` returns**, not with the file that you gave. With a canonicalization or base64, anyone can change the
  file without breaking the signature, such as by adding comments.
- The transforms can only be canonicalizations and base64. The documents that they read have the same limits as the signed one, and are only
  accepted with a DTD if you set `allowDtd`.
- Every result keeps a copy of the files in memory, also after `verifyXmlStream`.
- The `path` of such a reference is empty, so `requireSigned` doesn't find it: use the `uri`.
- Signing files outside of the document isn't supported, and neither are the relationship transforms of Office Open XML.

### Use only what was signed

**A valid signature only protects what it covers.** An attacker can move the signed element elsewhere in the document and put a
forged one in its place, and the signature stays valid. So take the data from the result, not from the document:

```ts
const idAttributes = [{ localName: "Id", namespaceUri: NAMESPACES.wsu }];
const result = verifyXml(xml, { key: { trustedCertificates }, idAttributes });
const [body] = requireSigned(result, [{ localName: "Body", namespaceUri: "http://schemas.xmlsoap.org/soap/envelope/" }]);
handleMessage(body.getSignedContent());
```

- Give `requireSigned` the names of the elements that have to be signed. It returns their references in the same order. It throws the error
  of an invalid result, and one with the `code` `"NOT_SIGNED"` unless exactly one reference signs an element with each of the names. The
  signature may have references to other elements too.
- For anything else, look at the `path` of the `references`. It has the names from the document element down to the signed element. The
  signature only covers the last of them. For the whole document, that is the document element.
- `getSignedContent()` returns the canonical XML that was digested, in UTF-8, and without an enveloped signature. It reads the document again,
  and fails if that has changed since it was verified. It can have comments if the reference has an XPointer or is to a file outside of the
  document, or after base64.
- After `verifyXml` and `verifyXmlAsync` it returns a `Buffer`, and the result keeps the document in memory. After
  [`verifyXmlStream`](#streams) it returns an `AsyncGenerator<Buffer>`.
- If you don't trust whoever signs, use `verifyXmlStream`, and stop at the size that you expect. The content can be much larger than the
  document: up to 100 MB and 50 times its size.
- With the base64 transform, the content is the decoded text of the element, whose name isn't signed. `path` is empty then, and
  `requireSigned` doesn't find it: use the `uri`.
- After exclusive canonicalization, a prefix in a value, as in `xsi:type="xsd:string"`, may have lost its declaration. Only namespaces that are
  used in the names of elements and attributes are kept.

### What was left out

A signature can [leave out elements with XPath](#leaving-out-elements-with-xpath). **Anyone can change what is in those, or add more of them.**
To accept that, set `allowXPath: true`, and tell `requireSigned` what may be missing. Neither is needed if only the signature itself is left
out.

```ts
const result = verifyXml(xml, { key: { trustedCertificates }, allowXPath: true, signature: { index: 0 } });
const [invoice] = requireSigned(result, [
    { localName: "invoice", namespaceUri: null, mayOmit: [{ localName: "Signature", namespaceUri: NAMESPACES.ds }] }
]);
```

The signed content doesn't have what was left out. `omitted` of each reference has the paths of that. If the document may have signatures of
other parties, as here, say with `signature` which one to verify.

## Many documents with the same key

Create a `Signer` or a `Verifier` once, when your application starts, and use it for all documents, also for several at the same time. The keys,
certificates and other options are only read when you create it.

```ts
import { Signer, Verifier } from "xmldsig-wasm";

const signer = new Signer({ privateKey, prefix: "ds", keyInfo: { certificates: [certificate] } });
const verifier = new Verifier({ key: { trustedCertificates } });

const signed = signer.signXml(xml, { references });
const result = verifier.verifyXml(signed);
```

The methods are `signXml`, `signXmlAsync` and `signXmlStream`, and `verifyXml`, `verifyXmlAsync` and `verifyXmlStream`. Give these options for
each document, and all others to the constructor:

- `Signer`: `references`, `location`, `id`, `signatureValueId`, `objects`, `keyInfo.id` and `keyInfo.xml`
- `Verifier`: `signature`, `references` and `externalContent`

An option that doesn't exist, or that is in the wrong place, is an error. It is only ignored if the options object inherits it, or is an
instance of a class of your own.

## Streams

`signXmlStream`, `verifyXmlStream` and `canonicalizeXmlStream` don't hold the document in memory. They take a function that opens a stream
of it. To sign and to verify, it is read twice.

```ts
import { createReadStream, createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";
import { CANONICALIZATION, canonicalizeXmlStream, requireSigned, signXmlStream, verifyXmlStream } from "xmldsig-wasm";

await pipeline(
    signXmlStream(() => createReadStream("invoice.xml"), options),
    createWriteStream("signed.xml")
);
const result = await verifyXmlStream(() => createReadStream("signed.xml"), { key: { trustedCertificates } });
const [invoice] = requireSigned(result, [{ localName: "invoice", namespaceUri: null }]);
// reads the document once more
await pipeline(invoice.getSignedContent(), createWriteStream("content.xml"));

await pipeline(
    canonicalizeXmlStream(() => createReadStream("invoice.xml"), { algorithm: CANONICALIZATION.EXCLUSIVE_C14N }),
    createWriteStream("canonical.xml")
);
```

- The function has to open a new stream of the same bytes each time, or return a promise of it. Write a stream that can only be read once,
  such as an HTTP request, to a file first.
- The document must not change in between, which is not always noticed. If others can change the file, verify and use a copy.
- If the document can't be read, such as with `ENOENT`, `verifyXmlStream` throws the error of the stream.
- **Don't use signed content before you have all of it.** If the document has changed since it was verified, `getSignedContent()` only throws at
  the end, after it has already given you the content.
- `signXmlStream` and `canonicalizeXmlStream` only throw errors while you read the result, also those in the options. You can change the options
  after the call.
- Don't write the signed document over the one that is being read. If anything fails, delete what has been written.
- If you stop reading a result before its end, end the generator, as `break` in `for await` and `pipeline` do, so that its stream is closed.
- The stream has to be UTF-8.

## Worker threads

Signing and verifying block the thread that they run in. To avoid that, use a `WorkerPool`. Its methods `signXml`, `signXmlStream`,
`verifyXml` and `verifyXmlStream` run in worker threads, and always return a promise or a stream.

```ts
import { WorkerPool } from "xmldsig-wasm/pool";

const pool = new WorkerPool({ maxWorkers: 4 });

const signed = await pool.signXml(xml, options);
const result = await pool.verifyXml(signed, { key: { trustedCertificates } });

await pool.close();
```

- Create one pool for the whole process, with no more workers than CPU cores. For single small documents, the plain functions
  are faster.
- Import the types of its options and results, the errors and `requireSigned` from `xmldsig-wasm`.
- Give the `privateKey` as a `KeyObject`. PEM is parsed again for each document.
- `sign` and `findKey` can't be used in a pool.
- You can change the options and the document after the call, except for a document whose signed content you still want to read. Documents
  that wait for a worker take up memory.
- `getSignedContent()` also runs in a worker. After `verifyXml` it returns a `Promise<Buffer>`. After `verifyXmlStream` it returns an
  `AsyncGenerator<Buffer>`, and reads the document twice.
- A stream, also of signed content, occupies a worker until it has been read to the end or abandoned. So don't wait for one stream of a
  pool before you read another.
- Workers are kept until `close()`, which waits for pending jobs. Idle workers don't keep the process running.

## DTDs

Documents with a DTD are rejected, unless you set `allowDtd`. Only do that if your documents need it. What is signed then has the entities
replaced and the default attributes added. External subsets, external entities and parameter entities are always rejected, and nothing is ever
loaded.

- **Others may not be able to verify the signature**, because not all software reads the DTD. To avoid that, write out default attributes,
  replace entities and normalize the white space in attributes before signing
  ([section 7.1 of XMLDSig 1.1](https://www.w3.org/TR/xmldsig-core1/#sec-XML-1)). `signXml` doesn't do that for you.
- The signature doesn't cover the DTD itself, only what it adds to the signed elements. An attribute that the DTD declares as an ID isn't used
  as one: add it to `idAttributes`.
- When signing, neither the signature nor an added ID can go into an entity. A DTD that declares default attributes for an element of the new
  signature is rejected; use another `prefix` for the signature then.

## Limits

All functions that read a document reject what is over one of these limits. The option `limits` changes them:

```ts
const verifier = new Verifier({ key: { trustedCertificates }, limits: { maxSize: 5_000_000 } });
```

|                   | Default       |                                                                            |
| ----------------- | ------------- | -------------------------------------------------------------------------- |
| `maxSize`         | 1,000,000,000 | bytes of the document, as UTF-8 and without `externalContent`              |
| `maxReferences`   | 100           | references of a signature                                                  |
| `maxTransforms`   | 100           | transforms of a reference                                                  |
| `maxCertificates` | 20            | certificates in a KeyInfo, or entries of one kind that identify some       |
| `budget`          | `true`        | whether to reject what takes [too much work or memory](#what-is-supported) |

Lower them as you like, such as `maxSize` to that of the largest document that you expect. **We don't recommend raising any of them above its
default, or switching off the budget, except in tests**: they protect you from documents that are made to take too much time or memory. The
[limits of the parser](#what-is-supported) can't be changed.

## Browsers

Import from `xmldsig-wasm/browser`, also with a bundler: `xmldsig-wasm` is always the entry for Node.js. The page needs HTTPS or localhost. In
browsers, all functions that read XML return promises, also the methods of a `Signer` and a `Verifier`. Otherwise they work as the other
sections describe, except for the [keys and limits](#browser-keys-and-limits) below.

```ts
import { requireSigned, signXml, verifyXml } from "xmldsig-wasm/browser";

const { privateKey, publicKey } = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"]
);
const signed = await signXml("<invoice><total>42</total></invoice>", { privateKey });
const result = await verifyXml(signed, { key: { publicKey } });
const [invoice] = requireSigned(result, [{ localName: "invoice", namespaceUri: null }]);
console.log(new TextDecoder().decode(await invoice.getSignedContent()));
```

### Loading the module

The first operation fetches `libxml2.wasm` next to the JavaScript module. Without a bundler, serve the contents of `dist/`
together and import from `./dist/browser.js` in a module script.

If your bundler doesn't copy the Wasm asset, copy `node_modules/xmldsig-wasm/dist/libxml2.wasm` to your static assets and call `init`
before signing or verifying.

```ts
import { init } from "xmldsig-wasm/browser";

await init("/assets/libxml2.wasm");
```

`init` also accepts a `URL`, a `Uint8Array`, an `ArrayBuffer` or a compiled `WebAssembly.Module`. Only the first successful call counts: once
the module is loaded, another address does nothing. Calls made while it is being loaded share the result of that, even if it is an error, and
whatever their address is. The package exports the asset as `xmldsig-wasm/libxml2.wasm`. A module of another version of the package is an
error, so browsers must not use an old one from their cache.

With a Content Security Policy, `script-src` needs `'wasm-unsafe-eval'`, and `connect-src` has to allow the address of the module.

### Browser keys and limits

- For RSA and ECDSA, use a `CryptoKey` with the appropriate usage, or a PKCS#8 private key or SPKI public key as a PEM string
  or DER bytes. A PEM certificate also works as `publicKey`. For HMAC, give `secret` as bytes or an HMAC `CryptoKey`.
- The signature algorithm must match a `CryptoKey`, including the hash for RSA and HMAC, which is also the default for signing.
- `keyInfo.certificates` are PEM strings or DER bytes. With `keyInfo.keyValue`, a `CryptoKey` has to be extractable.
- The certificate in the result is DER bytes, and `getSignedContent()` returns a `Promise<Uint8Array>`.
- DSA and truncated HMACs aren't supported, and neither are RSASSA-PSS, Ed25519 and secp256k1 keys: when verifying, a certificate with one never
  matches, and what a CA with one has issued isn't accepted. The same applies to what a CA signed with RSASSA-PSS and SHA-1, or another hash
  for the mask. None of these affect the other certificates.
- To sign with RSA-PSS, `keyInfo.certificates` can have a certificate that is only for RSASSA-PSS, but browsers can't verify with it.
- In KeyInfo, a certificate with such a key counts as one that can't be read, so a `KeyValue` next to it is used, unlike in Node.js. The two
  also differ in which malformed certificates they can read.
- A trusted certificate only counts as that of a CA if it is encoded strictly in DER.
- A `Signer` or a `Verifier` only imports its keys with the first document, so an unusable one may only be an error then,
  and so may `keyInfo.certificates` of which none belongs to the key.
- The document and the options are copied when you call a function, so you can change them while you wait for the result.
- [Streams](#streams) and `WorkerPool` are only in Node.js. Read a file or a response first, as bytes, so that its encoding is known:
  `new Uint8Array(await file.arrayBuffer())`.
- All that the references sign is held in memory. If that is more than 100 MB plus 4 times the size of the document and of
  `externalContent`, it is rejected as too complex. Digesting can take about three times as much for a moment, so on a server, limit how many
  documents from others you verify at once.
- XML parsing blocks the calling thread. For large documents, import the browser entry in a module worker.

## What is supported

|                  |                                                                                                                                                                                                                                                 |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Signatures       | RSA, RSA-PSS, ECDSA and HMAC with SHA-256, SHA-384 or SHA-512; RSA and HMAC with SHA-1; ECDSA and DSA with SHA-1 (only for verifying)                                                                                                           |
| Digests          | SHA-1, SHA-256, SHA-384, SHA-512                                                                                                                                                                                                                |
| Canonicalization | C14N 1.0, C14N 1.1 and exclusive C14N 1.0, all also with comments; `InclusiveNamespaces`                                                                                                                                                        |
| Transforms       | enveloped-signature, a subset of XPath and XPath Filter 2.0, any canonicalizations and base64; up to 100 for each reference                                                                                                                     |
| References       | the whole document, or an element by ID, also as an XPointer (only for verifying), or [as you say](#references-with-an-empty-uri-or-none); [files that you give](#files-outside-of-the-document) (only for verifying); up to 100                |
| KeyInfo          | `X509Certificate` (up to 20), `KeyValue` (RSA, EC, and DSA only for verifying), `SecurityTokenReference`, and [what identifies a certificate](#identifying-the-certificate); not `RetrievalMethod`, `KeyInfoReference` and `DEREncodedKeyValue` |

- Malformed documents are rejected, not repaired. So are those with another XML version than 1.0, and strings with half of a surrogate
  pair.
- Any other [XPath](#leaving-out-elements-with-xpath), XSLT, the STR-Transform, and XPointers other than `#xpointer(/)` and
  `#xpointer(id('x'))` are rejected.
- So is an XPath with a prefix whose declaration isn't signed. If other software signs that way, have it add the prefix to the `PrefixList` of
  the exclusive C14N of `SignedInfo`. Only for an element `Signature` is such a prefix accepted: it always stands for the namespace of XML
  signatures.
- References to the document or an element only include its comments if they have an XPointer and a canonicalization that keeps them. Signing
  never writes such references.
- When signing, only one canonicalization can follow enveloped-signature or XPath, and no base64, because not all verifiers accept anything
  else there. Verifying accepts it, and also XPath after a canonicalization, but not `here()`. An enveloped-signature
  transform after a canonicalization is only accepted if an XPath leaves out all signatures.
- The enveloped-signature transform has no effect on a reference to the `KeyInfo` or an `Object` of its own signature. Unlike in the standard,
  verifying digests the whole element, because some signers use it that way. On anything else inside the signature it leaves nothing, so that
  is rejected, and so is an XPath that does the same, on all of these. Signing rejects both.
- The references in a `Manifest` are not checked.
- Relative namespace URIs, such as `xmlns="ns"`, are rejected.
- Signature elements that are unknown or not in the order of the schema are rejected.
- RSA-PSS with parameters (`#rsa-pss`) is only verified, and only if they are the same as in an algorithm without them: the same hash
  function for the mask, and a salt as long as the hash.
- RSASSA-PSS keys (`rsa-pss` in `node:crypto`), which only Node.js supports, only work for RSA-PSS. If they are restricted, that has to be to
  the same hash function, also for the mask, and at most a salt as long as the hash. They can't be put into a `KeyValue`.
- An `ECDSAKeyValue` is only read with coordinates in base64, not in the form of RFC 4050.
- An HMAC that is truncated with `HMACOutputLength` needs at least half of its bits, and at least 80.
- Signature values that break the standard are rejected, such as ECDSA without leading zeros, and RSA without the NULL parameter of
  the hash algorithm.
- A tag, comment, processing instruction, CDATA section or DTD can have up to 10 MB. Text has no limit. Elements can be nested up to 256
  levels deep, including those of the signature. A namespace URI can have up to 2048 bytes, and a name 1000, or 200 if there is a DTD. A
  document can have up to 1,000,000,000 elements.
- A document that takes too much work is rejected as too complex. The limit is 100 million units, and 50 more for each byte that is read, where
  one unit is about a byte of canonical XML. Common documents of more than a few KB need 1 to 8 for each byte. Several references to the same
  content add up. Every machine accepts the same documents.
- What is read of signatures and security tokens may take about 100 MB in memory, and so may the names in a document. An `Object` doesn't
  count.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) says how to build and test the package. Please report vulnerabilities as [SECURITY.md](SECURITY.md)
describes, not in a public issue.

## License

MIT. The licenses of the software in the WebAssembly module are in [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES).
