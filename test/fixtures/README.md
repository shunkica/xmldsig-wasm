# Test fixtures

The private keys and certificates (`*.pem`) are throwaway ones, made for these tests. **Don't use them for anything else.**

The `interop-*.xml` documents have made-up content. This library didn't make their signatures.

`canonical-forms.json` has made-up documents, and canonical forms of them that this library didn't make.

`variants.json` has documents with less common forms of signatures. There are no private keys for them.

`xpath.json` has a made-up document, signed with XPath transforms, and what was digested. There is no private key for it.

## `w3c`

Test vectors from publications of the W3C, which are not covered by the license of xmldsig-wasm. The
[document license](https://www.w3.org/copyright/document-license/) of the W3C applies to those from its technical reports:

- `c14n-3.*`: examples of [Canonical XML 1.0](https://www.w3.org/TR/2001/REC-xml-c14n-20010315), W3C Recommendation.
  Copyright © 2001 W3C® (MIT, INRIA, Keio), All Rights Reserved.
- `c14n11/*`: [Test Cases for C14N 1.1 and XMLDSig Interoperability](https://www.w3.org/TR/xmldsig2ed-tests/), W3C Working Group Note.
  Copyright © 2008 W3C® (MIT, ERCIM, Keio), All Rights Reserved.
