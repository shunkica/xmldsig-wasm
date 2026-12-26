export const NAMESPACES = {
    ds: "http://www.w3.org/2000/09/xmldsig#",
    dsig11: "http://www.w3.org/2009/xmldsig11#",
    dsigMore: "http://www.w3.org/2001/04/xmldsig-more#",
    dsigMore2007: "http://www.w3.org/2007/05/xmldsig-more#",
    ec: "http://www.w3.org/2001/10/xml-exc-c14n#",
    wsse: "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd",
    wsu: "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
    xml: "http://www.w3.org/XML/1998/namespace",
    xpathFilter: "http://www.w3.org/2002/06/xmldsig-filter2"
} as const;

export const CANONICALIZATION = {
    C14N: "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    C14N_WITH_COMMENTS: "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
    C14N_11: "http://www.w3.org/2006/12/xml-c14n11",
    C14N_11_WITH_COMMENTS: "http://www.w3.org/2006/12/xml-c14n11#WithComments",
    EXCLUSIVE_C14N: "http://www.w3.org/2001/10/xml-exc-c14n#",
    EXCLUSIVE_C14N_WITH_COMMENTS: "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
} as const;

export const TRANSFORM = {
    ENVELOPED_SIGNATURE: "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
    BASE64: "http://www.w3.org/2000/09/xmldsig#base64",
    XPATH: "http://www.w3.org/TR/1999/REC-xpath-19991116",
    XPATH_FILTER: NAMESPACES.xpathFilter,
    ...CANONICALIZATION
} as const;

export const DIGEST = {
    SHA1: "http://www.w3.org/2000/09/xmldsig#sha1",
    SHA256: "http://www.w3.org/2001/04/xmlenc#sha256",
    SHA384: "http://www.w3.org/2001/04/xmldsig-more#sha384",
    SHA512: "http://www.w3.org/2001/04/xmlenc#sha512"
} as const;

export const SIGNATURE = {
    RSA_SHA1: "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    RSA_SHA256: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    RSA_SHA384: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
    RSA_SHA512: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
    RSA_PSS_SHA256: "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
    RSA_PSS_SHA384: "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
    RSA_PSS_SHA512: "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
    /** Only for verifying. */
    ECDSA_SHA1: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1",
    ECDSA_SHA256: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    ECDSA_SHA384: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
    ECDSA_SHA512: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
    /** Only for verifying. */
    DSA_SHA1: "http://www.w3.org/2000/09/xmldsig#dsa-sha1",
    HMAC_SHA1: "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
    HMAC_SHA256: "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
    HMAC_SHA384: "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384",
    HMAC_SHA512: "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512"
} as const;

export type CanonicalizationUri = (typeof CANONICALIZATION)[keyof typeof CANONICALIZATION];
export type XPathTransformUri = typeof TRANSFORM.XPATH | typeof TRANSFORM.XPATH_FILTER;
/** The transforms without parameters of their own. */
export type TransformUri = Exclude<(typeof TRANSFORM)[keyof typeof TRANSFORM], XPathTransformUri>;
export type DigestUri = (typeof DIGEST)[keyof typeof DIGEST];
export type SignatureUri = (typeof SIGNATURE)[keyof typeof SIGNATURE];
