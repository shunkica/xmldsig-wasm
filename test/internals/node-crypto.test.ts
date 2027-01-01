// src/node-crypto.ts: what it calls node:crypto with.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { syncBuiltinESMExports } from "node:module";
import { test } from "node:test";
import { DIGEST, SIGNATURE, signXml } from "../../src/index.ts";
import { rootReferences as references, secret, signerCertificate, signerKey, verify, idAttributes } from "../support/helpers.ts";

// replaces functions of node:crypto for the whole process, so no other test may run at the same time
test("uses traditional Node hash names for reference digests, signatures and HMACs", context => {
    const hash = context.mock.method(crypto, "createHash");
    const hmac = context.mock.method(crypto, "createHmac");
    const signing = context.mock.method(crypto, "sign");
    const verifying = context.mock.method(crypto, "verify");
    syncBuiltinESMExports();
    try {
        const options = { references: references.map(reference => ({ ...reference, digestAlgorithm: DIGEST.SHA512 })), idAttributes };
        const rsa = signXml("<r/>", { ...options, privateKey: signerKey });
        assert.deepEqual(verify(rsa, { publicKey: signerCertificate }), ["r"]);
        const mac = signXml("<r/>", { ...options, secret, signatureAlgorithm: SIGNATURE.HMAC_SHA1 });
        assert.deepEqual(verify(mac, { secret }, { allowSha1: true }), ["r"]);
        assert.deepEqual(
            hash.mock.calls.map(call => call.arguments[0]),
            Array(4).fill("sha512")
        );
        assert.deepEqual(
            hmac.mock.calls.map(call => call.arguments[0]),
            ["sha1", "sha1"]
        );
        assert.equal(signing.mock.calls[0].arguments[0], "sha256");
        assert.equal(verifying.mock.calls[0].arguments[0], "sha256");
    } finally {
        context.mock.restoreAll();
        syncBuiltinESMExports();
    }
});
