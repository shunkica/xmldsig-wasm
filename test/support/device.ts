// Stands in for a smart card, an HSM or a cloud service.
import { constants, createPrivateKey, createPublicKey, sign } from "node:crypto";
import type { ExternalKey, SignatureRequest } from "../../src/index.ts";

export const nodeName = (hash: string) => hash.toLowerCase().replace("-", "");

/** A key that only a function can use. @param requests gets those to sign */
export function device(pem: string, dsaEncoding: "ieee-p1363" | "der" = "ieee-p1363", requests: SignatureRequest[] = []) {
    const key = createPrivateKey(pem);
    return {
        publicKey: createPublicKey(key),
        dsaEncoding,
        async sign(data: Uint8Array, request: SignatureRequest) {
            requests.push(request);
            await new Promise(resolve => setTimeout(resolve, 1));
            const padding = request.algorithm.includes("MGF1") ? constants.RSA_PKCS1_PSS_PADDING : undefined;
            return sign(nodeName(request.hash), data, { key, dsaEncoding, padding, saltLength: padding && constants.RSA_PSS_SALTLEN_DIGEST });
        }
    } satisfies ExternalKey;
}
