// src/errors.ts, for what is thrown that isn't an error of this library, or no error at all.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { errorIn, packError, toError, unpackError } from "../../src/errors.ts";
import { useOption } from "../../src/snapshot.ts";

describe("errors of others", () => {
    test("only adds what an error is about to those of this library", () => {
        const error = new RangeError("Invalid array length");
        assert.equal(errorIn("The reference", error), error);
    });

    test("makes an error of anything else that is thrown", () => {
        assert.deepEqual(toError("no key"), new Error("no key"));
        assert.deepEqual(toError(undefined), new Error("undefined"));
    });

    test("names the type of an error without a message, which browsers have", () => {
        const fail = () => {
            throw new DOMException("", "DataError");
        };
        assert.throws(() => useOption("secret", "", fail), new TypeError("secret can't be used: DataError"));
    });

    test("sends anything to another thread", () => {
        const cause = { status: 404 };
        for (const thrown of ["no key", undefined, cause, new Error("no key", { cause }), new Error("no key", { cause: "status 404" })]) {
            assert.deepEqual(unpackError(structuredClone(packError(thrown))), thrown);
        }
    });
});
