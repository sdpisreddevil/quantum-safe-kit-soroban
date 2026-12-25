import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";

type Vector = Record<"seed" | "sk" | "pk" | "eseed" | "ct" | "ss", string>;

const vectors: Vector[] = JSON.parse(
  readFileSync(new URL("vectors/x-wing.json", import.meta.url), "utf8"),
);
const bytes = (hex: string) => new Uint8Array(Buffer.from(hex, "hex"));
const hex = (value: Uint8Array) => Buffer.from(value).toString("hex");

test("noble's X-Wing matches the draft's test vectors", () => {
  assert.ok(vectors.length > 0);
  for (const vector of vectors) {
    const { publicKey, secretKey } = ml_kem768_x25519.keygen(bytes(vector.seed));
    assert.equal(hex(publicKey), vector.pk);
    assert.equal(hex(secretKey), vector.sk);

    const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey, bytes(vector.eseed));
    assert.equal(hex(cipherText), vector.ct);
    assert.equal(hex(sharedSecret), vector.ss);

    assert.equal(hex(ml_kem768_x25519.decapsulate(cipherText, secretKey)), vector.ss);
  }
});
