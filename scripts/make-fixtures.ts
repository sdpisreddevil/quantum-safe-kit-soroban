// Writes ML-DSA signatures made in JavaScript for the Rust tests to verify.
// Keys are random and discarded: only public key, message and signature are kept.
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const context = new TextEncoder().encode("qsk:auth:v1");
const dir = new URL("../test/fixtures/", import.meta.url);

for (const [name, scheme] of [["ml-dsa-65", ml_dsa65], ["ml-dsa-87", ml_dsa87]] as const) {
  const { publicKey, secretKey } = scheme.keygen();
  const message = randomBytes(32);
  writeFileSync(new URL(`${name}.pk`, dir), publicKey);
  writeFileSync(new URL(`${name}.msg`, dir), message);
  writeFileSync(new URL(`${name}.sig`, dir), scheme.sign(message, secretKey, { context }));
}
