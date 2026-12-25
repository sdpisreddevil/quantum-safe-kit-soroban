// End-to-end check of the account contract on testnet. Every key is random,
// lives in memory only and is discarded when the script ends.
// Run `npm run build:contracts` first.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import {
  Address,
  Asset,
  authorizeEntry,
  humanizeEvents,
  Keypair,
  nativeToScVal,
  Networks,
  Operation,
  rpc,
  scValToNative,
  TransactionBuilder,
  xdr,
} from "@stellar/stellar-sdk";

const passphrase = Networks.TESTNET;
const server = new rpc.Server("https://soroban-testnet.stellar.org");
const encoder = new TextEncoder();
const AUTH_CONTEXT = encoder.encode("qsk:auth:v1");
const ROTATE_CONTEXT = encoder.encode("qsk:rotate:v1");
const XLM = Asset.native().contractId(passphrase);
/** The host's diagnostic for a signature that does not verify. */
const badSignature = (level: 65 | 87) => new RegExp(`failed verification","ML_DSA_${level}`);

const payer = Keypair.random();

function mlDsaKey(level: 65 | 87) {
  const scheme = level === 65 ? ml_dsa65 : ml_dsa87;
  const { publicKey, secretKey } = scheme.keygen();
  return {
    level,
    // The contract's `PublicKey` enum: [variant name, key bytes].
    scVal: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(`MlDsa${level}`), xdr.ScVal.scvBytes(publicKey)]),
    sign: (message: Uint8Array, context: Uint8Array) => scheme.sign(message, secretKey, { context }),
  };
}
type Key = ReturnType<typeof mlDsaKey>;

async function build(operation: xdr.Operation) {
  const source = await server.getAccount(payer.publicKey());
  return new TransactionBuilder(source, { fee: "100000", networkPassphrase: passphrase })
    .addOperation(operation)
    .setTimeout(120)
    .build();
}

async function simulate(operation: xdr.Operation) {
  const tx = await build(operation);
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    // The error line is generic; the diagnostic events say why the host stopped.
    const why = JSON.stringify(humanizeEvents(sim.events), (_, v) => (typeof v === "bigint" ? `${v}` : v));
    throw new Error(`simulation failed: ${sim.error}\n${why}`);
  }
  return { tx, sim };
}

async function submit(tx: Awaited<ReturnType<typeof build>>, sim: rpc.Api.SimulateTransactionSuccessResponse) {
  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(payer);
  const sent = await server.sendTransaction(prepared);
  assert.equal(sent.status, "PENDING", `not accepted: ${sent.errorResult?.toXdr("base64")}`);
  const done = await server.pollTransaction(sent.hash, { attempts: 30 });
  if (done.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`transaction ${sent.hash} ended as ${done.status}`);
  }
  return {
    hash: sent.hash,
    done,
    instructions: sim.transactionData.build().resources.instructions,
    feeStroops: done.resultXdr.feeCharged,
    bytes: prepared.toEnvelope().toXdr().length,
  };
}

/** A call that needs no signature other than the payer's. */
async function send(operation: xdr.Operation) {
  const { tx, sim } = await simulate(operation);
  return submit(tx, sim);
}

/**
 * A call that an ML-DSA account must authorise. The first simulation only finds
 * what to sign; it does not run `__check_auth`. The second runs it with the
 * signature attached, which is what gives the real resource numbers.
 */
async function sendAsAccount(contract: string, method: string, args: xdr.ScVal[], key: Key) {
  const invoke = (auth?: xdr.SorobanAuthorizationEntry[]) =>
    Operation.invokeContractFunction({ contract, function: method, args, auth });

  const recording = await simulate(invoke());
  const validUntil = (await server.getLatestLedger()).sequence + 60;
  const entries = recording.sim.result?.auth ?? [];
  assert.equal(entries.length, 1, "expected one authorisation entry");
  const auth = await Promise.all(
    entries.map((entry) =>
      authorizeEntry(
        entry,
        async (_preimage, payload) => ({
          signatureScVal: xdr.ScVal.scvBytes(key.sign(payload, AUTH_CONTEXT)),
        }),
        validUntil,
        passphrase,
      ),
    ),
  );

  const enforcing = await simulate(invoke(auth));
  const result = await submit(enforcing.tx, enforcing.sim);
  return { ...result, recordingInstructions: recording.sim.transactionData.build().resources.instructions };
}

async function deploy(wasmHash: Uint8Array, signingKey: Key) {
  const { publicKey } = ml_kem768_x25519.keygen();
  const result = await send(
    Operation.createCustomContract({
      address: new Address(payer.publicKey()),
      wasmHash,
      constructorArgs: [signingKey.scVal, xdr.ScVal.scvBytes(publicKey)],
    }),
  );
  return scValToNative(result.done.returnValue!) as string;
}

const address = (value: string) => new Address(value).toScVal();
const amount = (value: bigint) => nativeToScVal(value, { type: "i128" });

async function balance(holder: string) {
  const { sim } = await simulate(
    Operation.invokeContractFunction({ contract: XLM, function: "balance", args: [address(holder)] }),
  );
  return scValToNative(sim.result!.retval) as bigint;
}

const funded = await fetch(`https://friendbot.stellar.org?addr=${payer.publicKey()}`);
assert.ok(funded.ok, `friendbot failed: ${funded.status}`);

const wasm = readFileSync(new URL("../target/wasm32v1-none/release/pq_account.wasm", import.meta.url));
const uploaded = await send(Operation.uploadContractWasm({ wasm }));
const wasmHash = scValToNative(uploaded.done.returnValue!) as Uint8Array;

const rows: Record<string, unknown>[] = [];
const record = (label: string, r: Awaited<ReturnType<typeof sendAsAccount>>) =>
  rows.push({
    step: label,
    instructions: r.instructions,
    "first simulation": r.recordingInstructions,
    "fee (stroops)": Number(r.feeStroops),
    "tx bytes": r.bytes,
    tx: r.hash,
  });

const key65 = mlDsaKey(65);
const key87 = mlDsaKey(87);
const sender = await deploy(wasmHash, key65);
const recipient = await deploy(wasmHash, mlDsaKey(65));
console.log({ wasmHash: Buffer.from(wasmHash).toString("hex"), sender, recipient });

const funding = [address(payer.publicKey()), address(sender), amount(100_000_000n)];
const transfer = (auth?: xdr.SorobanAuthorizationEntry[]) =>
  Operation.invokeContractFunction({ contract: XLM, function: "transfer", args: funding, auth });
await send(transfer((await simulate(transfer())).sim.result!.auth));

// Random stand-in the size of an X-Wing ciphertext plus a short encrypted note.
const note = randomBytes(1120 + 128);
const payArgs = [address(XLM), address(recipient), amount(10_000_000n), xdr.ScVal.scvBytes(note)];

const first = await sendAsAccount(sender, "pay", payArgs, key65);
record("pay, ML-DSA-65", first);
assert.equal(await balance(recipient), 10_000_000n);
const published = first.done.events.contractEventsXdr
  .flat()
  .map((event) => Buffer.from(event.toXdr()));
assert.ok(published.some((event) => event.includes(note)), "note missing from the events");
// The first payment also pays rent for the recipient's new balance entry.
record("pay again, ML-DSA-65", await sendAsAccount(sender, "pay", payArgs, key65));

await assert.rejects(sendAsAccount(sender, "pay", payArgs, mlDsaKey(65)), badSignature(65));

const message = await simulate(
  Operation.invokeContractFunction({ contract: sender, function: "rotation_message", args: [key87.scVal] }),
);
const proof = key87.sign(scValToNative(message.sim.result!.retval) as Uint8Array, ROTATE_CONTEXT);
record(
  "rotate 65 to 87",
  await sendAsAccount(sender, "rotate_key", [key87.scVal, xdr.ScVal.scvBytes(proof)], key65),
);

record("pay, ML-DSA-87", await sendAsAccount(sender, "pay", payArgs, key87));
assert.equal(await balance(recipient), 30_000_000n);
await assert.rejects(sendAsAccount(sender, "pay", payArgs, mlDsaKey(87)), badSignature(87));
// The replaced ML-DSA-65 key: its shorter signature fails the contract's length check.
await assert.rejects(sendAsAccount(sender, "pay", payArgs, key65), /"type":"contract","code":1}/);

console.table(rows);
console.log("Passed: payments and rotation on testnet; wrong keys and the replaced key rejected in simulation.");
