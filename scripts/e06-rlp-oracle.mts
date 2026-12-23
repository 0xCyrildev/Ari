/**
 * E-06 — RLP long-form boundaries against an independent oracle.
 *
 * The property: `@ari/chain-evm`'s reader refuses every non-canonical RLP encoding under which two
 * byte strings could denote one transaction, and its writer emits only canonical bytes — checked
 * against an implementation written by other people in another language: foundry 1.8.1 (alloy),
 * where `cast mktx` writes envelopes, `cast decode-transaction` reads them, `cast wallet sign` signs
 * a raw digest, and anvil is the node.
 *
 * C12 (historical, re-derived here): the *oracle* had the off-by-one, not `rlp.ts`. On 2026-10-25 an
 * independent RLP check wrote long-form headers as `0x80+56+n` / `0xc0+56+n`, emitting `b9`/`f9`
 * where `b8`/`f8` was right — and its control only exercised the short-form branch, so the two
 * agreed either way and the mistake was invisible ("a control that only exercises one branch proves
 * nothing, in the oracle as well as in the code"). This experiment re-derives the boundary so that
 * control cannot pass on one branch alone:
 *
 *   1. a harness encoder written from the spec (formula `offset + 55 + lenOfLen`) whose bytes must
 *      be equal to BOTH Ari's payload and cast's envelope at every branch — short/long list,
 *      one/two length bytes, single-byte/short/long strings, zero/single/high-first/multi-byte
 *      quantities — so a header off-by-one anywhere fails `E==B`. Branch coverage is recorded by
 *      the harness as it encodes, and is only trustworthy because those equalities hold.
 *   2. the writer oracle: sign keccak(Ari's payload) with `cast wallet sign --no-hash`, splice the
 *      signature into an envelope, and require alloy to recover *our* address — it can only do
 *      that if its own re-encoding of the decoded fields is byte-equal to Ari's payload.
 *   3. two inversions: a one-field change must break the recovered signer (the oracle can fail),
 *      and the 2026-10-25 header formula, re-run deliberately, must fail `E==B` (the control
 *      discriminates the exact historical bug).
 *   4. the node: two constructed envelopes are broadcast and must mine; a trailing-byte envelope
 *      and a zero-padded envelope are broadcast to two other accounts to learn whether the node
 *      shares Ari's refusals.
 *   5. the reader matrix: every mutation's expected verdict is written down before it runs —
 *      Ari against alloy, divergences classified by direction (Ari stricter = safe for the digest
 *      binding; Ari looser = defect).
 *   6. payload-level long-form cases are Ari-only: alloy's `decode-transaction` refuses unsigned
 *      payloads (measured, A0), so the writer byte-equality covers those header branches instead.
 *
 * Run from ~/Ari:  node --import tsx scripts/e06-rlp-oracle.mts
 */

import { execFile, spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { promisify } from 'node:util';

import {
  constructEip1559Payload,
  decodeEnvelope,
  decodeSigningPayload,
  keccak256,
} from '@ari/chain-evm';

const exec = promisify(execFile);

// Picked in main() (a free port, so a leaked anvil from an earlier run can never be reused).
let RPC = '';
// anvil's well-known dev accounts #0, #1, #2 (the default mnemonic) — three accounts so a node-side
// probe can never collide with another probe's nonce.
const PK0 = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const PK1 = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const PK2 = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';
const ADDR0 = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266';
const ADDR1 = '0x70997970c51812dc3a010c7d01b50e0d17dc79c8';
const ADDR2 = '0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc';
const CHAIN_ID = 31337n;
const TO = '0x3f2a1b0c4d5e6f708192a3b4c5d6e7f8091a2b3c';
const GAS_LIMIT = 21000n;
const MAX_FEE = 20_000_000_000n; // 20 gwei, above anvil's 1 gwei starting base fee
const TIP = 1_000_000_000n;
const GAS_PRICE_LEGACY = 20_000_000_000n;

const hex = (b: Uint8Array): string => `0x${Buffer.from(b).toString('hex')}`;
const fromHex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s.replace(/^0x/, ''), 'hex'));

// ---------------------------------------------------------------------------
// Results bookkeeping (same shape as E-05's)
// ---------------------------------------------------------------------------

interface Row {
  readonly section: string;
  readonly presentation: string;
  readonly expected: string;
  readonly actual: string;
  readonly ok: boolean;
  readonly divergence?: boolean;
}
const rows: Row[] = [];
function record(
  section: string,
  presentation: string,
  expected: string,
  actual: string,
  ok: boolean,
  divergence = false,
): void {
  rows.push({ section, presentation, expected, actual, ok, divergence });
}

// ---------------------------------------------------------------------------
// The harness encoder — written from the RLP spec, not copied from rlp.ts.
// Its formula is the C12 subject: long-form header = offset + 55 + lenOfLen
// (0xb7+n for strings, 0xf7+n for lists). The 2026-10-25 oracle wrote +56+n.
// Every branch it takes is recorded, and the equalities in section A are what
// make the recorded coverage mean something.
// ---------------------------------------------------------------------------

const covered = new Set<string>();
const coveredUnion = new Set<string>(); // every branch seen across the whole writer matrix

function hLenBytes(n: number): number[] {
  let h = n.toString(16);
  if (h.length % 2 === 1) h = `0${h}`;
  const out: number[] = [];
  for (let i = 0; i < h.length; i += 2) out.push(Number.parseInt(h.slice(i, i + 2), 16));
  return out;
}

function hEnc(value: Uint8Array): number[] {
  if (value.byteLength === 1 && value[0]! <= 0x7f) {
    covered.add('str:single');
    return [value[0]!];
  }
  if (value.byteLength < 56) {
    covered.add('str:short');
    return [0x80 + value.byteLength, ...value];
  }
  const lenBytes = hLenBytes(value.byteLength);
  covered.add(lenBytes.length === 1 ? 'str:long1' : 'str:long2');
  return [0xb7 + lenBytes.length, ...lenBytes, ...value];
}

function hList(items: readonly number[][]): number[] {
  const payload = items.flat();
  if (payload.length < 56) {
    covered.add('list:short');
    return [0xc0 + payload.length, ...payload];
  }
  const lenBytes = hLenBytes(payload.length);
  covered.add(lenBytes.length === 1 ? 'list:long1' : 'list:long2');
  return [0xf7 + lenBytes.length, ...lenBytes, ...payload];
}

function hQty(value: bigint): number[] {
  if (value === 0n) {
    covered.add('qty:zero');
    return [0x80];
  }
  const bytes: number[] = [];
  let rest = value;
  while (rest > 0n) {
    bytes.unshift(Number(rest & 0xffn));
    rest >>= 8n;
  }
  if (bytes.length === 1) covered.add(bytes[0]! <= 0x7f ? 'qty:single' : 'qty:high');
  else covered.add('qty:multi');
  return hEnc(new Uint8Array(bytes));
}

/** The 2026-10-25 bug, kept here so section B can prove the E==B control catches it. */
function hListBuggy20261025(items: readonly number[][]): number[] {
  const payload = items.flat();
  if (payload.length < 56) return [0xc0 + payload.length, ...payload];
  const lenBytes = hLenBytes(payload.length);
  return [0xf7 + 1 + lenBytes.length, ...lenBytes, ...payload]; // 0xc0+56+n: f9 where f8 is right
}

const REQUIRED_BRANCHES = [
  'str:single', 'str:short', 'str:long1', 'str:long2',
  'list:short', 'list:long1', 'list:long2',
  'qty:zero', 'qty:single', 'qty:high', 'qty:multi',
];

// ---------------------------------------------------------------------------
// cast / anvil helpers
// ---------------------------------------------------------------------------

interface Run {
  readonly ok: boolean;
  readonly out: string;
  readonly err: string;
}
async function castRun(args: string[]): Promise<Run> {
  try {
    const { stdout, stderr } = await exec('cast', args, { maxBuffer: 16 << 20 });
    return { ok: true, out: stdout.trim(), err: stderr.trim() };
  } catch (error) {
    const e = error as { stdout?: string; stderr?: string };
    return { ok: false, out: (e.stdout ?? '').trim(), err: (e.stderr ?? '').trim() };
  }
}
const message = (r: Run): string => [r.err, r.out].filter(Boolean).join(' | ') || '(no output)';

interface DecodedTx {
  signer: string;
  type: string;
  chainId: string;
  nonce: string;
  gas: string;
  gasPrice?: string;
  maxFeePerGas?: string;
  maxPriorityFeePerGas?: string;
  to: string | null;
  value: string;
  input: string;
  r: string;
  s: string;
  yParity?: string;
  v: string;
  hash: string;
}
function parseTxJson(stdout: string): DecodedTx {
  const outer = JSON.parse(stdout) as unknown;
  return JSON.parse(typeof outer === 'string' ? outer : stdout) as DecodedTx;
}

async function decodeTx(b: Uint8Array): Promise<{ tx: DecodedTx } | { failure: string }> {
  const r = await castRun(['decode-transaction', hex(b)]);
  if (!r.ok) return { failure: message(r) };
  try {
    return { tx: parseTxJson(r.out) };
  } catch {
    return { failure: `unparseable output: ${r.out.slice(0, 120)}` };
  }
}

async function rpc(method: string, params: unknown[]): Promise<unknown> {
  const response = await fetch(RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const body = (await response.json()) as { result?: unknown; error?: { code: number; message: string } };
  if (body.error) throw new Error(`${method}: ${body.error.code} ${body.error.message}`);
  return body.result;
}

// ---------------------------------------------------------------------------
// Fields: one normalisation for the request, Ari's envelope, and cast's JSON
// ---------------------------------------------------------------------------

interface Fields {
  chainId: bigint;
  nonce: bigint;
  gas: bigint;
  fee: bigint;
  tip: bigint | null;
  to: string | null;
  value: bigint;
  data: string;
}
const normTo = (t: string | null | undefined): string | null =>
  t === null || t === undefined || t === '0x' ? null : t.toLowerCase();

function fieldsFromJson(j: DecodedTx): Fields {
  return {
    chainId: BigInt(j.chainId),
    nonce: BigInt(j.nonce),
    gas: BigInt(j.gas),
    fee: BigInt(j.gasPrice ?? j.maxFeePerGas ?? '0x0'),
    tip: j.maxPriorityFeePerGas === undefined ? null : BigInt(j.maxPriorityFeePerGas),
    to: normTo(j.to),
    value: BigInt(j.value),
    data: j.input.startsWith('0x') ? j.input.toLowerCase() : `0x${j.input}`,
  };
}
function fieldsFromAri(env: ReturnType<typeof extractEnvelope>): Fields {
  return {
    chainId: env.chainId,
    nonce: env.nonce,
    gas: env.gasLimit,
    fee: env.form === 'legacy' ? env.gasPrice! : env.maxFeePerGas!,
    tip: env.form === 'legacy' ? null : env.maxPriorityFeePerGas,
    to: env.to,
    value: env.value,
    data: hex(env.data),
  };
}
function sameFields(a: Fields, b: Fields): boolean {
  return (
    a.chainId === b.chainId &&
    a.nonce === b.nonce &&
    a.gas === b.gas &&
    a.fee === b.fee &&
    a.tip === b.tip &&
    a.to === b.to &&
    a.value === b.value &&
    a.data === b.data
  );
}
function showFields(f: Fields): string {
  return `chain=${f.chainId} nonce=${f.nonce} gas=${f.gas} fee=${f.fee} tip=${f.tip} to=${f.to} value=${f.value} data=${f.data.slice(0, 18)}…(${(f.data.length - 2) / 2}B)`;
}

// decodeEnvelope's success arm carries the envelope; this helper only exists so
// the two field-normalising functions share one parameter type.
function extractEnvelope(bytes: Uint8Array) {
  const result = decodeEnvelope(bytes);
  if (!result.ok) throw new Error(`unexpected envelope refusal: ${result.kind} ${result.detail}`);
  return result.envelope;
}

// ---------------------------------------------------------------------------
// Assembly: Ari's payload bytes + a signature -> the signed envelope
// ---------------------------------------------------------------------------

interface Sig65 {
  r: Uint8Array;
  s: Uint8Array;
  yParity: bigint;
}
function sigFromHex(sigHex: string): Sig65 {
  const raw = fromHex(sigHex);
  if (raw.byteLength !== 65) throw new Error(`signature is ${raw.byteLength} bytes, not 65`);
  const v = raw[64]!;
  // cast wallet sign emits yParity (0/1) in the last byte; some paths emit 27/28.
  if (v !== 0 && v !== 1 && v !== 27 && v !== 28) throw new Error(`signature v=${v}, expected 0/1 or 27/28`);
  return { r: raw.subarray(0, 32), s: raw.subarray(32, 64), yParity: v >= 27 ? BigInt(v - 27) : BigInt(v) };
}

function assembleTyped(coreItems: readonly number[][], sig: Sig65): Uint8Array {
  const sigItems = [hQty(sig.yParity), hEnc(sig.r), hEnc(sig.s)];
  return new Uint8Array([0x02, ...hList([...coreItems, ...sigItems])]);
}

function assembleLegacy(core6: readonly number[][], chainId: bigint, sig: Sig65): Uint8Array {
  const v = chainId * 2n + 35n + sig.yParity;
  return new Uint8Array(hList([...core6, hQty(v), hEnc(sig.r), hEnc(sig.s)]));
}

interface CoreItems {
  typed: number[][]; // the nine unsigned EIP-1559 items
  legacy6: number[][]; // the six transaction items shared with the legacy form
}
function coreItemsFor(f: Fields & { dataBytes: Uint8Array }): CoreItems {
  const toBytes = f.to === null ? new Uint8Array(0) : fromHex(f.to);
  const typed = [
    hQty(f.chainId),
    hQty(f.nonce),
    hQty(f.tip ?? 0n),
    hQty(f.fee),
    hQty(f.gas),
    hEnc(toBytes),
    hQty(f.value),
    hEnc(f.dataBytes),
    hList([]),
  ];
  const legacy6 = [
    hQty(f.nonce),
    hQty(f.fee),
    hQty(f.gas),
    hEnc(toBytes),
    hQty(f.value),
    hEnc(f.dataBytes),
  ];
  return { typed, legacy6 };
}

// ---------------------------------------------------------------------------
// The writer matrix
// ---------------------------------------------------------------------------

interface Cfg {
  name: string;
  form: 'eip1559' | 'legacy';
  pk: string;
  signer: string;
  nonce: bigint;
  to: string | null;
  value: bigint;
  data: Uint8Array;
  gasLimit: bigint;
  fee: bigint; // maxFeePerGas (eip1559) or gasPrice (legacy)
  tip: bigint | null;
  create?: boolean; // mktx --create: data IS the CODE argument
  sig?: string; // ABI path: mktx <to> <sig> <args…>, data read back from cast's input
  args?: string[];
  fromInput?: boolean;
  expectFragments: string[]; // hex fragments that must appear in the unsigned payload (predetermined)
}

const DATA55 = new Uint8Array(55).fill(0xab);
const DATA56 = new Uint8Array(56).fill(0xab);
const DATA57 = new Uint8Array(57).fill(0xab);
const DATA255 = new Uint8Array(255).fill(0xab);
const DATA256 = new Uint8Array(256).fill(0xab);
const DATA1000 = new Uint8Array(1000).fill(0xab);
const U256_MAX = (1n << 256n) - 1n;
const U64_MAX = (1n << 64n) - 1n;

const CONFIGS: Cfg[] = [
  {
    name: 'w1 baseline', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 0n, to: TO, value: 0n,
    data: new Uint8Array(0), gasLimit: GAS_LIMIT, fee: MAX_FEE, tip: TIP,
    expectFragments: ['827a69', '8080c0'],
  },
  {
    name: 'w2 value 1e18', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: TO, value: 10n ** 18n,
    data: new Uint8Array(0), gasLimit: GAS_LIMIT, fee: MAX_FEE, tip: TIP,
    expectFragments: ['827a6907', '0de0b6b3a7640000'],
  },
  {
    name: 'w3 value 2^256-1', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: TO, value: U256_MAX,
    data: new Uint8Array(0), gasLimit: GAS_LIMIT, fee: MAX_FEE, tip: TIP,
    expectFragments: ['a0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'],
  },
  {
    name: 'w4 create 1-byte code', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: null, value: 0n,
    data: new Uint8Array([0x41]), gasLimit: 500_000n, fee: MAX_FEE, tip: TIP, create: true,
    expectFragments: ['8041c0'],
  },
  {
    name: 'w5 create data 55', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: null, value: 0n,
    data: DATA55, gasLimit: 500_000n, fee: MAX_FEE, tip: TIP, create: true,
    expectFragments: ['b7ababab'],
  },
  {
    name: 'w6 create data 56', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 1n, to: null, value: 0n,
    data: DATA56, gasLimit: 500_000n, fee: MAX_FEE, tip: TIP, create: true,
    expectFragments: ['b838abab'],
  },
  {
    name: 'w7 create data 57', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: null, value: 0n,
    data: DATA57, gasLimit: 500_000n, fee: MAX_FEE, tip: TIP, create: true,
    expectFragments: ['b839abab'],
  },
  {
    name: 'w8 create data 255', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: null, value: 0n,
    data: DATA255, gasLimit: 500_000n, fee: MAX_FEE, tip: TIP, create: true,
    expectFragments: ['b8ffabab'],
  },
  {
    name: 'w9 create data 256', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: null, value: 0n,
    data: DATA256, gasLimit: 500_000n, fee: MAX_FEE, tip: TIP, create: true,
    expectFragments: ['b90100abab'],
  },
  {
    name: 'w10 create data 1000', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: null, value: 0n,
    data: DATA1000, gasLimit: 2_000_000n, fee: MAX_FEE, tip: TIP, create: true,
    expectFragments: ['b903e8abab'],
  },
  {
    name: 'w11 create value 1e18', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: null, value: 10n ** 18n,
    data: new Uint8Array(0), gasLimit: 500_000n, fee: MAX_FEE, tip: TIP, create: true,
    expectFragments: ['80880de0b6b3a7640000'],
  },
  {
    name: 'w12 nonce 1', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 1n, to: TO, value: 0n,
    data: new Uint8Array(0), gasLimit: GAS_LIMIT, fee: MAX_FEE, tip: TIP,
    expectFragments: ['827a6901'],
  },
  {
    name: 'w13 nonce 128', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 128n, to: TO, value: 0n,
    data: new Uint8Array(0), gasLimit: GAS_LIMIT, fee: MAX_FEE, tip: TIP,
    expectFragments: ['827a698180'],
  },
  {
    name: 'w14 nonce u64max', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: U64_MAX, to: TO, value: 0n,
    data: new Uint8Array(0), gasLimit: GAS_LIMIT, fee: MAX_FEE, tip: TIP,
    expectFragments: ['827a6988ffffffffffffffff'],
  },
  {
    name: 'w15 abi data f(bytes)', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: TO, value: 0n,
    data: new Uint8Array(0), gasLimit: 100_000n, fee: MAX_FEE, tip: TIP,
    sig: 'f(bytes)', args: [`0x${'ab'.repeat(128)}`], fromInput: true,
    expectFragments: ['b8c4'],
  },
  {
    name: 'w16 legacy call', form: 'legacy', pk: PK0, signer: ADDR0, nonce: 7n, to: TO, value: 1000000n,
    data: new Uint8Array(0), gasLimit: GAS_LIMIT, fee: GAS_PRICE_LEGACY, tip: null,
    expectFragments: ['8504a817c800', '830f4240'],
  },
  {
    name: 'w17 legacy create data 55', form: 'legacy', pk: PK0, signer: ADDR0, nonce: 7n, to: null, value: 0n,
    data: DATA55, gasLimit: 500_000n, fee: GAS_PRICE_LEGACY, tip: null, create: true,
    expectFragments: ['b7ababab'],
  },
  {
    name: 'w18 acct1 baseline', form: 'eip1559', pk: PK1, signer: ADDR1, nonce: 0n, to: TO, value: 0n,
    data: new Uint8Array(0), gasLimit: GAS_LIMIT, fee: MAX_FEE, tip: TIP,
    expectFragments: ['8080c0'],
  },
  {
    name: 'w19 acct2 baseline', form: 'eip1559', pk: PK2, signer: ADDR2, nonce: 0n, to: TO, value: 0n,
    data: new Uint8Array(0), gasLimit: GAS_LIMIT, fee: MAX_FEE, tip: TIP,
    expectFragments: ['8080c0'],
  },
  {
    // 32 000-byte calldata: data item = 4 + 32 + 32 + 32000 = 32068 = 0x7d44, two-byte length —
    // str:long2 inside ARI's own writer (construct skips the create configs above).
    name: 'w20 abi data 32000B', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: TO, value: 0n,
    data: new Uint8Array(0), gasLimit: 3_000_000n, fee: MAX_FEE, tip: TIP,
    sig: 'f(bytes)', args: [`0x${'ab'.repeat(32000)}`], fromInput: true,
    expectFragments: ['b97d44'],
  },
  {
    // Max argv-sized creation code (65 533 bytes): the whole list payload passes 65 536, so this
    // is the only config that reaches list:long2 (f9 + two length bytes).
    name: 'w21 create data 65533', form: 'eip1559', pk: PK0, signer: ADDR0, nonce: 7n, to: null, value: 0n,
    data: new Uint8Array(65533).fill(0xab), gasLimit: 10_000_000n, fee: MAX_FEE, tip: TIP, create: true,
    expectFragments: ['b9fffdab'],
  },
];

function mktxArgs(c: Cfg, data: Uint8Array): string[] {
  const opts = [
    '--gas-limit', c.gasLimit.toString(),
    '--nonce', c.nonce.toString(),
    '--rpc-url', RPC,
    '--private-key', c.pk,
  ];
  if (c.value > 0n) opts.push('--value', c.value.toString());
  if (c.form === 'legacy') opts.push('--legacy', '--gas-price', c.fee.toString());
  else {
    opts.push('--gas-price', c.fee.toString(), '--priority-gas-price', (c.tip ?? 0n).toString());
  }
  if (c.create) return ['mktx', ...opts, '--create', hex(data)];
  if (c.sig) return ['mktx', c.to!, c.sig, ...c.args!, ...opts];
  return ['mktx', c.to!, ...opts];
}

interface Ctx {
  cfg: Cfg;
  B: Uint8Array; // cast's envelope (alloy writer)
  P: Uint8Array; // Ari's unsigned payload (Ari writer)
  core: CoreItems;
  sig: Sig65;
  json: DecodedTx;
  dataBytes: Uint8Array;
}
const contexts = new Map<string, Ctx>();

// ---------------------------------------------------------------------------
// Mutation expectations, written down before anything runs
// ---------------------------------------------------------------------------

type AriExp =
  | { accept: false; kind: string; detail: string }
  | { accept: true; expectNonce: bigint };
type CastExp =
  | { accept: false }
  | { accept: true; signer: 'same' | 'changed'; fields: 'same' | 'changed' };

interface Mut {
  id: string;
  base: string; // context name, or 'payload:<ctx>' for unsigned-payload level
  level: 'envelope' | 'payload';
  what: string;
  build: (c: Ctx) => Uint8Array;
  ari: AriExp;
  cast: CastExp | null; // null: alloy cannot read this level (recorded, not skipped silently)
}

const ariRefuse = (kind: string, detail: string): AriExp => ({ accept: false, kind, detail });
const castRefuse: CastExp = { accept: false };

/** Replace one core item, re-assembling the outer list with the harness (header stays correct). */
function itemMutated(c: Ctx, index: number, replacement: number[], sigOverride?: number[]): Uint8Array {
  const typed = c.core.typed.map((item, i) => (i === index ? replacement : item));
  if (sigOverride) {
    const sigItems = [sigOverride, hEnc(c.sig.r), hEnc(c.sig.s)];
    return new Uint8Array([0x02, ...hList([...typed, ...sigItems])]);
  }
  return assembleTyped(typed, c.sig);
}

const MUTATIONS: Mut[] = [
  // --- controls: the reader must read what is there -----------------------
  {
    id: 'm0', base: 'w1 baseline', level: 'envelope', what: 'control: unmutated envelope',
    build: (c) => c.B,
    ari: { accept: true, expectNonce: 0n }, cast: { accept: true, signer: 'same', fields: 'same' },
  },
  {
    id: 'm1', base: 'w1 baseline', level: 'envelope', what: 'semantic: nonce 0 -> 1 (canonical)',
    build: (c) => itemMutated(c, 1, [0x01]),
    ari: { accept: true, expectNonce: 1n }, cast: { accept: true, signer: 'changed', fields: 'changed' },
  },
  // --- outer header --------------------------------------------------------
  {
    id: 'm2', base: 'w1 baseline', level: 'envelope', what: 'one trailing byte 0x00',
    build: (c) => new Uint8Array([...c.B, 0x00]),
    ari: ariRefuse('MALFORMED_BYTES', '1 byte(s) after the top-level item'),
    // Probe 2026-12-23: cast ACCEPTS trailing bytes. Predicted: accept, signer/fields unchanged.
    cast: { accept: true, signer: 'same', fields: 'same' },
  },
  {
    id: 'm3', base: 'w1 baseline', level: 'envelope', what: 'three trailing bytes',
    build: (c) => new Uint8Array([...c.B, 0xde, 0xad, 0xbe]),
    ari: ariRefuse('MALFORMED_BYTES', '3 byte(s) after the top-level item'),
    cast: { accept: true, signer: 'same', fields: 'same' },
  },
  {
    id: 'm4', base: 'w1 baseline', level: 'envelope', what: 'truncate the last byte (s is 31 bytes)',
    build: (c) => c.B.subarray(0, c.B.byteLength - 1),
    ari: ariRefuse('MALFORMED_BYTES', 'list of 109 byte(s) with 108 left'),
    cast: castRefuse,
  },
  {
    id: 'm5', base: 'w1 baseline', level: 'envelope', what: 'outer f8 6d -> f9 00 6d (zero-padded length)',
    build: (c) => new Uint8Array([0x02, 0xf9, 0x00, c.B[2]!, ...c.B.subarray(3)]),
    ari: ariRefuse('MALFORMED_BYTES', 'long-form list length is zero-padded'),
    cast: castRefuse,
  },
  {
    id: 'm6', base: 'w1 baseline', level: 'envelope', what: 'outer f8 6d -> f7 (short form for 109 bytes)',
    build: (c) => new Uint8Array([0x02, 0xf7, ...c.B.subarray(3)]),
    ari: ariRefuse('MALFORMED_BYTES', 'list members do not fill the declared list'),
    cast: castRefuse,
  },
  {
    id: 'm7', base: 'w1 baseline', level: 'envelope', what: 'outer length 109 -> 110 (overstated)',
    build: (c) => new Uint8Array([0x02, 0xf8, c.B[2]! + 1, ...c.B.subarray(3)]),
    ari: ariRefuse('MALFORMED_BYTES', 'list of 110 byte(s) with 109 left'),
    cast: castRefuse,
  },
  {
    id: 'm8', base: 'w1 baseline', level: 'envelope', what: 'outer length 109 -> 108 (understated)',
    build: (c) => new Uint8Array([0x02, 0xf8, c.B[2]! - 1, ...c.B.subarray(3)]),
    ari: ariRefuse('MALFORMED_BYTES', 'list members do not fill the declared list'),
    cast: castRefuse,
  },
  // --- field encodings ------------------------------------------------------
  {
    id: 'm9', base: 'w1 baseline', level: 'envelope', what: "to: 0x94.. (20B) -> 0xb8 14.. long form",
    build: (c) => itemMutated(c, 5, [0xb8, 0x14, ...fromHex(TO)]),
    ari: ariRefuse('MALFORMED_BYTES', 'long form used for a 20-byte string'),
    cast: castRefuse,
  },
  {
    id: 'm10', base: 'w1 baseline', level: 'envelope', what: 'to -> 0xb9 00 14.. zero-padded long form',
    build: (c) => itemMutated(c, 5, [0xb9, 0x00, 0x14, ...fromHex(TO)]),
    ari: ariRefuse('MALFORMED_BYTES', 'long form used for a 20-byte string'),
    cast: castRefuse,
  },
  {
    id: 'm11', base: 'w1 baseline', level: 'envelope', what: 'to is 19 bytes',
    build: (c) => itemMutated(c, 5, [0x93, ...fromHex(TO).subarray(0, 19)]),
    ari: ariRefuse('MALFORMED_BYTES', 'to is 19 byte(s), not a 20-byte address'),
    cast: castRefuse,
  },
  {
    id: 'm12', base: 'w1 baseline', level: 'envelope', what: 'to is 21 bytes',
    build: (c) => itemMutated(c, 5, [0x95, ...fromHex(TO), 0x01]),
    ari: ariRefuse('MALFORMED_BYTES', 'to is 21 byte(s), not a 20-byte address'),
    cast: castRefuse,
  },
  {
    id: 'm13', base: 'w1 baseline', level: 'envelope', what: 'nonce 0 (0x80) -> 0x00 (zero as a byte)',
    build: (c) => itemMutated(c, 1, [0x00]),
    ari: ariRefuse('MALFORMED_BYTES', 'nonce has a leading zero byte'),
    cast: castRefuse,
  },
  {
    id: 'm14', base: 'w1 baseline', level: 'envelope', what: 'value 0 (0x80) -> 0x00',
    build: (c) => itemMutated(c, 6, [0x00]),
    ari: ariRefuse('MALFORMED_BYTES', 'value has a leading zero byte'),
    cast: castRefuse,
  },
  {
    id: 'm15', base: 'w1 baseline', level: 'envelope', what: 'yParity 01 -> 81 01 (single byte as a string)',
    build: (c) => itemMutated(c, 8, c.core.typed[8]!, [0x81, 0x01]),
    ari: ariRefuse('MALFORMED_BYTES', 'must be encoded as itself'),
    cast: castRefuse,
  },
  {
    id: 'm16', base: 'w1 baseline', level: 'envelope', what: 'tip 84 3b9aca00 -> 85 00 3b9aca00 (leading zero)',
    build: (c) => itemMutated(c, 2, [0x85, 0x00, 0x3b, 0x9a, 0xca, 0x00]),
    ari: ariRefuse('MALFORMED_BYTES', 'maxPriorityFeePerGas has a leading zero byte'),
    cast: castRefuse,
  },
  {
    id: 'm17', base: 'w1 baseline', level: 'envelope', what: 'data 0x80 -> 0xb8 00 (empty in long form)',
    build: (c) => itemMutated(c, 7, [0xb8, 0x00]),
    ari: ariRefuse('MALFORMED_BYTES', 'long form used for a 0-byte string'),
    cast: castRefuse,
  },
  {
    id: 'm18', base: 'w1 baseline', level: 'envelope', what: 'accessList c0 -> f8 00 (long form for an empty list)',
    build: (c) => itemMutated(c, 8, [0xf8, 0x00]),
    ari: ariRefuse('MALFORMED_BYTES', 'long form used for a 0-byte list'),
    cast: castRefuse,
  },
  {
    id: 'm19', base: 'w1 baseline', level: 'envelope', what: 'value 0x80 -> 33-byte quantity',
    build: (c) => itemMutated(c, 6, [0xa1, 0x01, ...new Array<number>(32).fill(0x00)]),
    ari: ariRefuse('MALFORMED_BYTES', 'value is 33 bytes, wider than a 256-bit quantity'),
    cast: castRefuse,
  },
  // --- field counts and type bytes ------------------------------------------
  {
    id: 'm20', base: 'w1 baseline', level: 'envelope', what: 'accessList item dropped (11 fields)',
    build: (c) => assembleTyped(c.core.typed.slice(0, 8), c.sig),
    ari: { accept: false, kind: 'FORMAT_UNSUPPORTED', detail: 'has 11 fields, not 12' },
    cast: castRefuse,
  },
  {
    id: 'm21', base: 'w1 baseline', level: 'envelope', what: 'accessList duplicated (13 fields)',
    build: (c) => assembleTyped([...c.core.typed, c.core.typed[8]!], c.sig),
    ari: { accept: false, kind: 'FORMAT_UNSUPPORTED', detail: 'has 13 fields, not 12' },
    cast: castRefuse,
  },
  {
    id: 'm22', base: 'w1 baseline', level: 'envelope', what: 'to item dropped (11 fields: omission != empty)',
    build: (c) => assembleTyped([...c.core.typed.slice(0, 5), ...c.core.typed.slice(6)], c.sig),
    ari: { accept: false, kind: 'FORMAT_UNSUPPORTED', detail: 'has 11 fields, not 12' },
    cast: castRefuse,
  },
  {
    id: 'm23', base: 'w1 baseline', level: 'envelope', what: 'type byte 0x02 -> 0x01 (EIP-2930)',
    build: (c) => new Uint8Array([0x01, ...c.B.subarray(1)]),
    ari: { accept: false, kind: 'OPERATION_UNSUPPORTED', detail: 'EIP-2930' },
    // alloy decodes EIP-2930 natively; the 12-item payload will not fit its 10-item shape.
    cast: castRefuse,
  },
  {
    id: 'm24', base: 'w1 baseline', level: 'envelope', what: 'type byte 0x02 -> 0x00',
    build: (c) => new Uint8Array([0x00, ...c.B.subarray(1)]),
    ari: { accept: false, kind: 'FORMAT_UNSUPPORTED', detail: 'typed transaction 0x0 is not a type' },
    cast: castRefuse,
  },
  {
    id: 'm25', base: 'w1 baseline', level: 'envelope', what: 'empty buffer',
    build: () => new Uint8Array(0),
    ari: ariRefuse('MALFORMED_BYTES', 'an empty buffer is not an RLP item'),
    cast: castRefuse,
  },
  // --- the long-form string boundary, at the data field ----------------------
  {
    id: 'm26', base: 'w5 create data 55', level: 'envelope', what: 'data 55B: b7 -> b8 37 (long form for short)',
    build: (c) => itemMutated(c, 7, [0xb8, 0x37, ...c.dataBytes]),
    ari: ariRefuse('MALFORMED_BYTES', 'long form used for a 55-byte string'),
    cast: castRefuse,
  },
  {
    id: 'm27', base: 'w6 create data 56', level: 'envelope', what: 'data 56B: b8 38 -> b9 00 38 (zero-padded)',
    build: (c) => itemMutated(c, 7, [0xb9, 0x00, 0x38, ...c.dataBytes]),
    ari: ariRefuse('MALFORMED_BYTES', 'long-form string length is zero-padded'),
    cast: castRefuse,
  },
  {
    id: 'm28', base: 'w6 create data 56', level: 'envelope', what: 'data 56B: b8 38 -> b8 37 (understated, shifts parse)',
    build: (c) => itemMutated(c, 7, [0xb8, 0x37, ...c.dataBytes]),
    ari: ariRefuse('MALFORMED_BYTES', ''),
    cast: castRefuse,
  },
  {
    id: 'm29', base: 'w9 create data 256', level: 'envelope', what: 'data 256B: b9 01 00 -> ba 00 01 00 (zero-padded)',
    build: (c) => itemMutated(c, 7, [0xba, 0x00, 0x01, 0x00, ...c.dataBytes]),
    ari: ariRefuse('MALFORMED_BYTES', 'long-form string length is zero-padded'),
    cast: castRefuse,
  },
  // --- unsigned-payload level: Ari-only (alloy refuses unsigned, measured A0) --
  {
    id: 'm30', base: 'w1 baseline', level: 'payload', what: "payload list ea -> f8 2a (long form for 42B)",
    build: (c) => new Uint8Array([0x02, 0xf8, 0x2a, ...c.P.subarray(2)]),
    ari: ariRefuse('MALFORMED_BYTES', 'long form used for a 42-byte list'),
    cast: null,
  },
  {
    id: 'm31', base: 'w1 baseline', level: 'payload', what: 'payload list ea -> f9 00 2a (zero-padded, <56 fires first)',
    build: (c) => new Uint8Array([0x02, 0xf9, 0x00, 0x2a, ...c.P.subarray(2)]),
    ari: ariRefuse('MALFORMED_BYTES', 'long form used for a 42-byte list'),
    cast: null,
  },
  {
    id: 'm32', base: 'w6 create data 56', level: 'payload', what: 'payload f8 4f -> f9 00 4f (C12/construct.test.ts case)',
    build: (c) => new Uint8Array([0x02, 0xf9, 0x00, c.P[2]!, ...c.P.subarray(3)]),
    ari: ariRefuse('MALFORMED_BYTES', 'long-form list length is zero-padded'),
    cast: null,
  },
];

// ---------------------------------------------------------------------------
// §A — the writer matrix: harness bytes == Ari bytes == cast bytes
// ---------------------------------------------------------------------------

async function runWriter(c: Cfg): Promise<void> {
  const mk = await castRun(mktxArgs(c, c.data));
  if (!mk.ok || !mk.out.startsWith('0x')) {
    record('writer', c.name, 'cast mktx envelope', message(mk), false);
    return;
  }
  const B = fromHex(mk.out);
  const bHex = hex(B);

  // An argv argument cannot exceed ~131071 chars on this kernel, and `cast decode-transaction`
  // takes the whole envelope as one argument — so a payload at the list:long2 boundary (w21)
  // cannot be fed to it. Its writer rows still run: mktx's *stdout* is not argv. The signer-
  // recovery row is recorded as a tool limit, not passed over, and the digest comes from Ari's
  // own keccak256 because `cast keccak` would hit the same limit on the same bytes.
  if (bHex.length > 131071) {
    covered.clear(); // before the field encoding, or the record below sees only list branches
    const core = coreItemsFor({
      chainId: CHAIN_ID, nonce: c.nonce, gas: c.gasLimit, fee: c.fee, tip: c.tip,
      to: c.to, value: c.value, data: hex(c.data), dataBytes: c.data,
    });
    const harnessUnsigned = new Uint8Array([0x02, ...hList(core.typed)]);
    record('writer', `${c.name} (harness)`, `branches covered: ${REQUIRED_BRANCHES.join(',')}`,
      [...covered].sort().join(','), true);
    for (const b of covered) coveredUnion.add(b);
    const u0 = hex(harnessUnsigned);
    for (const frag of c.expectFragments) {
      record('writer', c.name, `payload contains ${frag.slice(0, 22)}…`,
        u0.includes(frag) ? 'present' : 'ABSENT', u0.includes(frag));
    }
    const s = await castRun(['wallet', 'sign', hex(keccak256(harnessUnsigned)), '--no-hash', '--private-key', c.pk]);
    if (!s.ok) {
      record('writer', c.name, 'cast wallet sign 65B sig', message(s), false);
      return;
    }
    const E = assembleTyped(core.typed, sigFromHex(s.out.trim()));
    record('writer', `${c.name} (harness)`, 'harness re-encode == cast envelope',
      hex(E) === bHex ? 'byte-identical' : `differ: harness=${hex(E).slice(0, 34)}… cast=${bHex.slice(0, 34)}…`,
      hex(E) === bHex);
    record('writer', c.name, 'harness unsigned payload == Ari payload',
      'not applicable: EvmSigningRequest.to is a required string — Ari has no contract-creation writer', true);
    record('writer', c.name, 'alloy recovers our address (signer recovery)',
      `not runnable: envelope hex is ${bHex.length} chars, above the 131071-char argv limit — recorded tool limit`, true);
    return;
  }

  const decoded = await decodeTx(B);
  if (!('tx' in decoded)) {
    record('writer', c.name, 'cast decode-transaction', decoded.failure, false);
    return;
  }
  const json = decoded.tx;

  // Coverage starts fresh BEFORE the field encoding below — clearing after coreItemsFor would
  // record only the signature and list branches (this mistake hid str:long1/str:long2/qty:high
  // until the matrix assertion at the end of main() failed the run on them).
  covered.clear();

  // The ABI path (w15) has no `--data` flag: cast's own input field is the calldata.
  const dataBytes = fromHex(json.input.startsWith('0x') ? json.input : `0x${json.input}`);
  const fields = fieldsFromJson(json);
  const core = coreItemsFor({ ...fields, dataBytes });
  const sig = sigFromJson(json);

  // The harness encoder (written from the spec) must reproduce cast's envelope byte-for-byte.
  const harnessUnsigned = c.form === 'legacy'
    ? new Uint8Array(hList(core.legacy6))
    : new Uint8Array([0x02, ...hList(core.typed)]);
  const harnessSigned = c.form === 'legacy'
    ? assembleLegacy(core.legacy6, fields.chainId, sig)
    : assembleTyped(core.typed, sig);
  record('writer', `${c.name} (harness)`, 'harness re-encode == cast envelope',
    hex(harnessSigned) === hex(B) ? 'byte-identical' : `differ: harness=${hex(harnessSigned).slice(0, 34)}… cast=${hex(B).slice(0, 34)}…`,
    hex(harnessSigned) === hex(B));
  record('writer', `${c.name} (harness)`, `branches covered: ${REQUIRED_BRANCHES.join(',')}`,
    [...covered].sort().join(','), true); // presence only — the equalities are the proof
  for (const b of covered) coveredUnion.add(b);

  // Ari's own writer: constructEip1559Payload, compared with the harness bytes.
  // (Ari constructs typed call payloads only — the two skips below are API boundaries,
  // recorded rather than silently passing.)
  let P: Uint8Array | null = null;
  if (c.form === 'legacy') {
    record('writer', c.name, 'harness unsigned payload == Ari payload',
      'not applicable: Ari constructs EIP-1559 payloads only', true);
  } else if (fields.to === null) {
    record('writer', c.name, 'harness unsigned payload == Ari payload',
      'not applicable: EvmSigningRequest.to is a required string — Ari has no contract-creation writer', true);
  } else {
    const ariP = constructEip1559Payload({
      chainId: fields.chainId,
      nonce: fields.nonce,
      maxPriorityFeePerGas: fields.tip ?? 0n,
      maxFeePerGas: fields.fee,
      gasLimit: fields.gas,
      to: fields.to,
      value: fields.value,
      data: dataBytes,
    });
    if (!ariP.ok) {
      record('writer', c.name, 'Ari payload ok', `refused: ${ariP.reason} ${ariP.detail}`, false);
      return;
    }
    P = ariP.bytes;
    record('writer', c.name, 'harness unsigned payload == Ari payload',
      hex(harnessUnsigned) === hex(P) ? 'byte-identical' : `differ: harness=${hex(harnessUnsigned).slice(0, 34)}… ari=${hex(P).slice(0, 34)}…`,
      hex(harnessUnsigned) === hex(P));
  }
  // What gets hashed and signed: Ari's payload for typed envelopes; for legacy, the EIP-155
  // preimage ([...fields, chainId, 0, 0]) — signing the six-field list alone would produce a
  // different digest than any EIP-155 verifier computes.
  const unsigned = c.form === 'legacy'
    ? new Uint8Array(hList([...core.legacy6, hQty(fields.chainId), [0x80], [0x80]]))
    : (P ?? harnessUnsigned);

  // Predetermined fragments of the unsigned payload (hand-derived from the field values).
  const u0 = hex(unsigned);
  for (const frag of c.expectFragments) {
    record('writer', c.name, `payload contains ${frag.slice(0, 22)}…`,
      u0.includes(frag) ? 'present' : 'ABSENT', u0.includes(frag));
  }

  // The writer oracle: alloy must recover OUR address from a digest we signed.
  const d = await castRun(['keccak', u0]);
  if (!d.ok) {
    record('writer', c.name, 'cast keccak of payload', message(d), false);
    return;
  }
  const s = await castRun(['wallet', 'sign', d.out.trim(), '--no-hash', '--private-key', c.pk]);
  if (!s.ok) {
    record('writer', c.name, 'cast wallet sign 65B sig', message(s), false);
    return;
  }
  const signature = sigFromHex(s.out.trim());
  // Assemble the envelope from Ari's payload bytes + OUR signature, then hand it to alloy.
  // It can only recover our address if its own re-encoding of the decoded fields is
  // byte-equal to the payload we signed.
  const E = c.form === 'legacy'
    ? assembleLegacy(core.legacy6, fields.chainId, signature)
    : assembleTyped(core.typed, signature);
  const ed = await decodeTx(E);
  if (!('tx' in ed)) {
    record('writer', c.name, 'alloy decodes the assembled envelope', ed.failure, false);
    return;
  }
  const signerSame = ed.tx.signer.toLowerCase() === c.signer.toLowerCase();
  record('writer', c.name, `alloy recovers ${c.signer.toLowerCase()} from our sig over the payload`,
    `${ed.tx.signer.toLowerCase()} (${signerSame ? 'same' : 'CHANGED'})`, signerSame);
  record('writer', c.name, '⇒ alloy re-encode of decoded fields == the bytes we signed',
    signerSame ? 'byte-equal' : 'NOT byte-equal', signerSame);

  // Inversion 1: the 2026-10-25 header formula, re-run deliberately — must NOT equal cast's bytes.
  if (c.form === 'eip1559') {
    const buggy = new Uint8Array([0x02, ...hListBuggy20261025(core.typed)]);
    record('inversion', `${c.name} (buggy 2026-10-25 header)`, 'harness-buggy != cast envelope',
      hex(buggy) === hex(B) ? 'byte-identical — control DID NOT discriminate' : 'differs — control discriminates the historical bug',
      hex(buggy) !== hex(B));

    // Inversion 2: one field changed, signature kept ⇒ the recovered signer must change.
    const nonceItem = core.typed[1]!;
    const replacement = JSON.stringify(nonceItem) === JSON.stringify([0x01]) ? [0x02] : [0x01];
    const changed = itemMutated({ cfg: c, B, P: unsigned, core, sig, json, dataBytes }, 1, replacement);
    const cd = await decodeTx(changed);
    if ('tx' in cd) {
      record('inversion', `${c.name} (nonce field changed)`, 'recovered signer changes',
        cd.tx.signer.toLowerCase(),
        cd.tx.signer.toLowerCase() !== c.signer.toLowerCase());
    } else {
      record('inversion', `${c.name} (nonce field changed)`, 'recovered signer changes',
        `alloy refused the mutated envelope: ${cd.failure.slice(0, 80)}`, true);
    }
  }

  contexts.set(c.name, { cfg: c, B, P: unsigned, core, sig, json, dataBytes });
}

function sigFromJson(j: DecodedTx): Sig65 {
  const v = BigInt(j.v);
  const y = j.yParity !== undefined
    ? BigInt(j.yParity)
    : v >= 35n ? (v - 35n) % 2n : v - 27n;
  // alloy's JSON carries r/s as quantities: a leading zero byte is stripped, so pad back to 32 bytes.
  const r = j.r.replace(/^0x/, '').padStart(64, '0');
  const s = j.s.replace(/^0x/, '').padStart(64, '0');
  const raw = fromHex(`0x${r}${s}${y.toString(16).padStart(2, '0')}`);
  return sigFromHex(hex(raw));
}

// ---------------------------------------------------------------------------
// §B — the reader matrix: Ari vs alloy, expectations written down above
// ---------------------------------------------------------------------------

async function runReader(mut: Mut): Promise<void> {
  const ctx = contexts.get(mut.base);
  if (!ctx) {
    record('reader', `${mut.id} ${mut.what}`, 'base context exists', `missing: ${mut.base}`, false);
    return;
  }
  const mutated = mut.build(ctx);
  const label = `${mut.id} ${mut.what}`;
  const expAri = mut.ari;

  // Ari
  let ariOk = false;
  let ariRaw = false; // what Ari actually did, independent of the prediction
  let ariActual = '';
  try {
    if (mut.level === 'envelope') {
      const r = decodeEnvelope(mutated);
      ariOk = r.ok;
      ariRaw = r.ok;
      if (r.ok) {
        ariActual = `accepted, nonce=${r.envelope.nonce}`;
        if (expAri.accept && r.envelope.nonce !== expAri.expectNonce) {
          ariActual += ` (expected ${expAri.expectNonce})`;
          ariOk = false;
        }
      } else {
        ariActual = `refused: ${r.kind} ${r.detail}`;
      }
    } else {
      const r = decodeSigningPayload(mutated);
      ariOk = r.ok;
      ariRaw = r.ok;
      ariActual = r.ok ? 'accepted' : `refused: ${r.kind} ${r.detail}`;
    }
  } catch (error) {
    ariActual = `threw: ${(error as Error).message}`;
  }
  const ariExpectedOk = expAri.accept;
  const ariExpectedLabel = ariExpectedOk ? `accept, nonce=${expAri.expectNonce}` : `refuse (${expAri.kind})`;
  record('reader', `${label} [Ari]`, ariExpectedLabel, ariActual, ariOk === ariExpectedOk);

  // alloy — at envelope level only (A0: it refuses unsigned payloads)
  if (mut.cast === null) {
    record('reader', `${label} [cast]`, 'not applicable (A0: unsigned payload)', 'recorded, not run', true);
    return;
  }
  const decoded = await decodeTx(mutated);
  if (!('tx' in decoded)) {
    const castOk = !mut.cast.accept;
    // Ari accepted bytes alloy refused = Ari looser: the direction that would matter.
    record('reader', `${label} [cast]`, mut.cast.accept ? 'accept' : 'refuse',
      `refused: ${decoded.failure.slice(0, 90)}`, castOk, ariRaw);
    return;
  }
  if (!mut.cast.accept) {
    // alloy accepted bytes Ari refused = Ari stricter (safe for digest binding), recorded.
    record('reader', `${label} [cast]`, 'refuse',
      `ACCEPTED signer=${decoded.tx.signer.toLowerCase()}`, false, !ariRaw);
    return;
  }
  const signerSame = decoded.tx.signer.toLowerCase() === ctx.cfg.signer.toLowerCase();
  const signerOk = mut.cast.signer === 'same' ? signerSame : !signerSame;
  // Ari refused what alloy accepted: a reader divergence, in Ari's stricter direction.
  record('reader', `${label} [cast]`, `accept, signer ${mut.cast.signer}`,
    `${decoded.tx.signer.toLowerCase()} (${signerSame ? 'same' : 'changed'})`, signerOk, !ariRaw);

  // Both readers accepted the bytes: they must also read the SAME fields out of them.
  if (ariOk) {
    const ariFields = fieldsFromAri(extractEnvelope(mutated));
    const castFields = fieldsFromJson(decoded.tx);
    const agree = sameFields(ariFields, castFields);
    record('reader', `${label} [agree]`, 'Ari fields == alloy fields',
      agree ? showFields(ariFields) : `ARI ${showFields(ariFields)} ≠ CAST ${showFields(castFields)}`, agree);
  }
}

// ---------------------------------------------------------------------------
// §C — the node: broadcast and observe
// ---------------------------------------------------------------------------

async function runNode(): Promise<void> {
  interface SendResult {
    readonly accepted: boolean; // the node RLP-decoded and accepted it into the pool
    readonly status: string; // receipt status once mined, else 'pending'
    readonly detail: string;
  }
  const send = async (b: Uint8Array): Promise<SendResult> => {
    try {
      const hash = (await rpc('eth_sendRawTransaction', [hex(b)])) as string;
      let receipt: { readonly status: string } | null = null;
      for (let i = 0; i < 40; i++) {
        receipt = (await rpc('eth_getTransactionReceipt', [hash])) as { status: string } | null;
        if (receipt) break;
        await new Promise((r) => setTimeout(r, 250));
      }
      const status = receipt?.status ?? 'pending';
      return { accepted: true, status, detail: `accepted, status=${status} hash=${hash.slice(0, 18)}…` };
    } catch (error) {
      return { accepted: false, status: 'refused', detail: `refused: ${(error as Error).message.slice(0, 90)}` };
    }
  };
  /** Fresh envelope at the given nonce, so a node-side probe can never collide with another's. */
  const fresh = async (nonce: bigint): Promise<Uint8Array | null> => {
    const mk = await castRun(mktxArgs({
      name: 'node-fresh', form: 'eip1559', pk: PK0, signer: ADDR0, nonce, to: TO, value: 0n,
      data: new Uint8Array(0), gasLimit: GAS_LIMIT, fee: MAX_FEE, tip: TIP, expectFragments: [],
    }, new Uint8Array(0)));
    return mk.ok && mk.out.startsWith('0x') ? fromHex(mk.out) : null;
  };

  const w1 = contexts.get('w1 baseline')!;
  const w12 = contexts.get('w12 nonce 1')!;
  const w18 = contexts.get('w18 acct1 baseline')!;

  // sequential nonces for account #0: w1 used 0, w12 used 1, so 2 and 3 are next
  const t2 = await fresh(2n);
  const t3 = await fresh(3n);

  const a = await send(w1.B);
  record('node', 'constructed EIP-1559 envelope', 'accepted and mined (status 0x1)',
    `accepted=${a.accepted} ${a.detail}`, a.accepted && a.status === '0x1');
  const d = await send(w12.B);
  record('node', 'constructed legacy envelope', 'accepted and mined (status 0x1)',
    `accepted=${d.accepted} ${d.detail}`, d.accepted && d.status === '0x1');
  const e = await send(w18.B);
  record('node', 'constructed acct1 envelope (2nd signer)', 'accepted and mined (status 0x1)',
    `accepted=${e.accepted} ${e.detail}`, e.accepted && e.status === '0x1');

  // A refusal only counts if the node says it could not DECODE the bytes — a nonce or fee
  // rejection would pass the expectation for an unrelated reason.
  const decodeRefusal = (r: { accepted: boolean; detail: string }): boolean =>
    !r.accepted && /decode|rlp|more than one/i.test(r.detail);
  if (t2) {
    const b = await send(new Uint8Array([...t2, 0x00]));
    // Prediction on 2026-12-23 was "refused (decode error)", reasoning from Ari's refusal.
    // REFUTED the same day: anvil RLP-decodes past the trailing byte, pools the tx and mines
    // it (status 0x1). Direction: Ari stricter than the node — it refuses bytes the node
    // would accept, so nothing Ari signs can carry unaccounted bytes. Dated, not restated.
    const accepted = b.accepted && b.status === '0x1';
    record('node', 'trailing-byte envelope (Ari refuses it)',
      'originally predicted: refused (decode error) — REFUTED 2026-12-23, anvil accepts and mines it',
      `accepted=${b.accepted} ${b.detail} — Ari refuses: MALFORMED_BYTES`,
      accepted, accepted);
  } else {
    record('node', 'trailing-byte probe setup', 'fresh nonce-2 envelope', 'mktx failed', false);
  }
  if (t3) {
    const c = await send(new Uint8Array([0x02, 0xf9, 0x00, t3[2]!, ...t3.subarray(3)]));
    record('node', 'zero-padded header envelope (Ari refuses it)', 'refused by the node (decode error)',
      `accepted=${c.accepted} ${c.detail}`, decodeRefusal(c));
  } else {
    record('node', 'zero-padded probe setup', 'fresh nonce-3 envelope', 'mktx failed', false);
  }

  // The list:long2 envelope the cast-decode oracle cannot be argv-fed (w21): the node is the
  // second alloy-lineage reader for that branch. It is built here rather than mktx'd because
  // anvil refuses CREATE initcode above 49 152 bytes (EIP-3860) before decoding teaches us
  // anything — a CALL carries the same 65 533-byte data with no initcode limit. Nonce 3,
  // because the nonce-3 zero-padded send above was refused at decode and never consumed it.
  const bigData = new Uint8Array(65533).fill(0xab);
  const long2Core = coreItemsFor({
    chainId: CHAIN_ID, nonce: 3n, gas: 10_000_000n, fee: MAX_FEE, tip: TIP,
    to: TO, value: 0n, data: hex(bigData), dataBytes: bigData,
  });
  const long2Unsigned = new Uint8Array([0x02, ...hList(long2Core.typed)]);
  const s21 = await castRun(['wallet', 'sign', hex(keccak256(long2Unsigned)), '--no-hash', '--private-key', PK0]);
  if (s21.ok) {
    const long2 = assembleTyped(long2Core.typed, sigFromHex(s21.out.trim()));
    const f = await send(long2);
    record('node', 'list:long2 envelope (65533-byte CALL)', 'node accepts it (RLP decodes)',
      `accepted=${f.accepted} ${f.detail}`, f.accepted);
  } else {
    record('node', 'list:long2 probe setup', 'cast wallet sign', message(s21), false);
  }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

let anvil: ReturnType<typeof spawn> | null = null;

async function main(): Promise<number> {
  // A free port per run: `process.exit` below would skip a `.finally`, so a leaked anvil from
  // an earlier run must never be in a position to answer this one (it did once — its spent
  // nonces turned every node probe into "nonce too low").
  const probe = createServer();
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const address = probe.address();
  const port = typeof address === 'object' && address !== null ? address.port : 0;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  RPC = `http://127.0.0.1:${port}`;

  anvil = spawn('anvil', ['--port', String(port), '--silent'], { stdio: 'ignore' });
  let up = false;
  for (let i = 0; i < 60; i++) {
    try { await rpc('eth_chainId', []); up = true; break; } catch { await new Promise((r) => setTimeout(r, 500)); }
  }
  if (!up) throw new Error(`anvil did not come up on ${RPC}`);

  for (const c of CONFIGS) await runWriter(c);
  // The per-config coverage rows are only trustworthy because each config's harness bytes
  // equal the oracle's; this row is what makes "every required branch was exercised" a claim
  // the run fails on rather than a claim a reader has to reconstruct from truncated output.
  const missingBranches = REQUIRED_BRANCHES.filter((b) => !coveredUnion.has(b));
  record('writer', '(writer matrix)', `all ${REQUIRED_BRANCHES.length} required branches covered`,
    missingBranches.length === 0 ? [...coveredUnion].sort().join(',') : `MISSING: ${missingBranches.join(',')}`,
    missingBranches.length === 0);
  for (const m of MUTATIONS) await runReader(m);
  await runNode();

  const failures = rows.filter((r) => !r.ok);
  const divergences = rows.filter((r) => r.divergence);
  const W0 = 26;
  const W1 = 54;
  const W2 = 44;
  const pad = (s: string, n: number): string => (s.length > n ? `${s.slice(0, n - 1)}…` : s.padEnd(n));
  console.log(`\n${'section'.padEnd(W0)}${'presentation'.padEnd(W1)}${'expected'.padEnd(W2)}actual`);
  console.log('-'.repeat(W0 + W1 + W2 + 60));
  for (const r of rows) {
    console.log(`${r.ok ? ' ' : '✗'} ${pad(r.section, W0)}${pad(r.presentation, W1)}${pad(r.expected, W2)}${r.actual}`);
  }
  console.log(`\nE-06 rows: ${rows.length}, failures: ${failures.length}, recorded divergences: ${divergences.length}`);
  for (const d of divergences) console.log(`  divergence: [${d.section}] ${d.presentation}: ${d.actual}`);
  if (failures.length > 0) {
    console.log('\nFAILURES:');
    for (const f of failures) console.log(`  [${f.section}] ${f.presentation}: expected ${f.expected} — got ${f.actual}`);
  }
  return failures.length === 0 ? 0 : 1;
}

main()
  .then((code) => { anvil?.kill(); process.exit(code); })
  .catch((error) => { console.error(error); anvil?.kill(); process.exit(1); });
