/**
 * E-05 — the encoder's upper boundary, re-derived rather than re-asserted.
 *
 * C11 (the historical defect): an amount of 2^256 produced a **68.5-byte** calldata — `pad32` pads
 * and never truncates, so the word came out 65 hex digits long, the assembled string was odd-length,
 * and the node's answer about it was indistinguishable from a real revert. An encoder defect
 * reported as a fact about the chain. The suite now asserts the boundary at point values
 * (`encoding.test.ts`'s `describe('the uint256 boundary…')`, including byte-matching `cast` at
 * `type(uint256).max`). This experiment *re-derives* it: sweeps the neighbourhood of the boundary in
 * both encoders, checks every accepted value against an independent oracle (`cast calldata`), proves
 * the mechanical reason the boundary sits exactly at 2^256, and walks the same "top of the range"
 * question across the encoder's other numeric field and the other plane.
 *
 *   1. sweep: `uint256Hex`/`encodeTransfer` accept exactly [0, 2^256−1] over a 14-point set
 *   2. the signing-path encoder (`@ari/chain-evm`) takes the same partition, byte-equal on accepts
 *   3. independent oracle: `cast calldata` byte-equality at every accepted point; cast's verdict
 *      at 2^256 itself
 *   4. shape: every accepted encoding is 138 chars (68 bytes), even-length, and decodes back to
 *      the recipient and amount it was built from
 *   5. mechanics: for 2^256 the word is 65 digits → 137 assembled digits → odd → 68.5 bytes;
 *      the guard's boundary re-derived as "the word fits in 64 digits"
 *   6. layers: the schema refuses the negative, lets 2^256 through, and the encoder refuses that —
 *      plus a schema-bypassing negative, refused at the encoder too (defence in depth)
 *   7. anvil control: a well-formed eth_call answers, so the node is a working oracle
 *   8. the OTHER numeric field: `contract_call.value` has no encoder bound — emitted, then the
 *      node's verbatim answer to the 65-digit quantity (classification read from `describeError`,
 *      which cannot be executed from outside the package: `RpcFailure` is not exported)
 *   9. plane divergence at the odd-calldata boundary: the schema passes `0x123`, the simulation
 *      encoder emits it, the construction encoder throws on it, and the node refuses it
 *
 * Run from ~/Ari:  node --import tsx scripts/e05-encoder-boundary.mts
 */

import { execFile } from 'node:child_process';
import { spawn } from 'node:child_process';
import { promisify } from 'node:util';

import { CandidateTransaction } from '@ari/schemas';
import { encodeErc20TransferCalldata, evmCallFieldsFor } from '@ari/chain-evm';
// Path imports, not `@ari/simulation`: the package's index does not re-export `encoding.js`, and
// the suite's own drift-guard header explains why reaching workspace packages by path is the
// established pattern here.
import { encodeCall, encodeTransfer, pad32, uint256Hex } from '../packages/simulation/src/encoding.js';
import type { SimulationSubject } from '../packages/simulation/src/index.js';

const exec = promisify(execFile);

const RECIPIENT = '0x3f2a1b0c4d5e6f708192a3b4c5d6e7f8091a2b3c';
const TOKEN = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const WALLET = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266';
const UINT256_MAX = (1n << 256n) - 1n;

const commonFields = {
  requestId: 'req_0194a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b',
  agentId: 'agt_0194a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b',
  walletId: 'wal_0194a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b',
  deadline: '2026-12-31T23:59:59.000Z',
  idempotencyKey: 'e05-1',
  usdEstimate: null,
  replayProtection: {
    scheme: 'account_sequence',
    nonce: '12',
    chainId: '1',
    gasLimit: '21000',
    maxFeePerUnit: '20000000000',
    maxPriorityFeePerUnit: '1000000000',
  },
};

const parse = (input: Record<string, unknown>): CandidateTransaction => {
  const parsed = CandidateTransaction.safeParse(input);
  if (!parsed.success) throw new Error(`candidate rejected: ${parsed.error.message}`);
  return parsed.data;
};

const transferFor = (raw: string): CandidateTransaction =>
  parse({
    kind: 'transfer',
    chain: 'ethereum',
    asset: { kind: 'erc20', chain: 'ethereum', contract: TOKEN, symbol: 'USDC', decimals: 6 },
    amount: { raw, unit: 'usdc-6dp' },
    recipient: { chain: 'ethereum', address: RECIPIENT },
    ...commonFields,
  });

const contractCallFor = (over: Record<string, unknown>): CandidateTransaction =>
  parse({
    kind: 'contract_call',
    chain: 'ethereum',
    contract: TOKEN,
    selector: '0x095ea7b3',
    calldata: '0x',
    value: '0',
    ...commonFields,
    ...over,
  });

const subject = (candidate: CandidateTransaction): SimulationSubject => ({
  candidate,
  policyVersionId: 'ppv_0194a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b',
  walletAddress: WALLET,
});

interface Row {
  readonly presentation: string;
  readonly expected: string;
  readonly actual: string;
  readonly ok: boolean;
}
const rows: Row[] = [];
function record(presentation: string, expected: string, actual: string, ok: boolean): void {
  rows.push({ presentation, expected, actual, ok });
}

/** The neighbourhood of the boundary: both negatives, both edges, and four ways past the top. */
const SWEEP: Array<[string, bigint]> = [
  ['−2', -2n],
  ['−1', -1n],
  ['0', 0n],
  ['1', 1n],
  ['2', 2n],
  ['2^255−1', (1n << 255n) - 1n],
  ['2^255', 1n << 255n],
  ['2^256−2', UINT256_MAX - 1n],
  ['2^256−1 (max)', UINT256_MAX],
  ['2^256', 1n << 256n],
  ['2^256+1', (1n << 256n) + 1n],
  ['2^256+2^255', (1n << 256n) + (1n << 255n)],
  ['2^300', 1n << 300n],
  ['2^512', 1n << 512n],
];
const IN_RANGE = SWEEP.filter(([, v]) => v >= 0n && v <= UINT256_MAX);

interface CastVerdict {
  readonly ok: boolean;
  readonly stdout: string;
  readonly stderr: string;
}
async function castCalldata(amount: bigint): Promise<CastVerdict> {
  try {
    const { stdout, stderr } = await exec('cast', [
      'calldata',
      'transfer(address,uint256)',
      RECIPIENT,
      amount.toString(),
    ]);
    return { ok: true, stdout: stdout.trim(), stderr: stderr.trim() };
  } catch (error) {
    const e = error as { stdout?: string; stderr?: string; code?: number | string };
    return { ok: false, stdout: (e.stdout ?? '').trim(), stderr: (e.stderr ?? '').trim() };
  }
}

interface RpcAnswer {
  readonly result?: string;
  readonly error?: { readonly code?: number; readonly message?: string };
}
async function rpc(method: string, params: unknown[]): Promise<RpcAnswer> {
  const response = await fetch('http://127.0.0.1:9547', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return (await response.json()) as RpcAnswer;
}

const anvil = spawn('anvil', ['--port', '9547', '--silent'], { stdio: 'ignore' });
let anvilReady = false;
for (let attempt = 0; attempt < 50 && !anvilReady; attempt += 1) {
  try {
    await rpc('eth_chainId', []);
    anvilReady = true;
  } catch {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}
if (!anvilReady) {
  anvil.kill('SIGTERM');
  throw new Error('anvil did not answer on 127.0.0.1:9547 within 5s — the node-side cases cannot run');
}

try {
  // 1. The sweep through the simulation encoder.
  const accepted: string[] = [];
  const refused: string[] = [];
  for (const [label, value] of SWEEP) {
    try {
      uint256Hex(value);
      encodeTransfer(RECIPIENT, value);
      accepted.push(label);
    } catch {
      refused.push(label);
    }
  }
  const expectedAccepted = IN_RANGE.map(([label]) => label);
  record(
    'sweep — uint256Hex/encodeTransfer accept exactly [0, 2^256−1] over 14 boundary points',
    `accept ${JSON.stringify(expectedAccepted)}; refuse the 7 outside`,
    `accept ${JSON.stringify(accepted)}; refuse ${JSON.stringify(refused)}`,
    JSON.stringify(accepted) === JSON.stringify(expectedAccepted) && refused.length === 7,
  );

  // 2. The signing-path encoder takes the same partition, byte-equal where both accept (T10).
  const evmAccepted: string[] = [];
  const evmRefused: string[] = [];
  const drift: string[] = [];
  for (const [label, value] of SWEEP) {
    try {
      const bytes = encodeErc20TransferCalldata(RECIPIENT, value);
      evmAccepted.push(label);
      if (bytes !== encodeTransfer(RECIPIENT, value)) drift.push(label);
    } catch {
      evmRefused.push(label);
    }
  }
  record(
    'both encoders agree at the boundary — the simulated call and the signed bytes are one payment',
    'same accept/refuse partition as the simulation encoder; byte-equal on every accept',
    `accept ${JSON.stringify(evmAccepted)}, refuse ${evmRefused.length}, drift ${JSON.stringify(drift)}`,
    JSON.stringify(evmAccepted) === JSON.stringify(accepted) && drift.length === 0 && evmRefused.length === 7,
  );

  // 3. The independent oracle: cast, not this repository's own reasoning.
  const mismatches: string[] = [];
  for (const [, value] of IN_RANGE) {
    const verdict = await castCalldata(value);
    const ours = encodeTransfer(RECIPIENT, value);
    if (!verdict.ok || verdict.stdout !== ours) mismatches.push(`${value.toString().slice(0, 12)}…`);
  }
  const castAtTop = await castCalldata(1n << 256n);
  record(
    "oracle — cast calldata byte-equality at every accepted point; cast's verdict at 2^256",
    `byte-equal at all ${IN_RANGE.length} accepted points; cast refuses 2^256`,
    `${IN_RANGE.length - mismatches.length}/${IN_RANGE.length} match${mismatches.length ? `, mismatch ${JSON.stringify(mismatches)}` : ''}; cast at 2^256: exit ${castAtTop.ok ? '0 (ACCEPTED!)' : 'non-zero'} — ${castAtTop.stderr.split('\n')[0] ?? castAtTop.stdout.slice(0, 60)}`,
    mismatches.length === 0 && !castAtTop.ok,
  );

  // 4. Shape: 68 bytes, even-length, and it decodes back to what it was built from.
  const shapeFailures: string[] = [];
  for (const [, value] of IN_RANGE) {
    const data = encodeTransfer(RECIPIENT, value);
    const digits = data.slice(2);
    const amountWord = BigInt(`0x${digits.slice(72, 136)}`);
    const addressWord = `0x${digits.slice(8, 72)}`;
    const decodedRecipient = `0x${addressWord.slice(26)}`;
    if (
      data.length !== 138 ||
      digits.length % 2 !== 0 ||
      decodedRecipient !== RECIPIENT ||
      amountWord !== value ||
      addressWord.slice(2, 26) !== '0'.repeat(24)
    ) {
      shapeFailures.push(`${value.toString().slice(0, 12)}…`);
    }
  }
  record(
    'shape — every accepted encoding is 138 chars (68 bytes), even, and decodes back',
    'length 138, even digits, recipient and amount round-trip exactly',
    `${IN_RANGE.length - shapeFailures.length}/${IN_RANGE.length} well-shaped${shapeFailures.length ? `, failed ${JSON.stringify(shapeFailures)}` : ''}`,
    shapeFailures.length === 0,
  );

  // 5. The mechanical reason the boundary sits at 2^256 — C11 reproduced without triggering it.
  const topHex = (1n << 256n).toString(16); // 65 digits
  const maxHex = UINT256_MAX.toString(16); // 64 digits
  const unguardedTopDigits = 8 + 64 + pad32(topHex).length;
  const guardedTopDigits = 8 + 64 + pad32(maxHex).length;
  // The mechanical rule, stated independently of the guard: a non-negative value is encodable
  // exactly when its hex fits a 64-digit word. Compared against what the encoder actually did.
  const boundaryHolds = SWEEP.every(([, v]) => {
    const fits = v >= 0n && v.toString(16).length <= 64;
    let acceptedByEncoder = true;
    try {
      uint256Hex(v);
    } catch {
      acceptedByEncoder = false;
    }
    return fits === acceptedByEncoder;
  });
  record(
    'mechanics — the guard accepts exactly what fits a 64-digit word; 2^256 would be 68.5 bytes',
    'top word = 65 digits → 137 assembled digits (odd, 68.5 bytes); max = 64 → 136 (68 bytes); accept⟺ fits',
    `2^256 word=${topHex.length} digits → ${unguardedTopDigits} digits (${unguardedTopDigits / 2} bytes, odd=${unguardedTopDigits % 2 !== 0}); 2^256−1 word=${maxHex.length} → ${guardedTopDigits} digits (${guardedTopDigits / 2} bytes); boundary re-derived over sweep=${boundaryHolds}`,
    topHex.length === 65 &&
      maxHex.length === 64 &&
      unguardedTopDigits === 137 &&
      guardedTopDigits === 136 &&
      unguardedTopDigits % 2 === 1 &&
      boundaryHolds,
  );

  // 6. The layers: negatives are refused by the schema, the top of the range one layer down.
  const negativeParse = CandidateTransaction.safeParse({
    kind: 'transfer',
    chain: 'ethereum',
    asset: { kind: 'erc20', chain: 'ethereum', contract: TOKEN, symbol: 'USDC', decimals: 6 },
    amount: { raw: '-1', unit: 'usdc-6dp' },
    recipient: { chain: 'ethereum', address: RECIPIENT },
    ...commonFields,
  });
  const topParse = CandidateTransaction.safeParse({
    kind: 'transfer',
    chain: 'ethereum',
    asset: { kind: 'erc20', chain: 'ethereum', contract: TOKEN, symbol: 'USDC', decimals: 6 },
    amount: { raw: (1n << 256n).toString(), unit: 'usdc-6dp' },
    recipient: { chain: 'ethereum', address: RECIPIENT },
    ...commonFields,
  });
  if (!topParse.success) throw new Error('the schema was expected to let 2^256 through to the encoder');
  const topAtEncoder = encodeCall(subject(topParse.data));
  // A negative the schema never saw — the encoder's own layer, reached by construction.
  const bypassing = {
    ...transferFor('1'),
    amount: { raw: -1n, unit: 'usdc-6dp' },
  } as CandidateTransaction;
  const negativeAtEncoder = encodeCall(subject(bypassing));
  record(
    'layers — the schema refuses −1 and lets 2^256 through; the encoder refuses both',
    'parse(-1) fails; parse(2^256) succeeds then encodeCall → VALUE_NOT_UINT256; encoder also refuses a schema-bypassing negative',
    `parse(-1)=${negativeParse.success ? 'ACCEPTED (unexpected)' : 'refused'}, parse(2^256)=${topParse.success ? 'accepted' : 'refused'}, encoder(top)=${topAtEncoder.ok ? 'EMITTED' : topAtEncoder.reason}, encoder(bypass negative)=${negativeAtEncoder.ok ? 'EMITTED' : negativeAtEncoder.reason}`,
    !negativeParse.success &&
      topParse.success &&
      !topAtEncoder.ok &&
      topAtEncoder.reason === 'VALUE_NOT_UINT256' &&
      !negativeAtEncoder.ok &&
      negativeAtEncoder.reason === 'VALUE_NOT_UINT256' &&
      /negative/.test(negativeAtEncoder.detail),
  );

  // 7. The node as an oracle: a well-formed call must answer, so a refusal below means something.
  const control = await rpc('eth_call', [
    { to: TOKEN, from: WALLET, data: encodeTransfer(RECIPIENT, 2_000_000_000n) },
    'latest',
  ]);
  record(
    'anvil control — a well-formed eth_call answers',
    'result present, no error (fresh anvil has no code at the token, so 0x is a successful answer)',
    control.error ? `error ${control.error.code}: ${control.error.message}` : `result=${control.result}`,
    control.error === undefined && typeof control.result === 'string',
  );

  // 8. The other numeric field: contract_call.value has no encoder bound.
  const hugeValue = 1n << 256n;
  const hugeCall = contractCallFor({ value: hugeValue.toString() });
  const emitted = encodeCall(subject(hugeCall));
  const emittedValue = emitted.ok ? emitted.call.value : null;
  const nodeAnswer = await rpc('eth_call', [{ to: TOKEN, from: WALLET, data: '0x', value: emittedValue ?? '0x0' }, 'latest']);
  // The small-value control needs `from`: anvil's account #0 is prefunded, while a value sent from
  // the default zero address answers `-32003 insufficient funds` — a balance answer, not the
  // format answer this case is about. (First run of this script got exactly that, and the row
  // failed on the control rather than on the thing under test.)
  const smallValue = await rpc('eth_call', [{ to: TOKEN, from: WALLET, data: '0x', value: '0x1' }, 'latest']);
  record(
    "the encoder's other numeric field — contract_call.value at 2^256: emitted here, refused by the node",
    'encoder emits it unrefused (no upper bound on `value`; the signing path refuses ALL nonzero value via AUTHORITY_EXERCISED); node refuses the 65-digit quantity; small value from a funded account answers',
    `encoder=${emitted.ok ? `emitted ${emittedValue?.length ?? 0} chars (${emittedValue?.slice(0, 12)}…)` : `refused ${emitted.reason}`}; node at 2^256: ${nodeAnswer.error ? `error ${nodeAnswer.error.code}: ${nodeAnswer.error.message?.slice(0, 70)}` : `result=${nodeAnswer.result}`}; node at 0x1 from funded account: ${smallValue.error ? `error ${smallValue.error.code}: ${smallValue.error.message?.slice(0, 50)}` : `result=${smallValue.result}`}`,
    emitted.ok &&
      emittedValue === `0x1${'0'.repeat(64)}` &&
      nodeAnswer.error !== undefined &&
      smallValue.error === undefined,
  );

  // 9. Plane divergence at the odd-calldata boundary.
  const odd = contractCallFor({ calldata: '0x123' });
  const oddParsed = CandidateTransaction.safeParse({
    kind: 'contract_call',
    chain: 'ethereum',
    contract: TOKEN,
    selector: '0x095ea7b3',
    calldata: '0x123',
    value: '0',
    ...commonFields,
  });
  const oddSimulated = encodeCall(subject(odd));
  let constructionSays: string;
  try {
    const fields = evmCallFieldsFor(odd);
    constructionSays = fields.ok ? `EMITTED ${fields.fields.data.length} bytes` : `refused ${fields.reason}`;
  } catch (error) {
    constructionSays = `THREW: ${(error as Error).message.slice(0, 60)}`;
  }
  const oddNode = await rpc('eth_call', [
    { to: TOKEN, data: oddSimulated.ok ? oddSimulated.call.data : '0x' },
    'latest',
  ]);
  record(
    'odd calldata — schema passes it, the simulation encoder emits it, construction throws on it, the node refuses it',
    'all four observed: schema ok, simulation ok with odd-length data, construction refuses, node refuses',
    `schema=${oddParsed.success ? 'passed' : 'refused'}; simulation=${oddSimulated.ok ? `emitted ${oddSimulated.call.data.length} chars (${oddSimulated.call.data.length % 2 === 0 ? 'even' : 'odd'})` : oddSimulated.reason}; construction=${constructionSays}; node=${oddNode.error ? `error ${oddNode.error.code}: ${oddNode.error.message?.slice(0, 60)}` : `result=${oddNode.result}`}`,
    oddParsed.success &&
      oddSimulated.ok &&
      oddSimulated.call.data === '0x095ea7b3123' &&
      constructionSays.startsWith('THREW') &&
      /odd number of digits/.test(constructionSays) &&
      oddNode.error !== undefined,
  );
} finally {
  anvil.kill('SIGTERM');
}

console.log(`\nE-05 — the encoder's upper boundary (${rows.length} expectations)\n`);
for (const row of rows) {
  console.log(`${row.ok ? 'PASS' : 'FAIL'}  ${row.presentation}\n        expected: ${row.expected}\n        actual:   ${row.actual}`);
}
const failed = rows.filter((row) => !row.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} expectations met${failed.length ? `, ${failed.length} FAILED` : ''}\n`);
process.exitCode = failed.length === 0 ? 0 : 1;
