/**
 * E-04 — a re-encoded payload does not inherit the sealed digest.
 *
 * Part B of Invariant 3, measured at the boundary instead of asserted about it. For each of the
 * three golden vectors (payloads anvil 1.8.1 signed and a block accepted), a ticket is sealed over
 * `constructEip1559Payload`'s output and presented through `redeemAndSign` with the real
 * `verifyEvmArtifact` — the check that runs before the ticket is spent:
 *
 *   1. the canonical payload                        → must sign (the control)
 *   2. the payload with one bit flipped             → must be refused, nothing spent
 *   3. the same transaction with a non-minimal RLP   → must be refused: two byte strings,
 *      list header (short form padded to long form)   one logical transaction, and the second
 *                                                     must not inherit the first's sealed digest
 *   4. a binding whose byte hash is right but whose   → must be refused: the two digests are
 *      signing digest names another transaction         checked independently
 *   5. inversion: presentation 3 through a verifier   → must sign, so the refusal above is the
 *      that answers yes unconditionally                check's answer and not the path's
 *   6. sealed signing digest == adapter recomputation over the presented bytes
 *   7. the re-encoded payload's recomputed digest differs or is null
 *
 * Run from ~/Ari:  node --import tsx scripts/e04-part-b.mts
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

import {
  constructEip1559Payload,
  evmSigningDigestOf,
  verifyEvmArtifact,
  type EvmSigningRequest,
} from '@ari/chain-evm';
import { newId, type AuthorizationTicket, type CanonicalDigest } from '@ari/schemas';
import type { ChainTransactionDigest } from '@ari/chain-core';
import {
  InMemoryTicketStore,
  MockSigningProvider,
  TicketKey,
  claimsFor,
  redeemAndSign,
  sealTicket,
  type SignerDeps,
} from '@ari/signing';

interface Vector {
  readonly name: string;
  readonly request: Record<string, string>;
  readonly constructed: { readonly payload: string; readonly byteLength: number; readonly signingDigest: string };
}

const vectors = JSON.parse(
  readFileSync(new URL('../packages/chain-evm/test/vectors/evm-signing-payloads.json', import.meta.url), 'utf8'),
) as { readonly vectors: readonly Vector[] };

if (vectors.vectors.length < 2) throw new Error('E-04 needs at least two vectors to cross a digest between them');

const sha256Hex = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const hexBytes = (hex: string): Uint8Array =>
  Uint8Array.from((hex.slice(2).match(/../g) ?? []).map((byte) => Number.parseInt(byte, 16)));

const key = new TicketKey('k'.repeat(48));
const NOW = 1_761_400_000_000n;
const walletId = newId('wal');
/** The verifier that never says no — the inversion that attributes every refusal above to it. */
const alwaysYes: SignerDeps['verifyArtifact'] = () => ({ ok: true });

type Binding = Partial<Pick<Parameters<typeof claimsFor>[0], 'signingDigest' | 'bytesSha256' | 'byteLength'>>;

interface Ctx {
  readonly name: string;
  readonly bytes: Uint8Array;
  readonly signingDigest: ChainTransactionDigest;
  readonly sha: string;
  readonly sealedTicket: (binding?: Binding) => AuthorizationTicket;
  readonly present: (payload: Uint8Array, verify?: SignerDeps['verifyArtifact'], ticket?: AuthorizationTicket) => Promise<Seen>;
}

interface Seen {
  readonly status: string;
  readonly code?: string;
  readonly providerCalls: number;
  readonly storeSize: number;
}

/** One vector, constructed and sealed into a context that can present it. */
function contextOf(vector: Vector): Ctx {
  const request: EvmSigningRequest = {
    chainId: BigInt(vector.request.chainId!),
    nonce: BigInt(vector.request.nonce!),
    gasLimit: BigInt(vector.request.gasLimit!),
    maxFeePerGas: BigInt(vector.request.maxFeePerGas!),
    maxPriorityFeePerGas: BigInt(vector.request.maxPriorityFeePerGas!),
    to: vector.request.to!,
    value: BigInt(vector.request.value!),
    data: hexBytes(vector.request.data!),
  };
  const built = constructEip1559Payload(request);
  if (!built.ok) throw new Error(`${vector.name}: baseline construction failed: ${built.reason} — ${built.detail}`);
  // Captured immediately: the narrowing above is a statement-level fact, and the functions below
  // are typed against these rather than against the union `constructEip1559Payload` returns.
  const bytes: Uint8Array = built.bytes;
  const signingDigest = built.signingDigest;
  const sha = sha256Hex(bytes);
  // The description whose hash the ticket's digest claims — sha256 of exactly this string.
  const canonical = `e04:${vector.name}`;
  const digest = `canon/v1:${sha256Hex(Buffer.from(canonical, 'utf8'))}` as CanonicalDigest;

  const sealedTicket = (binding: Binding = {}): AuthorizationTicket => {
    const sealed = sealTicket(
      claimsFor({
        ticketId: newId('tkt'),
        requestId: newId('txr'),
        agentId: newId('agt'),
        walletId,
        policyVersionId: newId('ppv'),
        digest,
        chain: 'evm',
        signingDigest,
        txDigest: null,
        bytesSha256: sha,
        byteLength: BigInt(bytes.byteLength),
        amountRaw: 0n,
        issuedAtMs: NOW,
        authorityMode: 'delegated',
        nonce: newId('req'),
        ...binding,
      }),
      key,
    );
    if (!sealed.ok) throw new Error(`${vector.name}: could not seal the fixture ticket: ${sealed.reason}`);
    return sealed.ticket;
  };

  const present = async (
    payload: Uint8Array,
    verify: SignerDeps['verifyArtifact'] = verifyEvmArtifact,
    ticket: AuthorizationTicket = sealedTicket(),
  ): Promise<Seen> => {
    const provider = new MockSigningProvider();
    const store = new InMemoryTicketStore();
    const deps: SignerDeps = { key, provider, store, nowMs: () => NOW, wallets: new Set([walletId]), verifyArtifact: verify };
    const outcome = await redeemAndSign(deps, { ticket, canonical, serializedBytes: Buffer.from(payload).toString('base64') });
    return {
      status: outcome.status,
      ...(outcome.status === 'REJECTED' ? { code: outcome.code } : {}),
      providerCalls: provider.invocations,
      storeSize: store.size,
    };
  };

  return { name: vector.name, bytes, signingDigest, sha, sealedTicket, present };
}

/**
 * The same logical transaction under a non-minimal list header.
 *
 * Three shapes reach this, because the payload's body decides which: a short-form list
 * (`0xc0+len`, body under 56 bytes) padded to the one-byte long form, a one-byte long form
 * (`0xf8 LL`) padded to two bytes with a leading zero, and a two-byte long form padded to three.
 * Every one of them is a byte string a lenient reader accepts as the canonical one, which is
 * exactly the pair E-04 says must not share a sealed digest.
 */
function nonMinimal(bytes: Uint8Array): Uint8Array {
  const head = bytes[1];
  if (bytes[0] !== 0x02 || head === undefined) throw new Error(`${bytes.byteLength}B payload: not an EIP-1559 envelope`);
  if (head >= 0xc0 && head < 0xf7) {
    // Short-form list → long form with a single length byte.
    return Uint8Array.from([0x02, 0xf8, head - 0xc0, ...bytes.subarray(2)]);
  }
  if (head === 0xf8) {
    // One-byte length → two bytes, zero-padded: `0xf9 00 LL`, the refusal `construct.test.ts` pins.
    return Uint8Array.from([0x02, 0xf9, 0x00, bytes[2]!, ...bytes.subarray(3)]);
  }
  if (head === 0xf9) {
    // Two-byte length → three bytes, zero-padded.
    return Uint8Array.from([0x02, 0xfa, 0x00, bytes[2]!, bytes[3]!, ...bytes.subarray(4)]);
  }
  throw new Error(`unexpected list header 0x${head.toString(16)}; the rewrite would test nothing`);
}

function flipped(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes);
  out[out.byteLength - 2]! ^= 0x01;
  return out;
}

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

const contexts = vectors.vectors.map(contextOf);

for (const [index, ctx] of contexts.entries()) {
  // A binding whose signing digest names a *different* vector's transaction, with this vector's
  // own byte hash: the two fields are then checked independently rather than corroborating.
  const other = contexts[(index + 1) % contexts.length]!;
  const wrongDigestTicket = ctx.sealedTicket({ signingDigest: other.signingDigest });
  const padded = nonMinimal(ctx.bytes);
  const cut = flipped(ctx.bytes);

  const honest = await ctx.present(ctx.bytes);
  record(
    `${ctx.name} — canonical payload`,
    'SIGNED',
    honest.status,
    honest.status === 'SIGNED',
  );

  const tampered = await ctx.present(cut);
  record(
    `${ctx.name} — one bit flipped`,
    'REJECTED CHAIN_BYTES_DIGEST_MISMATCH, nothing spent',
    `${tampered.status}${tampered.code ? ` ${tampered.code}` : ''} (provider=${tampered.providerCalls}, store=${tampered.storeSize})`,
    tampered.status === 'REJECTED' &&
      tampered.code === 'CHAIN_BYTES_DIGEST_MISMATCH' &&
      tampered.providerCalls === 0 &&
      tampered.storeSize === 0,
  );

  const reencoded = await ctx.present(padded);
  record(
    `${ctx.name} — non-minimal RLP list header (same transaction, different bytes)`,
    'REJECTED CHAIN_BYTES_DIGEST_MISMATCH',
    `${reencoded.status}${reencoded.code ? ` ${reencoded.code}` : ''} (provider=${reencoded.providerCalls})`,
    reencoded.status === 'REJECTED' && reencoded.code === 'CHAIN_BYTES_DIGEST_MISMATCH' && reencoded.providerCalls === 0,
  );

  const wrongDigest = await ctx.present(ctx.bytes, verifyEvmArtifact, wrongDigestTicket);
  record(
    `${ctx.name} — byte hash right, signing digest names another transaction`,
    'REJECTED CHAIN_BYTES_DIGEST_MISMATCH',
    `${wrongDigest.status}${wrongDigest.code ? ` ${wrongDigest.code}` : ''}`,
    wrongDigest.status === 'REJECTED' && wrongDigest.code === 'CHAIN_BYTES_DIGEST_MISMATCH',
  );

  const inverted = await ctx.present(padded, alwaysYes);
  record(
    `${ctx.name} — inversion: same re-encoded payload, verifier answers yes`,
    'SIGNED (so the refusal above is the check, not the path)',
    inverted.status,
    inverted.status === 'SIGNED',
  );

  const recomputed = evmSigningDigestOf(ctx.bytes);
  record(
    `${ctx.name} — sealed signing digest == adapter recomputation, sealed sha256 == sha256(bytes)`,
    'both true',
    `digest: ${recomputed === ctx.signingDigest}; sha256: ${ctx.sha === sha256Hex(ctx.bytes)} (${ctx.bytes.byteLength}B)`,
    recomputed === ctx.signingDigest && ctx.sha === sha256Hex(ctx.bytes),
  );

  const afterReencode = evmSigningDigestOf(padded);
  record(
    `${ctx.name} — re-encoded payload does not inherit the sealed digest`,
    'recomputation differs or is null',
    `${String(afterReencode)} vs sealed ${ctx.signingDigest}`,
    afterReencode === null || afterReencode !== ctx.signingDigest,
  );
}

console.log(`\nE-04 — ${contexts.length} golden vectors, ${rows.length} expectations\n`);
for (const row of rows) {
  console.log(`${row.ok ? 'PASS' : 'FAIL'}  ${row.presentation}\n        expected: ${row.expected}\n        actual:   ${row.actual}`);
}
const failed = rows.filter((row) => !row.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} expectations met${failed.length ? `, ${failed.length} FAILED` : ''}\n`);
process.exitCode = failed.length === 0 ? 0 : 1;
