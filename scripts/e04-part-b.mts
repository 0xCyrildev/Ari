/**
 * E-04 — a re-encoded payload does not inherit the sealed digest.
 *
 * Part B of Invariant 3, measured at the boundary instead of asserted about it. A ticket is
 * sealed over the bytes `constructEip1559Payload` actually built, and that ticket is then
 * presented with four different payloads through the real `verifyEvmArtifact` — the check
 * `redeemAndSign` runs before the ticket is spent:
 *
 *   1. the canonical payload                       → must sign (the control)
 *   2. the payload with one bit flipped            → must be refused
 *   3. the same transaction with a zero-padded RLP  → must be refused: two byte strings,
 *      length (`0xf9 0x00 LL` instead of `0xf8 LL`)  one logical transaction, and the second
 *                                                    must not inherit the first's sealed digest
 *   4. a binding whose byte hash is right but whose  → must be refused: the two digests are
 *      signing digest names another transaction        checked independently, not as a pair
 *
 * And the inversion that makes 2–4 attributable to Part B rather than to anything else in the
 * path: the same three presentations run against a verifier that answers "yes" unconditionally
 * are all signed. Without the byte check the boundary signs whatever arrives; that is the
 * property the rest of this file exists to measure.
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
import {
  InMemoryTicketStore,
  MockSigningProvider,
  TicketKey,
  claimsFor,
  redeemAndSign,
  sealTicket,
  type SignerDeps,
} from '@ari/signing';

interface VectorFile {
  readonly vectors: ReadonlyArray<{
    readonly name: string;
    readonly request: Record<string, string>;
    readonly constructed: { readonly payload: string; readonly byteLength: number; readonly signingDigest: string };
  }>;
}

const vectors = JSON.parse(
  readFileSync(new URL('../packages/chain-evm/test/vectors/evm-signing-payloads.json', import.meta.url), 'utf8'),
) as VectorFile;

const source = vectors.vectors[1];
const other = vectors.vectors[0];
if (!source || !other) throw new Error('the vector file does not hold the two payloads E-04 needs');

const request: EvmSigningRequest = {
  chainId: BigInt(source.request.chainId!),
  nonce: BigInt(source.request.nonce!),
  gasLimit: BigInt(source.request.gasLimit!),
  maxFeePerGas: BigInt(source.request.maxFeePerGas!),
  maxPriorityFeePerGas: BigInt(source.request.maxPriorityFeePerUnit ?? source.request.maxPriorityFeePerGas!),
  to: source.request.to!,
  value: BigInt(source.request.value!),
  data: Uint8Array.from((source.request.data!.slice(2).match(/../g) ?? []).map((byte) => Number.parseInt(byte, 16))),
};

const built = constructEip1559Payload(request);
if (!built.ok) throw new Error(`baseline construction failed: ${built.reason} — ${built.detail}`);
// Captured immediately: the narrowing above is a statement-level fact, and the functions below
// are typed against these two rather than against the union `constructEip1559Payload` returns.
const bytes: Uint8Array = built.bytes;
const signingDigest = built.signingDigest;

const sha256Hex = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
/** The SHA-256 a ticket seals for this payload — computed once, so comparisons have a referent. */
const SEALED_SHA = sha256Hex(bytes);
const key = new TicketKey('k'.repeat(48));
const NOW = 1_761_400_000_000n;
const walletId = newId('wal');

/** The description whose hash the ticket's digest claims — sha256 of exactly this string. */
const canonical = `e04:${source.name}`;
const digest = `canon/v1:${sha256Hex(Buffer.from(canonical, 'utf8'))}` as CanonicalDigest;

type Binding = Partial<Pick<Parameters<typeof claimsFor>[0], 'signingDigest' | 'bytesSha256' | 'byteLength'>>;

/** Seal a ticket over the constructed bytes, with any binding field overridable. */
function sealedTicket(binding: Binding = {}): AuthorizationTicket {
  const claims = claimsFor({
    ticketId: newId('tkt'),
    requestId: newId('txr'),
    agentId: newId('agt'),
    walletId,
    policyVersionId: newId('ppv'),
    digest,
    chain: 'evm',
    signingDigest: signingDigest,
    txDigest: null,
    bytesSha256: SEALED_SHA,
    byteLength: BigInt(bytes.byteLength),
    amountRaw: 0n,
    issuedAtMs: NOW,
    authorityMode: 'delegated',
    nonce: newId('req'),
    ...binding,
  });
  const sealed = sealTicket(claims, key);
  if (!sealed.ok) throw new Error(`could not seal the fixture ticket: ${sealed.reason}`);
  return sealed.ticket;
}

/** One presentation: which payload, through which verifier, and what the boundary answered. */
async function present(
  payload: Uint8Array,
  verifyArtifact: SignerDeps['verifyArtifact'] = verifyEvmArtifact,
  ticket = sealedTicket(),
): Promise<{ status: string; code?: string; providerCalls: number; storeSize: number }> {
  const provider = new MockSigningProvider();
  const store = new InMemoryTicketStore();
  const deps: SignerDeps = {
    key,
    provider,
    store,
    nowMs: () => NOW,
    wallets: new Set([walletId]),
    verifyArtifact,
  };
  const outcome = await redeemAndSign(deps, {
    ticket,
    canonical,
    serializedBytes: Buffer.from(payload).toString('base64'),
  });
  return {
    status: outcome.status,
    ...(outcome.status === 'REJECTED' ? { code: outcome.code } : {}),
    providerCalls: provider.invocations,
    storeSize: store.size,
  };
}

/** Same logical transaction, non-minimal RLP list header: `0xf8 LL` → `0xf9 00 LL`. */
function zeroPadded(bytes: Uint8Array): Uint8Array {
  const head = Buffer.from(bytes);
  if (head[0] !== 0x02 || head[1] !== 0xf8) throw new Error('unexpected payload shape; the padding rewrite would test nothing');
  const out = new Uint8Array(bytes.byteLength + 1);
  out.set([0x02, 0xf9, 0x00, head[2]!], 0);
  out.set(bytes.subarray(3), 4);
  return out;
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

const canonicalBytes = bytes;
const paddedBytes = zeroPadded(canonicalBytes);
const flippedBytes = flipped(canonicalBytes);
// The byte hash and the length of the *canonical* payload, but a signing digest naming the
// other vector's transaction: the two digests have to be checked independently for this to
// be refused, and a comparison of the pair against each other would let it through.
const wrongDigestTicket = sealedTicket({ signingDigest: other.constructed.signingDigest as typeof signingDigest });

const honest = await present(canonicalBytes);
record('canonical payload', 'SIGNED', `${honest.status}`, honest.status === 'SIGNED');

const tampered = await present(flippedBytes);
record(
  'one bit flipped',
  'REJECTED CHAIN_BYTES_DIGEST_MISMATCH, nothing spent',
  `${tampered.status}${tampered.code ? ` ${tampered.code}` : ''} (provider=${tampered.providerCalls}, store=${tampered.storeSize})`,
  tampered.status === 'REJECTED' &&
    tampered.code === 'CHAIN_BYTES_DIGEST_MISMATCH' &&
    tampered.providerCalls === 0 &&
    tampered.storeSize === 0,
);

const reencoded = await present(paddedBytes);
record(
  'zero-padded RLP length (same transaction, different bytes)',
  'REJECTED CHAIN_BYTES_DIGEST_MISMATCH',
  `${reencoded.status}${reencoded.code ? ` ${reencoded.code}` : ''} (provider=${reencoded.providerCalls})`,
  reencoded.status === 'REJECTED' && reencoded.code === 'CHAIN_BYTES_DIGEST_MISMATCH' && reencoded.providerCalls === 0,
);

const wrongDigest = await present(canonicalBytes, verifyEvmArtifact, wrongDigestTicket);
record(
  'byte hash right, signing digest names another transaction',
  'REJECTED CHAIN_BYTES_DIGEST_MISMATCH',
  `${wrongDigest.status}${wrongDigest.code ? ` ${wrongDigest.code}` : ''}`,
  wrongDigest.status === 'REJECTED' && wrongDigest.code === 'CHAIN_BYTES_DIGEST_MISMATCH',
);

// The inversion: the same three refusals, through a verifier that never says no.
const alwaysYes: SignerDeps['verifyArtifact'] = () => ({ ok: true });
const inversion = await Promise.all([present(flippedBytes, alwaysYes), present(paddedBytes, alwaysYes), present(canonicalBytes, alwaysYes, wrongDigestTicket)]);
record(
  'inversion — same three presentations, verifier answers yes',
  'all three SIGNED (so the refusals above are Part B, not the path)',
  inversion.map((r) => r.status).join(', '),
  inversion.every((r) => r.status === 'SIGNED'),
);

// The digest equality E-04 names, stated on its own: the value sealed into the ticket is the
// value the adapter recomputes from the bytes, and the payload's SHA-256 is the payload's.
const recomputed = evmSigningDigestOf(canonicalBytes);
record(
  'sealed signing digest == adapter recomputation over the presented bytes',
  'true',
  `digest: ${recomputed === signingDigest}; sha256: ${SEALED_SHA === sha256Hex(canonicalBytes)}`,
  recomputed === signingDigest && SEALED_SHA === sha256Hex(canonicalBytes),
);
record(
  'a re-encoded payload does not inherit that digest',
  'recomputation differs or is null',
  `${String(evmSigningDigestOf(paddedBytes))} vs sealed ${signingDigest}`,
  (() => {
    const padded = evmSigningDigestOf(paddedBytes);
    return padded === null || padded !== signingDigest;
  })(),
);

console.log(`\nE-04 — ${source.name} (${bytes.byteLength} bytes, sealed ${signingDigest})\n`);
for (const row of rows) {
  console.log(`${row.ok ? 'PASS' : 'FAIL'}  ${row.presentation}\n        expected: ${row.expected}\n        actual:   ${row.actual}`);
}
const failed = rows.filter((row) => !row.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} expectations met${failed.length ? `, ${failed.length} FAILED` : ''}\n`);
process.exitCode = failed.length === 0 ? 0 : 1;
