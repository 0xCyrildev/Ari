/**
 * E-02 — expiry is judged by the signer's own clock, and the shipped wiring's clock is wall time.
 *
 * The suite proves `redeemAndSign` honours whatever `nowMs` it is handed — but every test hands it a
 * fixed, injected value (`nowMs: () => NOW`), so nothing established that the *deployed* signer
 * supplies a live clock at all. This experiment measures the composition root instead of a fixture:
 * `startSigner` — the function `apps/signer` actually runs — with the suite's database, its real
 * store, and its real handler.
 *
 *   1. the runtime clock tracks wall time           → two reads 40ms apart differ, both near Date.now()
 *   2. an expired ticket, runtime clock             → 403 TICKET_EXPIRED, and the row is not consumed
 *   3. a ticket issued 60s in the future            → 403 TICKET_CLOCK_SKEW (self-reported time distrusted)
 *   4. a valid ticket, runtime clock                → 202, the right ticketId (the control)
 *   5. inversion: the same expired ticket through   → SIGNED: only the clock differs between 2 and 5,
 *      a clock the ticket's own fields drive          so the refusal in 2 is the clock's answer
 *   6. the row behind 5 is expired by wall time     → yet the SQL guard `expires_at_ms > $3` let it
 *      through, which records *whose* clock the database comparison is fed
 *
 * Cases 2/3/4 go through `signer.handle` — the shipped handler, bound to the shipped deps. Case 5
 * rebuilds the handle over a spread of those deps with only `nowMs` replaced: the inversion has to be
 * attributable to the clock and to nothing else in the path.
 *
 * Run from ~/Ari:  node --import tsx scripts/e02-signer-clock.mts
 */

import { createHash } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

import { constructEip1559Payload } from '@ari/chain-evm';
import { newId, type AuthorizationTicket, type CanonicalDigest } from '@ari/schemas';
import {
  TicketKey,
  claimsFor,
  redeemAndSign,
  sealTicket,
  TICKET_TTL_MS,
  type SigningAttempt,
} from '@ari/signing';
import { Pool } from 'pg';

import { startSigner } from '../apps/signer/src/main.js';
import { createSignHandler } from '../apps/signer/src/handler.js';
import { mintTicket, recordDecision, withTransaction } from '../packages/ledger/src/index.js';
import { DATABASE_URL } from '../tests/security/global-setup.js';

const key = new TicketKey('k'.repeat(48));
const walletId = newId('wal');
const wallNow = (): bigint => BigInt(Date.now());

const sha256Hex = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

/** One real payload: constructed, not fixture-shaped, so the byte check has something true to verify. */
const built = constructEip1559Payload({
  chainId: 31_337n,
  nonce: 7n,
  gasLimit: 21_000n,
  maxFeePerGas: 2_000_000_000n,
  maxPriorityFeePerGas: 1_000_000_000n,
  to: '0x3f2a1b0c4d5e6f708192a3b4c5d6e7f8091a2b3c',
  value: 1_000_000_000_000n,
  data: new Uint8Array(0),
});
if (!built.ok) throw new Error(`payload construction failed: ${built.reason} — ${built.detail}`);
// Captured immediately: the narrowing above is a statement-level fact, and the functions below
// are typed against these rather than against the union `constructEip1559Payload` returns.
const bytes: Uint8Array = built.bytes;
const signingDigest = built.signingDigest;

/** The description whose hash all three tickets seal — sha256 of exactly this string. */
const canonical = 'e02:signer-clock';
const digest = `canon/v1:${sha256Hex(Buffer.from(canonical, 'utf8'))}` as CanonicalDigest;

const artifact = {
  chain: 'evm' as const,
  signingDigest,
  txDigest: null,
  bytesSha256: sha256Hex(bytes),
  byteLength: BigInt(bytes.byteLength),
  bytes,
};

/** Seal a ticket over the artifact, with the issued-at time (and therefore expiry) chosen here. */
function claimsTicket(issuedAtMs: bigint, ttlMs: bigint = TICKET_TTL_MS): AuthorizationTicket {
  return seal(issuedAtMs, ttlMs, newId('tkt'));
}

function seal(issuedAtMs: bigint, ttlMs: bigint, ticketId: string): AuthorizationTicket {
  const claims = claimsFor(
    {
      ticketId,
      requestId: newId('txr'),
      agentId: newId('agt'),
      walletId,
      policyVersionId: newId('ppv'),
      digest,
      chain: 'evm',
      signingDigest,
      txDigest: null,
      bytesSha256: artifact.bytesSha256,
      byteLength: artifact.byteLength,
      amountRaw: 0n,
      issuedAtMs,
      authorityMode: 'delegated',
      nonce: newId('req'),
    },
    ttlMs,
  );
  const result = sealTicket(claims, key);
  if (!result.ok) throw new Error(`could not seal: ${result.reason}`);
  return result.ticket;
}

const attemptFor = (ticket: string): SigningAttempt => ({
  ticket,
  canonical,
  serializedBytes: Buffer.from(bytes).toString('base64'),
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

// --- the shipped composition root: real pool, real store, real handler, wall clock -----------------
const signer = await startSigner({
  ticketKey: key,
  databaseUrl: DATABASE_URL,
  databaseRole: 'ari_app',
  wallets: new Set([walletId]),
  port: 0, // ephemeral: the socket is not what is being measured, but the server is real
  host: '127.0.0.1',
  deliveryKey: null,
  logLevel: 'silent',
  version: 'e02',
});

// The owner-role pool mints; the signer redeems as `ari_app`, exactly as deployed.
const pool = new Pool({ connectionString: DATABASE_URL, max: 2 });

try {
  const now = wallNow();

  /**
   * Mint the row first, then seal over *its* id. `claimTicket` looks the row up by the ticket id the
   * seal carries, so a ticket sealed independently of its row finds nothing and reads as already
   * used — which is the refusal the first run of this script produced, and the reason these two
   * steps are ordered this way. The expiry arithmetic is asserted rather than trusted for the same
   * reason the signer asserts it: if the seal's window and the row's `expires_at_ms` were different
   * instants, the store comparison would be measuring something other than what the TS check measured.
   */
  const mintAndSeal = async (
    expiresAtMs: bigint,
    issuedAtMs: bigint,
  ): Promise<{ ticket: AuthorizationTicket; row: Awaited<ReturnType<typeof mintTicket>>; expiresAtMs: bigint }> => {
    if (issuedAtMs + TICKET_TTL_MS !== expiresAtMs) {
      throw new Error(`expiry arithmetic diverges: issued ${issuedAtMs} + TTL ${TICKET_TTL_MS} != row ${expiresAtMs}`);
    }
    const row = await withTransaction(pool, async (tx) => {
      const allowed = await recordDecision(tx, {
        orgId: newId('org'),
        requestId: newId('req'),
        policyVersionId: newId('ppv'),
        outcome: 'ALLOW',
        digest,
      });
      return mintTicket(tx, { decisionId: allowed.id, digest, walletId, artifact, expiresAtMs });
    });
    return { ticket: seal(issuedAtMs, TICKET_TTL_MS, row.id), row, expiresAtMs };
  };

  const valid = await mintAndSeal(now + 60_000n, now); // issued now, expires in 60s
  const expired = await mintAndSeal(now - 60_000n, now - 120_000n); // issued 120s ago, expired 60s ago
  // Issued 60s in the future — beyond the 5s skew bound. No row: this ticket is refused before the
  // store is consulted, and a row it can never reach would only add a way to be wrong.
  const aheadTicket = claimsTicket(now + 60_000n);

  // 1. Liveness: the deployed clock moves, and it is wall time.
  const t1 = signer.deps.nowMs();
  await sleep(40);
  const t2 = signer.deps.nowMs();
  const drift1 = Number(t1) - Date.now();
  const drift2 = Number(t2) - Date.now();
  record(
    'runtime deps.nowMs tracks wall time (two reads, 40ms apart)',
    't2 > t1, each within 100ms of Date.now()',
    `t2-t1=${Number(t2 - t1)}ms, drift=(${drift1}ms, ${drift2}ms)`,
    t2 > t1 && Math.abs(drift1) < 100 && Math.abs(drift2) < 100,
  );

  // 2. Expired, through the shipped handle: refused by that clock, and nothing spent.
  const expiredAttempt = attemptFor(expired.ticket);
  const refused = await signer.handle(expiredAttempt);
  const rowAfter = await pool.query<{ redeemed_at: Date | null }>(
    'SELECT redeemed_at FROM ari.signing_tickets WHERE id = $1',
    [expired.row.id],
  );
  const body2 = refused.body as { state?: string; code?: string; detail?: string };
  const rowState = rowAfter.rowCount === 0 ? 'ROW NOT FOUND' : (rowAfter.rows[0]?.redeemed_at ?? 'null');
  record(
    'expired ticket, runtime clock (through signer.handle)',
    '403 TICKET_EXPIRED, row not redeemed',
    `${refused.status} ${body2.code ?? body2.state}, redeemed_at=${rowState}`,
    refused.status === 403 &&
      body2.code === 'TICKET_EXPIRED' &&
      rowAfter.rowCount === 1 &&
      rowAfter.rows[0]?.redeemed_at == null,
  );

  // 3. Self-reported time in the future: the signer does not believe it.
  const skewed = await signer.handle(attemptFor(aheadTicket));
  const body3 = skewed.body as { state?: string; code?: string; detail?: string };
  record(
    'ticket issued 60s ahead, runtime clock',
    "403 TICKET_INVALID whose detail names the skew (issuedAtMs is the ticket's own claim)",
    `${skewed.status} ${body3.code ?? body3.state} — ${body3.detail ?? ''}`,
    skewed.status === 403 &&
      body3.code === 'TICKET_INVALID' &&
      /issued at .* ahead of this signer's/.test(body3.detail ?? ''),
  );

  // 4. Control: a valid ticket, same wiring, same clock — signs.
  const signed = await signer.handle(attemptFor(valid.ticket));
  const body4 = signed.body as { state?: string; ticketId?: string; code?: string; detail?: string };
  record(
    'valid ticket, runtime clock (control)',
    "202 with this ticket's id",
    `${signed.status} ${body4.ticketId ?? body4.state}${body4.code ? ` ${body4.code} — ${body4.detail ?? ''}` : ''}`,
    signed.status === 202 && body4.ticketId === valid.row.id,
  );

  // 5. The inversion: the same expired ticket, the same handle *shape*, one clock replaced by one the
  //    ticket's own fields can drive. If 2's refusal is the clock's, this signs.
  const inverted = { ...signer.deps, nowMs: () => expired.expiresAtMs - 1n };
  const invertedHandle = createSignHandler({
    sign: (request) => redeemAndSign(inverted, request),
  });
  const reattempt = await invertedHandle(expiredAttempt);
  const body5 = reattempt.body as { state?: string; ticketId?: string; code?: string; detail?: string };
  const case5Signed = reattempt.status === 202 && body5.ticketId === expired.row.id;
  record(
    'inversion — same expired ticket, clock = expiresAtMs - 1',
    '202 SIGNED (only the clock differs from case 2)',
    `${reattempt.status} ${body5.ticketId ?? body5.state}${body5.code ? ` ${body5.code} — ${body5.detail ?? ''}` : ''}`,
    case5Signed,
  );

  // 6. What case 5 proves about the database half. `claimTicket` documents this direction on purpose
  //    ("nowMs is the presenter's clock … that direction is the whole point"): the row's expiry is
  //    fixed at mint, and the comparison is against the signer's now, not the database's. Measured
  //    here because "the database checks expiry" is otherwise easy to read as "the database's own
  //    clock checks expiry", which is a different claim — credentials really do work that way
  //    (test-inventory xii), tickets do not.
  const expiredByWall = expired.row.expiresAtMs < wallNow();
  record(
    "the SQL expiry guard is fed the signer's clock (row is wall-expired, claim succeeded in case 5)",
    'expiresAtMs < now() by wall time, and case 5 still redeemed it',
    `row expiresAtMs=${expired.row.expiresAtMs}, wall now=${wallNow()}, case5=${case5Signed ? 'SIGNED' : 'not signed'}`,
    expiredByWall && case5Signed,
  );
} finally {
  await pool.end().catch(() => undefined);
  await signer.close().catch(() => undefined);
}

console.log(`\nE-02 — the signer's clock, through startSigner (${rows.length} expectations)\n`);
for (const row of rows) {
  console.log(`${row.ok ? 'PASS' : 'FAIL'}  ${row.presentation}\n        expected: ${row.expected}\n        actual:   ${row.actual}`);
}
const failed = rows.filter((row) => !row.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} expectations met${failed.length ? `, ${failed.length} FAILED` : ''}\n`);
process.exitCode = failed.length === 0 ? 0 : 1;
