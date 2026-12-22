/**
 * E-03 — double-settle, and the concurrency gate at the privilege the service holds.
 *
 * Two gaps in one experiment:
 *
 * (a) *Double-settle.* `settle` CASes on `status = 'HELD'`, but no test drives two settles of the
 *     same hold concurrently — the suite settles sequentially. The money question is whether two
 *     racing settles (a duplicate delivery, a retry after a lost response) move the money once.
 *
 * (b) *Property (vii) at the right privilege.* The suite's concurrency gate (`reservations.test.ts`
 *     the brief's example and the randomised schedule) runs through `withTransaction(pool, …)` —
 *     role `ari`, the table owner, outside both the grants and row security. The file's own header
 *     says an owner is blind to a class of bug, and points at the over-limit path that deleted its
 *     own idempotency claim while every test was green. So the gate is re-run here as `ari_app`
 *     with row security active.
 *
 * There are two lines of defence in front of the counter, and this experiment measures each with
 * the other held constant:
 *
 *   1. the *advisory lock*: `asTenant` takes `pg_advisory_xact_lock(orgId)` as its first
 *      statement and holds it to commit, so every production money transaction for one org
 *      serialises (`packages/identity/src/tenant.ts:97`; all of `authorize.ts`'s reserve/settle/
 *      release paths run through it). Cases 9–10 measure this line.
 *   2. the *SQL guard alone*: the counter's `current_reserved + settled + $5 <= max` single-statement
 *      check-and-increment, the reservation status CAS, and RLS — with the advisory lock removed.
 *      Cases 3–8 run this line: a scoped `ari_app` transaction that sets `ari.org_id` the way
 *      `asTenant` does but takes no lock. This is not a production shape; it is the shape that
 *      answers "if line 1 were gone, does line 2 hold?"
 *
 * Cases (all rows as `ari_app`, tenant-scoped, fresh org per case):
 *
 *   1. witness: the tenant shape really is role ari_app with this org's scope
 *   2. witness: the raw shape is too — RLS active, advisory lock absent
 *   3. the brief's own example (two $4,000 vs a $5,000 cap), raw — exactly one HELD
 *   4. the randomised schedule (the suite's general claim), raw, seeded and reproducible
 *   5. one idempotency key claimed by two concurrent raw transactions — money counted once
 *   6. a settle racing a new reserve near the cap, raw — the latent money bug (§ reservations
 *      header: cap checked against parked money only) in its concurrent form; the $2,000 must be
 *      refused under *either* serialisation
 *   7. two concurrent raw settles of ONE hold — one SETTLED, one NOT_HELD, counted once
 *   8. two concurrent raw `settleForRequest` on one request's daily+monthly holds — moved once
 *   9. the same duplicate delivery through `asTenant` — the production shape — moved once
 *  10. concurrent over-cap reserves through `asTenant` — one HELD, and the two critical sections
 *      do not overlap: the advisory lock itself, measured
 *
 * Run from ~/Ari:  node --import tsx scripts/e03-double-settle.mts
 */

import * as fc from 'fast-check';

import { asTenant } from '@ari/identity';
import { newId } from '@ari/schemas';
import {
  readCounter,
  reserve,
  settle,
  settleForRequest,
  verifyCounterIntegrity,
  withTransaction,
  type LedgerTx,
  type ReservationResult,
  type WindowKey,
} from '@ari/ledger';

import { connect } from '../tests/security/database.js';

const DOLLAR = 1_000_000n;
const usd = (whole: bigint): bigint => whole * DOLLAR;

/** The suite's general claim, pinned so this run can be reproduced exactly. */
const SCHEDULE_SEED = 20_261_222;
const SCHEDULE_RUNS = 15;

/** The role `ari-api` holds in production, opened with row security active. */
const appPool = await connect(16, 'ari_app');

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

function fixture(): WindowKey {
  return { orgId: newId('org'), agentId: newId('agt'), windowKey: '2026-12-22', dimension: 'daily_raw' };
}

/**
 * The raw shape: an `ari_app` transaction holding this tenant's scope, with **no advisory lock**.
 * The GUC is set exactly as `asTenant` sets it — this is line 2 on its own, not a production path.
 */
function raw<T>(orgId: string, fn: (tx: LedgerTx) => Promise<T>): Promise<T> {
  return withTransaction(appPool, async (tx) => {
    await tx.client.query(`SELECT set_config('ari.org_id', $1, true)`, [orgId]);
    return fn(tx);
  });
}

/** The production shape: `asTenant` — scope *and* the per-org advisory lock, first statement. */
function scoped<T>(orgId: string, fn: (tx: LedgerTx) => Promise<T>): Promise<T> {
  return asTenant(appPool, orgId, fn);
}

function held(results: ReservationResult[]): bigint {
  return results
    .filter((r): r is Extract<ReservationResult, { status: 'HELD' }> => r.status === 'HELD')
    .reduce((total, r) => total + r.reservedRaw, 0n);
}

const counterOf = (orgId: string, key: WindowKey) =>
  raw(orgId, (tx) => readCounter(tx.client, key));
const integrityOf = (orgId: string, key: WindowKey) =>
  raw(orgId, (tx) => verifyCounterIntegrity(tx.client, key));

interface ReserveArgs {
  readonly key: WindowKey;
  readonly amountRaw: bigint;
  readonly maxRaw: bigint;
  readonly idempotencyKey: string;
  /** Defaults to a fresh id; the duplicate-delivery cases pass their own so `settleForRequest` can find the holds. */
  readonly requestId?: string;
}
function reserveInput(args: ReserveArgs) {
  return {
    ...args.key,
    amountRaw: args.amountRaw,
    maxRaw: args.maxRaw,
    requestId: args.requestId ?? newId('txr'),
    idempotencyKey: args.idempotencyKey,
    policyVersionId: newId('ppv'),
  };
}

try {
  // 1 + 2. The two shapes, witnessed rather than assumed.
  const witnessKey = fixture();
  const tenantWitness = await scoped(witnessKey.orgId, (tx) =>
    tx.client.query<{ role: string; org: string }>(
      `SELECT current_user AS role, current_setting('ari.org_id', true) AS org`,
    ),
  );
  record(
    'witness — production shape (asTenant) runs as the service role with this tenant scope',
    'role=ari_app, ari.org_id=<this org>',
    `role=${tenantWitness.rows[0]?.role}, ari.org_id=${tenantWitness.rows[0]?.org}`,
    tenantWitness.rows[0]?.role === 'ari_app' && tenantWitness.rows[0]?.org === witnessKey.orgId,
  );

  const rawWitness = await raw(witnessKey.orgId, (tx) =>
    tx.client.query<{ role: string; org: string; rls: boolean }>(
      `SELECT current_user AS role, current_setting('ari.org_id', true) AS org,
              (SELECT relrowsecurity FROM pg_class WHERE oid = 'ari.reservations'::regclass) AS rls`,
    ),
  );
  record(
    'witness — raw shape (no advisory lock) is the same role, RLS on the money table',
    'role=ari_app, scope set, relrowsecurity=true',
    `role=${rawWitness.rows[0]?.role}, ari.org_id=${rawWitness.rows[0]?.org}, rls=${rawWitness.rows[0]?.rls}`,
    rawWitness.rows[0]?.role === 'ari_app' &&
      rawWitness.rows[0]?.org === witnessKey.orgId &&
      rawWitness.rows[0]?.rls === true,
  );

  // 3. The brief's own example, at the service's privilege instead of the owner's.
  const exampleKey = fixture();
  const cap3 = usd(5_000n);
  const example = await Promise.all(
    [1, 2].map((n) =>
      raw(exampleKey.orgId, (tx) =>
        reserve(tx, reserveInput({ key: exampleKey, amountRaw: usd(4_000n), maxRaw: cap3, idempotencyKey: `batch-${n}` })),
      ),
    ),
  );
  const counter3 = await counterOf(exampleKey.orgId, exampleKey);
  record(
    "the brief's example raw — two $4,000 requests against a $5,000 cap, as ari_app with RLS",
    'exactly one HELD, one refused; held total and counter = $4,000',
    `statuses=${JSON.stringify(example.map((r) => r.status).sort())}, held=${held(example)}, counter=${counter3?.reservedRaw}`,
    example.map((r) => r.status).sort().join(',') === 'HELD,LIMIT_EXCEEDED' &&
      held(example) === usd(4_000n) &&
      counter3?.reservedRaw === usd(4_000n),
  );

  // 4. The general claim: never more than the cap, whatever the schedule — seeded, so a failure
  //    names its counterexample and this run can be replayed byte-for-byte.
  //    The window key is a date because `014`'s `reservations_window_matches_dimension` requires
  //    `daily*` keys to be `YYYY-MM-DD` — the first version of this script used 'sched' and the
  //    constraint, not the guard, is what refused it.
  const scheduleKey = { ...fixture(), windowKey: '2026-12-20' } as WindowKey;
  let admittedMax = 0n;
  let committedMax = 0n;
  let scheduleDetail = '';
  let scheduleOk = true;
  try {
    await fc.assert(
      fc.asyncProperty(
        fc.array(fc.bigInt({ min: 1n, max: usd(1_000n) }), { minLength: 8, maxLength: 12 }),
        async (amounts) => {
          const key: WindowKey = { ...scheduleKey, orgId: newId('org'), agentId: newId('agt') };
          const cap = usd(5_000n);
          const results = await Promise.all(
            amounts.map((amountRaw, index) =>
              raw(key.orgId, (tx) =>
                reserve(tx, reserveInput({ key, amountRaw, maxRaw: cap, idempotencyKey: `sched-${index}` })),
              ),
            ),
          );
          const admitted = held(results);
          const counter = await counterOf(key.orgId, key);
          const committed = (counter?.reservedRaw ?? 0n) + (counter?.settledRaw ?? 0n);
          const integrity = await integrityOf(key.orgId, key);
          if (admitted > cap) throw new Error(`schedule admitted ${admitted} over cap ${cap}`);
          if (committed > cap) throw new Error(`counter committed ${committed} over cap ${cap}`);
          if (admitted !== (counter?.reservedRaw ?? 0n)) {
            throw new Error(`held sum ${admitted} != counter ${counter?.reservedRaw}`);
          }
          if (!integrity.ok) throw new Error(`counter ${integrity.counterRaw} != ledger ${integrity.derivedRaw}`);
          if (admitted > admittedMax) admittedMax = admitted;
          if (committed > committedMax) committedMax = committed;
        },
      ),
      { seed: SCHEDULE_SEED, numRuns: SCHEDULE_RUNS, endOnFailure: true },
    );
    scheduleDetail = `${SCHEDULE_RUNS}/${SCHEDULE_RUNS} schedules, max admitted ${admittedMax}, max committed ${committedMax}, integrity after each`;
  } catch (error) {
    scheduleOk = false;
    scheduleDetail = `${(error as Error).message.split('\n')[0]} (seed ${SCHEDULE_SEED})`;
  }
  record(
    'the randomised schedule raw — the suite’s general claim at ari_app, seeded',
    `all ${SCHEDULE_RUNS} schedules admit ≤ $5,000, held sum = counter, integrity holds`,
    scheduleDetail,
    scheduleOk,
  );

  // 5. One idempotency key, two concurrent claims: the money is counted once.
  const key5 = fixture();
  const cap5 = usd(1_000n);
  const sameKey = await Promise.all(
    [1, 2].map(() =>
      raw(key5.orgId, (tx) =>
        reserve(tx, reserveInput({ key: key5, amountRaw: usd(400n), maxRaw: cap5, idempotencyKey: 'the-key' })),
      ),
    ),
  );
  const counter5 = await counterOf(key5.orgId, key5);
  record(
    'one idempotency key, two concurrent raw claims',
    'one HELD + one ALREADY_HELD; counter holds the amount exactly once',
    `statuses=${JSON.stringify(sameKey.map((r) => r.status).sort())}, counter=${counter5?.reservedRaw}`,
    sameKey.map((r) => r.status).sort().join(',') === 'ALREADY_HELD,HELD' && counter5?.reservedRaw === usd(400n),
  );

  // 6. A settle racing a new reserve near the cap — the money bug from the reservations header,
  //    in its concurrent form. Under either serialisation the $2,000 must be refused: the window
  //    holds $4,000 of settled money either way, and $4,000 + $2,000 > $5,000.
  const key6 = fixture();
  const cap6 = usd(5_000n);
  const hold6 = await raw(key6.orgId, (tx) =>
    reserve(tx, reserveInput({ key: key6, amountRaw: usd(4_000n), maxRaw: cap6, idempotencyKey: 'held-then-raced' })),
  );
  if (hold6.status !== 'HELD') throw new Error(`expected the first hold, got ${hold6.status}`);
  const [settled6, raced6] = await Promise.all([
    raw(key6.orgId, (tx) => settle(tx, hold6.reservationId)),
    raw(key6.orgId, (tx) =>
      reserve(tx, reserveInput({ key: key6, amountRaw: usd(2_000n), maxRaw: cap6, idempotencyKey: 'raced-reserve' })),
    ),
  ]);
  const counter6 = await counterOf(key6.orgId, key6);
  const integrity6 = await integrityOf(key6.orgId, key6);
  record(
    'a settle racing a new reserve near the cap, raw — the latent money bug under concurrency',
    'the $2,000 refused under either serialisation; final counter ($0 parked, $4,000 settled); integrity',
    `settle=${settled6.status}, reserve=${raced6.status}, counter=(reserved ${counter6?.reservedRaw}, settled ${counter6?.settledRaw}), integrity=${integrity6.ok}`,
    settled6.status === 'SETTLED' &&
      raced6.status === 'LIMIT_EXCEEDED' &&
      counter6?.reservedRaw === 0n &&
      counter6?.settledRaw === usd(4_000n) &&
      integrity6.ok,
  );

  // 7. Two concurrent settles of the SAME hold — the double-settle proper.
  const key7 = fixture();
  const hold7 = await raw(key7.orgId, (tx) =>
    reserve(tx, reserveInput({ key: key7, amountRaw: usd(700n), maxRaw: usd(1_000n), idempotencyKey: 'settle-me-twice' })),
  );
  if (hold7.status !== 'HELD') throw new Error(`expected the hold, got ${hold7.status}`);
  const settles7 = await Promise.all(
    [1, 2].map(() => raw(key7.orgId, (tx) => settle(tx, hold7.reservationId))),
  );
  const counter7 = await counterOf(key7.orgId, key7);
  const integrity7 = await integrityOf(key7.orgId, key7);
  record(
    'two concurrent settles of one hold, raw — the double-settle',
    'exactly one SETTLED, one NOT_HELD; settled counted once; integrity',
    `statuses=${JSON.stringify(settles7.map((s) => s.status).sort())}, counter=(reserved ${counter7?.reservedRaw}, settled ${counter7?.settledRaw}, settledRequests ${counter7?.settledRequests}), integrity=${integrity7.ok}`,
    settles7.map((s) => s.status).sort().join(',') === 'NOT_HELD,SETTLED' &&
      counter7?.reservedRaw === 0n &&
      counter7?.settledRaw === usd(700n) &&
      counter7?.settledRequests === 1 &&
      integrity7.ok,
  );

  // 8 + 9. A duplicate delivery: two `settleForRequest` for one request holding a daily and a
  // monthly claim. Case 8 runs raw (no lock — the CAS decides); case 9 runs through `asTenant`
  // (the lock decides first). Both must move $1,000 total exactly once.
  const duplicateDelivery = async (
    shape: typeof raw,
    label: string,
  ): Promise<{ total: bigint; loserRows: number; ok: boolean; detail: string }> => {
    const key: WindowKey = { ...fixture(), windowKey: '2026-12-21' };
    const month: WindowKey = { ...key, windowKey: '2026-12', dimension: 'monthly_raw' };
    const requestId = newId('txr');
    const daily = await shape(key.orgId, (tx) =>
      reserve(tx, reserveInput({ key, amountRaw: usd(500n), maxRaw: usd(1_000n), idempotencyKey: 'two-windows', requestId })),
    );
    const monthly = await shape(key.orgId, (tx) =>
      reserve(tx, reserveInput({ key: month, amountRaw: usd(500n), maxRaw: usd(20_000n), idempotencyKey: 'two-windows', requestId })),
    );
    if (daily.status !== 'HELD' || monthly.status !== 'HELD') {
      return { total: -1n, loserRows: -1, ok: false, detail: `holds failed: ${daily.status}/${monthly.status}` };
    }
    const deliveries = await Promise.all([
      shape(key.orgId, (tx) => settleForRequest(tx, key.orgId, requestId)),
      shape(key.orgId, (tx) => settleForRequest(tx, key.orgId, requestId)),
    ]);
    const total = deliveries[0].settledRaw + deliveries[1].settledRaw;
    const loser = deliveries[0].settledRaw === 0n ? deliveries[0] : deliveries[1];
    const dailyCounter = await counterOf(key.orgId, key);
    const monthCounter = await counterOf(key.orgId, month);
    const dailyIntegrity = await integrityOf(key.orgId, key);
    const monthIntegrity = await integrityOf(key.orgId, month);
    const ok =
      total === usd(1_000n) &&
      dailyCounter?.reservedRaw === 0n &&
      dailyCounter?.settledRaw === usd(500n) &&
      dailyCounter?.settledRequests === 1 &&
      monthCounter?.reservedRaw === 0n &&
      monthCounter?.settledRaw === usd(500n) &&
      monthCounter?.settledRequests === 1 &&
      dailyIntegrity.ok &&
      monthIntegrity.ok;
    const detail =
      `${label}: moved total=${total}, loser moved=${loser.settledRaw} after seeing ${loser.rows} HELD row(s); ` +
      `daily=(${dailyCounter?.reservedRaw}/${dailyCounter?.settledRaw}), monthly=(${monthCounter?.reservedRaw}/${monthCounter?.settledRaw}), integrity=${dailyIntegrity.ok && monthIntegrity.ok}`;
    return { total, loserRows: loser.rows, ok, detail };
  };

  const dupRaw = await duplicateDelivery(raw, 'raw (CAS decides)');
  record(
    'duplicate delivery raw — two concurrent settleForRequest over daily+monthly holds',
    'exactly $1,000 moved once across both windows; counters exact; integrity both windows',
    dupRaw.detail,
    dupRaw.ok,
  );

  const dupScoped = await duplicateDelivery(scoped, 'asTenant (lock decides first)');
  record(
    'duplicate delivery through asTenant — the production shape',
    'exactly $1,000 moved once across both windows; counters exact; integrity both windows',
    dupScoped.detail,
    dupScoped.ok,
  );

  // 10. The advisory lock itself, measured: two concurrent over-cap reserves for one org through
  //     `asTenant` — one HELD, one refused, and the two critical sections do not overlap.
  const key10 = fixture();
  const cap10 = usd(5_000n);
  const intervals: Array<{ start: number; end: number }> = [];
  const overCap = await Promise.all(
    [1, 2].map((n) =>
      scoped(key10.orgId, async (tx) => {
        const start = Date.now();
        const result = await reserve(tx, reserveInput({ key: key10, amountRaw: usd(4_000n), maxRaw: cap10, idempotencyKey: `locked-${n}` }));
        intervals.push({ start, end: Date.now() });
        return result;
      }),
    ),
  );
  const sorted = [...intervals].sort((a, b) => a.start - b.start);
  const first = sorted[0];
  const second = sorted[1];
  if (sorted.length !== 2 || first === undefined || second === undefined) {
    throw new Error(`expected two critical sections, observed ${sorted.length}`);
  }
  const disjoint = first.end <= second.start;
  const counter10 = await counterOf(key10.orgId, key10);
  record(
    'concurrent over-cap reserves through asTenant — the per-org advisory lock, measured',
    'one HELD, one refused; the two critical sections do not overlap',
    `statuses=${JSON.stringify(overCap.map((r) => r.status).sort())}, counter=${counter10?.reservedRaw}, intervals=[${first.start}..${first.end}] vs [${second.start}..${second.end}] disjoint=${disjoint}`,
    overCap.map((r) => r.status).sort().join(',') === 'HELD,LIMIT_EXCEEDED' &&
      counter10?.reservedRaw === usd(4_000n) &&
      disjoint,
  );
} finally {
  await appPool.end().catch(() => undefined);
}

console.log(`\nE-03 — double-settle and the concurrency gate at ari_app (${rows.length} expectations)\n`);
for (const row of rows) {
  console.log(`${row.ok ? 'PASS' : 'FAIL'}  ${row.presentation}\n        expected: ${row.expected}\n        actual:   ${row.actual}`);
}
const failed = rows.filter((row) => !row.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} expectations met${failed.length ? `, ${failed.length} FAILED` : ''}\n`);
process.exitCode = failed.length === 0 ? 0 : 1;
