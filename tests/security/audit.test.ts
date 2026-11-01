/**
 * The audit trail's two promises, tested against a database that can say no.
 *
 * "Append-only from the application's perspective" is what a compromised-app
 * attacker is left with, so the tests here split on purpose: half are the trigger
 * (which stops a bug in the writer) and half are the *grants* (which stop whoever
 * holds the application's credential). A suite that only ever connects as the
 * table owner proves the weaker of the two and reads as though it proved the
 * stronger.
 */

import { newId } from '@ari/schemas';
import {
  GENESIS,
  appendEvent,
  secretRef,
  verifyChain,
  type AuditEventTypeValue,
  type SafeLogFields,
} from '@ari/audit';
import { recordDecision, withTransaction } from '@ari/ledger';
import { Pool, type PoolClient } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { connect, DATABASE_URL } from './database.js';

let pool: Awaited<ReturnType<typeof connect>>;
let privileged: Pool;

beforeAll(async () => {
  pool = await connect();
  // Its own one-client pool for the SET ROLE tests: a released client returns to
  // the pool, and a session still running as `ari_app` would quietly change the
  // privileges of whichever test borrowed it next.
  privileged = new Pool({
    connectionString: DATABASE_URL,
    max: 1,
  });
});

afterAll(async () => {
  await privileged?.end();
  await pool?.end();
});

/** Run `fn` as the unprivileged application role, and always put the session back. */
async function asApp<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await privileged.connect();
  try {
    await client.query(`SET ROLE ari_app`);
    return await fn(client);
  } finally {
    await client.query(`RESET ROLE`).catch(() => undefined);
    client.release();
  }
}

async function append(orgId: string, eventType: AuditEventTypeValue) {
  return withTransaction(pool, (tx) =>
    appendEvent(tx, {
      orgId,
      actor: newId('agt'),
      actorType: 'agent',
      eventType,
      requestId: newId('req'),
      metadata: { reason: eventType },
    }),
  );
}

describe('what the verifier answers when rows are genuinely gone', () => {
  /**
   * Removal, the way an operator with DDL would actually do it, and undone.
   *
   * The `003` hatch cannot remove a row — see the refusal test below — so the verifier is put in
   * front of a genuinely shorter chain by disabling the one trigger that stood in the way, inside a
   * transaction that always rolls back. `ALTER TABLE … DISABLE TRIGGER <name>` is transactional in
   * Postgres, so the guard is back the moment this returns, and the last assertion proves the rows
   * came back with it. A test about deletion that leaves deletions behind is worse than no test.
   */
  async function withinRemoval<T>(orgId: string, body: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(`ALTER TABLE ari.audit_events DISABLE TRIGGER audit_events_append_only`);
      const result = await body(client);
      await client.query('ROLLBACK');
      const survived = await client.query<{ n: string }>(
        `SELECT count(*) AS n FROM ari.audit_events WHERE org_id = $1`,
        [orgId],
      );
      expect(survived.rows[0]?.n).toBe('5');
      return result;
    } finally {
      client.release();
    }
  }

  async function chain(orgId: string, count: number): Promise<void> {
    for (let i = 0; i < count; i += 1) await append(orgId, 'agent.created');
  }

  it('refuses DELETE under the amendment hatch, rather than reporting a silent zero-row no-op', async () => {
    // The finding this test exists to keep fixed: in a BEFORE DELETE row trigger `NEW` is null, and
    // returning null from a BEFORE trigger means "skip this row". `003`'s hatch returned `NEW` for
    // every operation, so under `SET LOCAL ari.audit_maintenance = 'amend'` UPDATE worked (measured:
    // `UPDATE 1`) while DELETE reported `DELETE 0` against a row that was plainly there — an
    // operator reading that would conclude the row did not exist. The hatch now refuses deletion
    // loudly: amending a trail is an edit, and removing history is not an amendment.
    const orgId = newId('org');
    await chain(orgId, 5);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(`SET LOCAL ari.audit_maintenance = 'amend'`);
      await expect(
        client.query(`DELETE FROM ari.audit_events WHERE org_id = $1 AND seq = (SELECT min(seq) FROM ari.audit_events WHERE org_id = $1)`, [orgId]),
      ).rejects.toThrow(/not permitted, even under amendment/);
      await client.query('ROLLBACK');
    } finally {
      client.release();
    }
    // And UPDATE still works under the same flag, so this is a refusal of one operation, not a
    // hatch that stopped functioning.
    const update = await pool.connect();
    try {
      await update.query('BEGIN');
      await update.query(`SET LOCAL ari.audit_maintenance = 'amend'`);
      const amended = await update.query(
        `UPDATE ari.audit_events SET severity = severity WHERE org_id = $1`,
        [orgId],
      );
      expect(amended.rowCount).toBe(5);
      await update.query('ROLLBACK');
    } finally {
      update.release();
    }
  });

  it('detects a deleted middle run as one LINK break, at the row after the gap', async () => {
    const orgId = newId('org');
    await chain(orgId, 5);
    expect((await verifyChain(pool, orgId)).ok).toBe(true);

    const report = await withinRemoval(orgId, async (client) => {
      const before = await client.query<{ n: string; seqs: string }>(
        `SELECT count(*)::text AS n, string_agg(seq::text, ',' ORDER BY seq) AS seqs
           FROM ari.audit_events WHERE org_id = $1`,
        [orgId],
      );
      const removed = await client.query(
        `DELETE FROM ari.audit_events WHERE org_id = $1 AND seq IN (
           SELECT seq FROM ari.audit_events WHERE org_id = $1 ORDER BY seq OFFSET 1 LIMIT 2
         )`,
        [orgId],
      );
      expect(removed.rowCount, `rows before: ${before.rows[0]?.n} seqs: ${before.rows[0]?.seqs}`).toBe(2);
      return verifyChain(client, orgId);
    });

    // Exactly one break, and it is the *link* rather than a hash: the surviving rows are
    // unmodified, so their own content still hashes correctly. What fails is the claim about what
    // came before. A verifier that only recomputed per-row hashes would call this trail clean.
    expect(report.ok).toBe(false);
    expect(report.breaks).toHaveLength(1);
    expect(report.breaks[0]?.kind).toBe('LINK');
    expect(report.events).toBe(3);
  });

  it('cannot detect a deleted tail, which is the ceiling stated rather than oversold', async () => {
    const orgId = newId('org');
    await chain(orgId, 5);
    const before = await verifyChain(pool, orgId);

    const report = await withinRemoval(orgId, async (client) => {
      await client.query(
        `DELETE FROM ari.audit_events WHERE org_id = $1 AND seq IN (
           SELECT seq FROM ari.audit_events WHERE org_id = $1 ORDER BY seq DESC LIMIT 2
         )`,
        [orgId],
      );
      return verifyChain(client, orgId);
    });

    // `ok: true` here is not a defect, it is a property of a hash chain with no external witness:
    // the three surviving rows are internally consistent, so the verifier answers the question it
    // was built. Making truncation visible needs a head held somewhere else, which is why the
    // report carries `head` at all — Certificate Transparency closes this with a signed tree head,
    // consistency proofs and monitors, and ari has none of the three. This assertion exists so the
    // day someone claims tamper-evidence without that qualifier, a test fails.
    expect(report.ok).toBe(true);
    expect(report.events).toBe(3);
    expect(report.head).not.toBe(before.head);
  });

  it('refuses TRUNCATE without a stated amendment, and honours one with it', async () => {
    const orgId = newId('org');
    await chain(orgId, 5);
    // Scoped to the tenant this test owns. The first version counted `audit_events` globally and
    // failed one combined run in — not because a TRUNCATE landed, but because fifteen parallel
    // workers append while this file runs, so a global count is a count of everybody's history.
    // `count … WHERE org_id = …`, or count nothing.
    const before = await pool.query<{ n: string }>(
      `SELECT count(*) AS n FROM ari.audit_events WHERE org_id = $1`,
      [orgId],
    );
    expect(before.rows[0]?.n).toBe('5');

    // `003`'s guard is `BEFORE UPDATE OR DELETE … FOR EACH ROW`; Postgres also supports TRUNCATE
    // triggers, and there was none — so the one statement that empties every tenant's history was
    // outside what "append-only" meant. `018` adds it, on the same flag.
    await expect(pool.query(`TRUNCATE TABLE ari.audit_events`)).rejects.toThrow(/append-only/);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(`SET LOCAL ari.audit_maintenance = 'amend'`);
      await client.query(`TRUNCATE TABLE ari.audit_events`);
      await client.query('ROLLBACK');
    } finally {
      client.release();
    }

    const after = await pool.query<{ n: string }>(
      `SELECT count(*) AS n FROM ari.audit_events WHERE org_id = $1`,
      [orgId],
    );
    expect(after.rows[0]?.n).toBe('5');
  });
});

describe('the chain', () => {
  it('starts from genesis and links every event after it', async () => {
    const orgId = newId('org');
    const first = await append(orgId, 'agent.created');
    expect(first.prevHash).toBe(GENESIS);

    const second = await append(orgId, 'credential.issued');
    expect(second.prevHash).toBe(first.hash);

    const third = await append(orgId, 'policy.activated');
    expect(third.prevHash).toBe(second.hash);

    expect(await verifyChain(pool, orgId)).toMatchObject({ ok: true, events: 3 });
  });

  it('keeps one organisation’s chain independent of another', async () => {
    const a = newId('org');
    const b = newId('org');
    const firstA = await append(a, 'agent.created');
    const firstB = await append(b, 'agent.created');
    expect(firstA.prevHash).toBe(GENESIS);
    expect(firstB.prevHash).toBe(GENESIS);
    expect((await verifyChain(pool, a)).ok).toBe(true);
    expect((await verifyChain(pool, b)).ok).toBe(true);
  });

  it('serialises concurrent appends to one organisation without dropping a link', async () => {
    const orgId = newId('org');
    await Promise.all(
      Array.from({ length: 6 }, () => append(orgId, 'transaction.proposed')),
    );
    const report = await verifyChain(pool, orgId);
    expect(report.breaks).toEqual([]);
    expect(report.events).toBe(6);
  });

  it('detects an edit made by someone who could drop the trigger', async () => {
    // The honest worst case from §11. An attacker who escalates past the
    // application credential can remove the guard and rewrite a row; what they
    // cannot do is make the recomputed hashes agree again without rewriting every
    // successor — which is why the containment story is "prove which records are
    // trustworthy", not "this could not happen".
    const orgId = newId('org');
    await append(orgId, 'agent.created');
    const victim = await append(orgId, 'policy.activated');
    await append(orgId, 'ticket.minted');

    // A maintenance transaction, not a dropped trigger: the latter is cluster-wide
    // and would let every other suite in this run append to a history nobody is
    // guarding. This is the shape the migration offers for exactly this reason.
    const amend = await pool.connect();
    try {
      await amend.query('BEGIN');
      await amend.query(`SET LOCAL ari.audit_maintenance = 'amend'`);
      await amend.query(`UPDATE ari.audit_events SET actor = 'someone-else' WHERE id = $1`, [victim.id]);
      await amend.query('COMMIT');
    } finally {
      amend.release();
    }

    const report = await verifyChain(pool, orgId);
    expect(report.ok).toBe(false);
    expect(report.breaks.map((entry) => entry.kind)).toContain('HASH');
  });

  it('refuses a row whose link does not match the head, at the moment of writing', async () => {
    // Bypassing the writer on purpose: the trigger's job is to catch exactly the
    // case where something other than `appendEvent` tries to extend the stream
    // from a point it cannot have observed.
    const orgId = newId('org');
    await append(orgId, 'agent.created');
    await expect(
      pool.query(
        `INSERT INTO ari.audit_events
           (id, org_id, prev_hash, hash, actor, actor_type, event_type, metadata, severity)
         VALUES ($1,$2,'genesis',$3,'x','system','agent.created','{}'::jsonb,'info')`,
        [newId('aud'), orgId, `audit/v1:${'d'.repeat(64)}`],
      ),
    ).rejects.toThrow(/audit chain break/);
  });

  it('refuses a first event that does not claim genesis', async () => {
    await expect(
      pool.query(
        `INSERT INTO ari.audit_events
           (id, org_id, prev_hash, hash, actor, actor_type, event_type, metadata, severity)
         VALUES ($1,$2,$3,$4,'x','system','agent.created','{}'::jsonb,'info')`,
        [newId('aud'), newId('org'), `audit/v1:${'e'.repeat(64)}`, `audit/v1:${'f'.repeat(64)}`],
      ),
    ).rejects.toThrow(/must chain from genesis/);
  });
});

describe('redaction is structural, not disciplined', () => {
  it('refuses metadata that has no place for what it was given', async () => {
    const smuggled = { token: 'secret-looking' } as unknown as SafeLogFields;
    await expect(
      withTransaction(pool, (tx) =>
        appendEvent(tx, {
          orgId: newId('org'),
          actor: 'system',
          actorType: 'system',
          eventType: 'evaluation.error',
          metadata: smuggled,
        }),
      ),
    ).rejects.toThrow(/has no place in SafeLogFields/);
  });

  it('cannot be shown a secret-shaped field by the type either', () => {
    // @ts-expect-error — `secretShare` is not a field of SafeLogFields, so adding
    // it to an event would be a deliberate act rather than an accident.
    const fields: SafeLogFields = { secretShare: '0xabc' };
    expect(fields).toBeDefined();
  });

  it('records a hash of a sensitive value, the one thing that is always loggable', () => {
    const secret = `ari_live_${'z'.repeat(40)}`;
    const ref = secretRef(secret);
    expect(ref).toHaveLength(16);
    expect(ref).not.toContain('zzzz');
    expect(secretRef(secret)).toBe(ref);
    expect(secretRef(`${secret}!`)).not.toBe(ref);
  });
});

describe('the database refuses what the application must not do', () => {
  it('blocks UPDATE and DELETE through the trigger, even as the table owner', async () => {
    const event = await append(newId('org'), 'agent.created');
    await expect(
      pool.query(`UPDATE ari.audit_events SET actor = 'x' WHERE id = $1`, [event.id]),
    ).rejects.toThrow(/append-only/);
    await expect(pool.query(`DELETE FROM ari.audit_events WHERE id = $1`, [event.id])).rejects.toThrow(
      /append-only/,
    );
  });

  it('denies UPDATE to the application role at the grant, where no trigger is consulted', async () => {
    const event = await append(newId('org'), 'agent.created');
    await expect(
      asApp((client) => client.query(`UPDATE ari.audit_events SET actor = 'x' WHERE id = $1`, [event.id])),
    ).rejects.toThrow(/permission denied/);
  });

  it('denies TRUNCATE to the application role, the one statement a trigger cannot stop', async () => {
    await expect(asApp((client) => client.query(`TRUNCATE ari.audit_events`))).rejects.toThrow(
      /permission denied/,
    );
  });

  it('still lets the application role append, so the restriction is not an outage', async () => {
    const orgId = newId('org');
    await asApp(async (client) => {
      await client.query('BEGIN');
      // The scope the writer always runs inside. `011` put `audit_events` under row
      // security, so an `ari_app` transaction that never said which tenant it was
      // writing for is refused its own insert — and a history that silently stops
      // growing is worse than one nobody can write to.
      await client.query(`SELECT set_config('ari.org_id', $1, true)`, [orgId]);
      await appendEvent({ client }, {
        orgId,
        actor: newId('agt'),
        actorType: 'agent',
        eventType: 'agent.created',
        metadata: {},
      });
      await client.query('COMMIT');
    });
    expect(await verifyChain(pool, orgId)).toMatchObject({ ok: true, events: 1 });
  });
});

describe('S10 — the decision is witnessed in the transaction that made it', () => {
  it('rolls both back together, so a decision with no audit row cannot exist', async () => {
    const orgId = newId('org');
    await expect(
      withTransaction(pool, async (tx) => {
        await recordDecision(tx, {
          orgId,
          requestId: newId('req'),
          policyVersionId: newId('ppv'),
          outcome: 'DENY',
          digest: null,
        });
        await appendEvent(tx, {
          orgId,
          actor: newId('agt'),
          actorType: 'agent',
          eventType: 'policy.evaluated',
          decision: 'DENY',
          reasonCodes: ['AMOUNT_EXCEEDS_PER_TRANSACTION'],
          metadata: { code: 'AMOUNT_EXCEEDS_PER_TRANSACTION' },
        });
        throw new Error('the audit writer failed');
      }),
    ).rejects.toThrow('audit writer');

    expect((await verifyChain(pool, orgId)).events).toBe(0);
    const decisions = await pool.query(`SELECT 1 FROM ari.authorization_decisions WHERE org_id = $1`, [orgId]);
    expect(decisions.rowCount).toBe(0);
  });

  it('commits both together on the success path', async () => {
    const orgId = newId('org');
    const requestId = newId('req');
    await withTransaction(pool, async (tx) => {
      await recordDecision(tx, {
        orgId,
        requestId,
        policyVersionId: newId('ppv'),
        outcome: 'ALLOW',
        digest: `canon/v1:${'c'.repeat(64)}`,
      });
      await appendEvent(tx, {
        orgId,
        requestId,
        actor: newId('agt'),
        actorType: 'agent',
        eventType: 'policy.evaluated',
        decision: 'ALLOW',
        metadata: {},
      });
    });
    expect((await verifyChain(pool, orgId)).events).toBe(1);
  });
});

describe('tenants that are not each other', () => {
  /**
   * The per-organisation advisory lock used to be keyed on `hashtext`, which returns a
   * 32-bit integer. With tenant ids being generated constantly, two of them share a key
   * within a few tens of thousands of organisations — and that lock is what makes the
   * head-of-chain read and the insert one serialised action. A collision is therefore not
   * a performance surprise: it is two transactions each believing it holds the chain alone,
   * which is how a hash chain ends up with two events claiming one predecessor.
   *
   * So the test does not sample the hash and hope to observe a collision. It *finds* a
   * colliding pair in the old key space, confirms the new one separates them, and then
   * appends concurrently for exactly those two organisations and verifies both chains.
   */
  async function collidingPair(): Promise<readonly [string, string]> {
    const found = await pool.query<{ a: string; b: string }>(
      `WITH ids AS (
         SELECT 'org_' || g AS id, hashtext('org_' || g) AS h
           FROM generate_series(1, 200000) g
       ), colliding AS (
         SELECT h, min(id) AS a, max(id) AS b FROM ids GROUP BY h HAVING count(*) > 1 LIMIT 1
       )
       SELECT a, b FROM colliding`,
    );
    const row = found.rows[0];
    if (row?.a === undefined || row.b === undefined) {
      throw new Error('no 32-bit collision in 200k ids — the premise of this test has changed');
    }
    return [row.a, row.b] as const;
  }

  it('separates two organisations whose 32-bit key was the same', async () => {
    const [orgA, orgB] = await collidingPair();
    const widths = await pool.query<{ old_same: boolean; new_same: boolean }>(
      `SELECT hashtext($1) = hashtext($2) AS old_same,
              hashtextextended($1, 0) = hashtextextended($2, 0) AS new_same`,
      [orgA, orgB],
    );
    expect(widths.rows[0]?.old_same).toBe(true);
    expect(widths.rows[0]?.new_same).toBe(false);
  });

  it('appends concurrently for a colliding pair without disturbing either chain', async () => {
    const [orgA, orgB] = await collidingPair();
    // The colliding pair is a fact about the hash, so it is the same pair every run and
    // this database outlives the run. Count what this test adds, not what is there.
    const before = await pool.query<{ org_id: string; n: string }>(
      `SELECT org_id, count(*)::text AS n FROM ari.audit_events WHERE org_id = ANY($1) GROUP BY org_id`,
      [[orgA, orgB]],
    );
    const starting = new Map(before.rows.map((row) => [row.org_id, Number(row.n)]));

    await Promise.all(
      Array.from({ length: 60 }, () =>
        Promise.all([append(orgA, 'transaction.proposed'), append(orgB, 'transaction.proposed')]),
      ),
    );

    for (const orgId of [orgA, orgB]) {
      const report = await verifyChain(pool, orgId);
      expect(report.ok, `the chain broke for ${orgId}`).toBe(true);
    }
    const rows = await pool.query<{ events: string; seqs: string }>(
      `SELECT count(*)::text AS events, count(DISTINCT seq)::text AS seqs
         FROM ari.audit_events WHERE org_id = $1`,
      [orgA],
    );
    const added = Number(rows.rows[0]?.events ?? '0') - (starting.get(orgA) ?? 0);
    // Sixty appends, sixty distinct positions, one unbroken chain — for a tenant that
    // had to share its lock key with another under the old 32-bit derivation. `seq` is a
    // global sequence, so "distinct" is the claim being made here, not "consecutive":
    // the chain's integrity comes from `prev_hash`, which is what `verifyChain` above
    // recomputes.
    expect(added).toBe(60);
    // Every position this org occupies is its own: no two events for one tenant were
    // written with the same `seq`, which is the shape a stolen lock produces.
    expect(Number(rows.rows[0]?.seqs)).toBe(Number(rows.rows[0]?.events));
  });
});

