/**
 * The ordering, enforced below the application.
 *
 * Phase 3's gate asks for a trigger that refuses a signing ticket without an
 * `ALLOW` decision behind it. That rule is worth having precisely because the
 * TypeScript around it is already good: the case this covers is the code that
 * bypasses the TypeScript, whether by bug or by a compromised decision plane
 * talking to the database directly (T18).
 */

import { newId } from '@ari/schemas';
import { claimTicket, mintTicket, recordDecision, withTransaction } from '@ari/ledger';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { connect } from './database.js';
import { TEST_ARTIFACT } from './database.js';

let pool: Awaited<ReturnType<typeof connect>>;

beforeAll(async () => {
  pool = await connect();
});

afterAll(async () => {
  await pool?.end();
});

const DIGEST = `canon/v1:${'a'.repeat(64)}`;
const OTHER_DIGEST = `canon/v1:${'b'.repeat(64)}`;
const walletId = newId('wal');

function decision(outcome: 'ALLOW' | 'DENY' | 'REQUIRE_HUMAN_APPROVAL') {
  return {
    orgId: newId('org'),
    requestId: newId('req'),
    policyVersionId: newId('ppv'),
    outcome,
    digest: outcome === 'DENY' ? null : DIGEST,
  };
}

describe('a ticket needs an ALLOW underneath it', () => {
  it('mints against an ALLOW decision', async () => {
    const row = await withTransaction(pool, async (tx) => {
      const allowed = await recordDecision(tx, decision('ALLOW'));
      return mintTicket(tx, {
        decisionId: allowed.id,
        digest: DIGEST,
        walletId,
        artifact: TEST_ARTIFACT,
        expiresAtMs: 1_761_400_060_000n,
      });
    });
    expect(row.id).toMatch(/^tkt_/);
  });

  it('refuses to mint against a DENY, whatever the application believes', async () => {
    await expect(
      withTransaction(pool, async (tx) => {
        const denied = await recordDecision(tx, decision('DENY'));
        return mintTicket(tx, { decisionId: denied.id, digest: DIGEST, walletId, artifact: TEST_ARTIFACT, expiresAtMs: 1_761_400_060_000n });
      }),
    ).rejects.toThrow(/not backed by an ALLOW decision/);
  });

  it('refuses to mint against a decision that is merely pending a human', async () => {
    await expect(
      withTransaction(pool, async (tx) => {
        const review = await recordDecision(tx, decision('REQUIRE_HUMAN_APPROVAL'));
        return mintTicket(tx, { decisionId: review.id, digest: DIGEST, walletId, artifact: TEST_ARTIFACT, expiresAtMs: 1_761_400_060_000n });
      }),
    ).rejects.toThrow(/not backed by an ALLOW decision/);
  });

  it('refuses a ticket sealing a digest its decision was not about', async () => {
    // The T10/T11 shape in one row: the decision exists and says yes, and the
    // ticket points at slightly different bytes.
    await expect(
      withTransaction(pool, async (tx) => {
        const allowed = await recordDecision(tx, decision('ALLOW'));
        return mintTicket(tx, {
          decisionId: allowed.id,
          digest: OTHER_DIGEST,
          walletId,
          artifact: TEST_ARTIFACT,
          expiresAtMs: 1_761_400_060_000n,
        });
      }),
    ).rejects.toThrow(/digest its decision was not about/);
  });

  it('refuses a ticket with no decision behind it at all', async () => {
    // Two rules could report this, and which one does is worth being explicit about:
    // `mintTicket` derives the ticket's tenant from the decision row it points at, so a
    // decision that does not exist produces no insert at all and the writer's own error,
    // while a decision that exists but refused the payment reaches the trigger. The
    // message differs; neither is a constraint name the operator has to decode.
    await expect(
      withTransaction(pool, (tx) =>
        mintTicket(tx, { decisionId: newId('dec'), digest: DIGEST, walletId, artifact: TEST_ARTIFACT, expiresAtMs: 1_761_400_060_000n }),
      ),
    ).rejects.toThrow(/no such decision/);
  });
});

/**
 * What the database refuses, not what the writer declines to send.
 *
 * `mintTicket` takes a required `ChainArtifact`, so the TypeScript cannot produce a ticket
 * that names a chain and binds no bytes. That is the good-code case, and this file's own
 * header says the guard exists for the code that bypasses it — a bug, or a compromised
 * decision plane talking to the database directly (T18). So each case below writes the row
 * itself.
 *
 * These are regression tests for a hole that was measured, not theorised: every
 * sub-condition of `017`'s `signing_tickets_chain_known` was a pattern match or an
 * inequality, and `NULL ~ 'x'` is UNKNOWN rather than FALSE, which a CHECK accepts. A row
 * with `chain = 'evm'` and `signing_digest`, `bytes_sha256`, `byte_length` all NULL
 * inserted cleanly against the live schema, and `ADD CONSTRAINT` validated it as satisfying
 * the rule that exists to make Invariant 3 a database fact. The `IS NOT NULL` guards are in
 * the migration now; remove one and this block fails.
 */
describe('a ticket that names a chain must name the bytes', () => {
  const EVM_SIGNING = 'evm/keccak256-signing-v1:' + 'a1'.repeat(32);
  const SHA = 'b2'.repeat(32);

  interface Shape {
    readonly name: string;
    readonly signing: string | null;
    readonly tx: string | null;
    readonly sha: string | null;
    readonly length: string | null;
  }

  const refused: readonly Shape[] = [
    { name: 'a chain and no signing digest', signing: null, tx: null, sha: SHA, length: '114' },
    { name: 'a chain and no bytes hash', signing: EVM_SIGNING, tx: null, sha: null, length: '114' },
    { name: 'a chain and no byte length', signing: EVM_SIGNING, tx: null, sha: SHA, length: null },
    { name: 'a zero-byte artifact', signing: EVM_SIGNING, tx: null, sha: SHA, length: '0' },
    // The digest must be about the chain the row claims, or the signer is asked to check
    // bytes its adapter cannot read. This one was never broken; it is here because it is the
    // same predicate and would be the first casualty of a careless rewrite of it.
    {
      name: 'a Sui digest under chain = evm',
      signing: 'sui/bcs-transaction-data-v1:' + 'd1'.repeat(32),
      tx: null,
      sha: SHA,
      length: '114',
    },
  ];

  /**
   * Attempt one raw insert, and leave no trace whichever way the assertion goes.
   *
   * The savepoint is the whole point. Written the obvious way — insert inside a
   * transaction and expect that transaction to reject — the run against an unguarded
   * schema inserted six tickets, *committed*, because nothing had errored by the time
   * `withTransaction` returned, and only then failed the assertion. Those six rows made
   * the next run's `ADD CONSTRAINT` refuse to validate, so the run that discovered the
   * hole poisoned the database for every run after it. A schema test that corrupts the
   * schema it is testing is not a test; the same reasoning is why `008` withholds DELETE
   * from the application role, and a refusal test gets to rely on neither.
   */
  async function attemptInsert(shape: Shape): Promise<{ refused: boolean; message: string }> {
    return withTransaction(pool, async (tx) => {
      const allowed = await recordDecision(tx, decision('ALLOW'));
      await tx.client.query('SAVEPOINT probe');
      try {
        await tx.client.query(
          `INSERT INTO ari.signing_tickets
               (id, org_id, decision_id, digest, wallet_id, expires_at_ms,
                chain, signing_digest, tx_digest, bytes_sha256, byte_length)
           SELECT $1, d.org_id, d.id, $3, $4, $5, 'evm', $6, $7, $8, $9
             FROM ari.authorization_decisions d WHERE d.id = $2`,
          [
            newId('tkt'),
            allowed.id,
            DIGEST,
            walletId,
            '1761400060000',
            shape.signing,
            shape.tx,
            shape.sha,
            shape.length,
          ],
        );
      } catch (error) {
        await tx.client.query('ROLLBACK TO probe');
        return { refused: true, message: (error as Error).message };
      }
      await tx.client.query('ROLLBACK TO probe');
      return { refused: false, message: 'the insert landed and was rolled back' };
    });
  }

  for (const shape of refused) {
    it(`refuses ${shape.name}`, async () => {
      const { refused: wasRefused, message } = await attemptInsert(shape);
      expect(wasRefused, `a ticket naming ${shape.name} was accepted: ${message}`).toBe(true);
      expect(message).toMatch(/signing_tickets_chain_known/);
    });
  }

  it('accepts the shape production mints, so the guard is not an outage', async () => {
    // `tx_digest` stays NULL here and the row is still legal: on EVM the transaction hash
    // covers a signature that does not exist yet. A guard that refused it would be refusing
    // every honest ticket, and a suite that only asserts refusals cannot tell those apart.
    const { refused, message } = await attemptInsert({
      name: 'a well-formed binding',
      signing: EVM_SIGNING,
      tx: null,
      sha: SHA,
      length: '114',
    });
    expect(refused, message).toBe(false);
  });
});
const INSIDE_WINDOW = 1_761_400_030_000n;
/** One millisecond past the last of them. */
const AFTER_WINDOW = 1_761_400_060_001n;

describe('single use is a row, not a flag', () => {
  it('claims once and never again', async () => {
    const ticketId = await withTransaction(pool, async (tx) => {
      const allowed = await recordDecision(tx, decision('ALLOW'));
      const row = await mintTicket(tx, {
        decisionId: allowed.id,
        digest: DIGEST,
        walletId,
        artifact: TEST_ARTIFACT,
        expiresAtMs: 1_761_400_060_000n,
      });
      return row.id;
    });

    const first = await withTransaction(pool, (tx) => claimTicket(tx, ticketId, DIGEST, INSIDE_WINDOW));
    expect(first).toBe(true);
    const second = await withTransaction(pool, (tx) => claimTicket(tx, ticketId, DIGEST, INSIDE_WINDOW));
    expect(second).toBe(false);
  });

  it('refuses a claim that presents different bytes than the row sealed', async () => {
    const ticketId = await withTransaction(pool, async (tx) => {
      const allowed = await recordDecision(tx, decision('ALLOW'));
      return (await mintTicket(tx, {
        decisionId: allowed.id,
        digest: DIGEST,
        walletId,
        artifact: TEST_ARTIFACT,
        expiresAtMs: 1_761_400_060_000n,
      })).id;
    });
    expect(await withTransaction(pool, (tx) => claimTicket(tx, ticketId, OTHER_DIGEST, INSIDE_WINDOW))).toBe(false);
    // And the ticket is still there for its rightful bytes: a wrong presentation
    // must not be able to burn a legitimate authorisation.
    expect(await withTransaction(pool, (tx) => claimTicket(tx, ticketId, DIGEST, INSIDE_WINDOW))).toBe(true);
  });

  it('admits exactly one of two concurrent claims on the same ticket', async () => {
    const ticketId = await withTransaction(pool, async (tx) => {
      const allowed = await recordDecision(tx, decision('ALLOW'));
      return (await mintTicket(tx, {
        decisionId: allowed.id,
        digest: DIGEST,
        walletId,
        artifact: TEST_ARTIFACT,
        expiresAtMs: 1_761_400_060_000n,
      })).id;
    });

    const claims = await Promise.all([
      withTransaction(pool, (tx) => claimTicket(tx, ticketId, DIGEST, INSIDE_WINDOW)),
      withTransaction(pool, (tx) => claimTicket(tx, ticketId, DIGEST, INSIDE_WINDOW)),
      withTransaction(pool, (tx) => claimTicket(tx, ticketId, DIGEST, INSIDE_WINDOW)),
    ]);
    expect(claims.filter((claimed) => claimed)).toHaveLength(1);
  });

  it('refuses a claim presented after the window the row recorded', async () => {
    // The seal the caller hands over states its own expiry, and a seal is a claim. This
    // row's `expires_at_ms` was written at the moment of authorisation, which is the
    // only reason "60 seconds" bounds anything: single use without a window is an
    // authorisation that never lapses, and a ticket kept in a drawer is still a ticket.
    const ticketId = await withTransaction(pool, async (tx) => {
      const allowed = await recordDecision(tx, decision('ALLOW'));
      return (await mintTicket(tx, {
        decisionId: allowed.id,
        digest: DIGEST,
        walletId,
        artifact: TEST_ARTIFACT,
        expiresAtMs: 1_761_400_060_000n,
      })).id;
    });
    expect(await withTransaction(pool, (tx) => claimTicket(tx, ticketId, DIGEST, AFTER_WINDOW))).toBe(false);
    // Refusing an expired presentation must not spend it either: the row was never
    // claimable, and `redeemed_at` staying NULL is what tells a reconciliation pass
    // "this authorisation lapsed" rather than "this authorisation signed something".
    const redeemed = await pool.query<{ redeemed_at: Date | null }>(
      `SELECT redeemed_at FROM ari.signing_tickets WHERE id = $1`,
      [ticketId],
    );
    expect(redeemed.rows[0]?.redeemed_at).toBeNull();
    // And the same ticket, one millisecond earlier, was claimable — so what refused it
    // is the clock and not something about the row.
    expect(await withTransaction(pool, (tx) => claimTicket(tx, ticketId, DIGEST, INSIDE_WINDOW))).toBe(true);
  });
});

describe('a minted ticket cannot be rewritten', () => {
  /**
   * Mint, and redeem, one ticket — the state an attacker would start from.
   *
   * Written as the owner through the real functions, because the subject here is what
   * the *row* will accept afterwards, and a fixture that got refused by its own writer
   * would prove nothing about the guard.
   */
  async function spentTicket(): Promise<string> {
    const ticketId = await withTransaction(pool, async (tx) => {
      const allowed = await recordDecision(tx, decision('ALLOW'));
      return (
        await mintTicket(tx, {
          decisionId: allowed.id,
          digest: DIGEST,
          walletId,
          artifact: TEST_ARTIFACT,
          expiresAtMs: 1_761_400_060_000n,
        })
      ).id;
    });
    expect(await withTransaction(pool, (tx) => claimTicket(tx, ticketId, DIGEST, INSIDE_WINDOW))).toBe(true);
    return ticketId;
  }

  /** Every one of these is the same statement shape: `ari_app` holds UPDATE on this table. */
  const rewrites: readonly { readonly name: string; readonly sql: string }[] = [
    { name: 'un-redeems it', sql: 'SET redeemed_at = NULL' },
    {
      name: 'extends its window',
      sql: `SET expires_at_ms = ${BigInt(1_761_400_060_000) + 3_600_000n}`,
    },
    { name: 'shortens its window', sql: `SET expires_at_ms = ${BigInt(1_761_400_030_000) - 1n}` },
    { name: 'swaps the bytes it seals', sql: `SET digest = '${OTHER_DIGEST}'` },
    // `019` named this column in the trigger for the same reason `017` named its four:
    // a column the trigger does not compare is a column that can be edited, and this is
    // the one whose silent edit would make the signer verify a presentation against bytes
    // the authorization never covered.
    { name: 'replaces the payload it binds', sql: `SET artifact_bytes = '\\x00'::bytea` },
    { name: 'moves it to another wallet', sql: `SET wallet_id = '${newId('wal')}'` },
    { name: 'moves it to another decision', sql: `SET decision_id = '${newId('dec')}'` },
    { name: 'moves it to another tenant', sql: `SET org_id = '${newId('org')}'` },
  ];

  it('refuses every rewrite that would make a spent authorisation spendable again', async () => {
    const ticketId = await spentTicket();
    for (const rewrite of rewrites) {
      await expect(
        pool.query(`UPDATE ari.signing_tickets ${rewrite.sql} WHERE id = $1`, [ticketId]),
        `the database accepted a rewrite that ${rewrite.name}`
      ).rejects.toThrow(/signing_tickets|not editable|does not become spendable|seals an expiry/);
    }

    // The row is exactly what the redemption left it, after seven attempts to change it.
    const row = await pool.query<{ redeemed_at: Date | null; digest: string; expires_at_ms: string }>(
      `SELECT redeemed_at, digest, expires_at_ms FROM ari.signing_tickets WHERE id = $1`,
      [ticketId],
    );
    expect(row.rows[0]?.redeemed_at).toBeInstanceOf(Date);
    expect(row.rows[0]?.digest).toBe(DIGEST);
    expect(row.rows[0]?.expires_at_ms).toBe('1761400060000');
  });

  it('refuses them to the role the signer actually holds, not only to an owner', async () => {
    // `008` grants `ari_app` UPDATE on `signing_tickets` — redeeming is an UPDATE — and
    // `011` deliberately gave this table no row security, because `ari-signer` redeems
    // across tenants. That combination is precisely why the guard has to be a trigger:
    // the role that can reach the row can reach every tenant's rows.
    const ticketId = await spentTicket();
    const app = await connect(1, 'ari_app');
    try {
      await expect(
        app.query(`UPDATE ari.signing_tickets SET redeemed_at = NULL WHERE id = $1`, [ticketId]),
      ).rejects.toThrow(/does not become spendable again/);
    } finally {
      await app.end();
    }
  });

  it('still lets the one legitimate write through, so the guard is not an outage', async () => {
    const ticketId = await withTransaction(pool, async (tx) => {
      const allowed = await recordDecision(tx, decision('ALLOW'));
      return (
        await mintTicket(tx, { decisionId: allowed.id, digest: DIGEST, walletId, artifact: TEST_ARTIFACT, expiresAtMs: 1_761_400_060_000n })
      ).id;
    });
    expect(await withTransaction(pool, (tx) => claimTicket(tx, ticketId, DIGEST, INSIDE_WINDOW))).toBe(true);
  });

  it('refuses a fresh ticket whose own fields are edited before anyone spends it', async () => {
    // The quieter half of the same hole: an edit does not have to reverse a redemption
    // to matter. Re-pointing an unspent ticket at a bigger amount, a different wallet or
    // a longer window is a *different authorisation* wearing an id that already cleared
    // policy — and the digest is the only thing tying it back to what was decided.
    const ticketId = await withTransaction(pool, async (tx) => {
      const allowed = await recordDecision(tx, decision('ALLOW'));
      return (
        await mintTicket(tx, { decisionId: allowed.id, digest: DIGEST, walletId, artifact: TEST_ARTIFACT, expiresAtMs: 1_761_400_060_000n })
      ).id;
    });
    await expect(
      pool.query(`UPDATE ari.signing_tickets SET digest = $2 WHERE id = $1`, [ticketId, OTHER_DIGEST]),
    ).rejects.toThrow(/not editable/);
  });
});

describe('what a decision row will not let you write', () => {
  it('refuses an ALLOW with no digest, because it would commit to nothing', async () => {
    await expect(
      withTransaction(pool, (tx) => recordDecision(tx, { ...decision('ALLOW'), digest: null })),
    ).rejects.toThrow(/digest_present_when_it_commits|check constraint/);
  });

  it('refuses an outcome outside the three the engine can produce', async () => {
    await expect(
      withTransaction(pool, (tx) => recordDecision(tx, { ...decision('ALLOW'), outcome: 'PROCEED' as 'ALLOW' })),
    ).rejects.toThrow(/authorization_decisions_outcome_check|check constraint/);
  });
});
