/**
 * E-08 — expiry and revocation judgements are made by the database.
 *
 * The paper's claim under test, and the experiment separates three clock roles the
 * codebase deliberately mixes in one sentence — "the clock":
 *
 *   1. **The judge.** Who decides live / expired / revoked: SQL `now()` inside
 *      `verifyCredential`, `verifyUserCredential`, `activeScopes`, `recordDecision`
 *      and `spendApproval` (`(expires_at <= now()) AS expired`, `expires_at > now()`
 *      in the consume statement). The TypeScript on either side only reads the
 *      boolean the database computed.
 *   2. **The writer of the judged value.** Credentials: the database
 *      (`now() + ($7 * interval '1 millisecond')` — credentials.ts states why, after
 *      it used to be `tx.startedAtMs`). Approvals: the *process* clock —
 *      `expiresAtMs = tx.startedAtMs + ttlMs` where `startedAtMs = BigInt(Date.now())`
 *      (tenant.ts:103). This run measures what that two-clock write buys: with the
 *      process clock patched, an approval's stored lifetime moves by exactly the
 *      skew, while every verdict still follows the database.
 *   3. **The runtime window clock.** `deps.nowMs` writes ticket expiry, usage
 *      windows and the risk plane's subject, and judges only values it wrote itself
 *      (the re-seal lapse at authorize.ts:935 reads the `ticket_expires_at_ms` that
 *      authorize.ts:768 wrote). It never touches an expiry or revocation verdict —
 *      this run pins it to a fixed instant and shows it stays there while
 *      `Date.now` is patched ±2 h.
 *
 * **Method: the two clocks are made to disagree.** `Date.now` is patched (the process
 * clock only — the database's `now()` is unreachable from the script), so at each
 * discriminating row the process view and the database view of the same stored
 * timestamp are opposite, and the verdict is recorded against both. Where the process
 * clock would say *live* and the database *expired*, the refusal is the proof the
 * database judged; where the process would say *expired* and the database *live*, the
 * success is the proof. Controls run with the same machinery unpatched or patched in
 * the agreeing direction, so a broken patch cannot masquerade as a result.
 *
 * Cases (expectations written down before running):
 *
 *   census — the verdict modules contain no `Date.now` at all; the seven judging
 *            functions take no clock parameter (arity); the catalogue shows the
 *            credential tables carry `expires_at > created_at` at INSERT and the
 *            approval table does not; and `entities.ts`'s doc comment still says
 *            verifyCredential answers "with the process clock" while the code
 *            computes it in SQL (dated documentation drift, safe direction)
 *   creds  — control live; patch control (agreeing direction); the discriminating
 *            pair (process −1 h vs a database-expired row after a real sleep; process
 *            +2 h vs a database-live row); revocation dated by the database
 *            (`revoked_at = now()` unaffected by the patch), refused under the patch,
 *            `remainingActive` on the same predicate, un-revoke refused by 014;
 *            the same two verdicts through `authorize` (DENIED [SCOPE_MISSING],
 *            no ticket); the user-credential twin of both verdicts
 *   apps   — control claim; a born-expired approval (process −1 h at creation:
 *            `expires_at < created_at`, decision refused `APPROVAL_EXPIRED` while the
 *            process view is live, row marked EXPIRED); the two-clock write measured
 *            on the row (`expires_at − created_at = TTL + skew`) with both edit
 *            directions refused by 014; a claim the process clock would refuse
 *            (patch +2 h, database live → consumed); a claim the database refuses
 *            while the process clock says live (patch −1 h after a real sleep →
 *            `APPROVAL_EXPIRED`, row unconsumed, critical event)
 *   pipe   — the same three shapes through `authorize`: born-expired decision
 *            (request stays APPROVAL_PENDING), claim ahead (TICKET_ISSUED), claim
 *            expired (DENIED [APPROVAL_EXPIRED], request DENIED, no new ticket)
 *   close  — `Date.now` restored to the original function; `deps.nowMs()` still the
 *            fixed instant it was pinned to at the start
 *
 * Run from ~/Ari:  node --import tsx scripts/e08-clock-verdicts.mts
 */

import { authorize, type PipelineDeps } from '@ari/api';
import {
  ApprovalKey,
  openApproval,
  recordDecision,
  requestApproval,
  sealApproval,
  spendApproval,
} from '@ari/approvals';
import {
  activeScopes,
  asTenant,
  createAgent,
  createOrganization,
  createUser,
  createWallet,
  grantWalletToAgent,
  issueCredential,
  issueUserCredential,
  revokeCredential,
  revokeUserCredential,
  verifyCredential,
  verifyUserCredential,
  type Scope,
} from '@ari/identity';
import { activateVersion, createPolicy, proposeVersion } from '@ari/policies';
import { behaviouralProvider } from '@ari/risk-engine';
import { CandidateTransaction, newId, type CanonicalDigest, type PolicyDocument } from '@ari/schemas';
import { computeDigest } from '@ari/transaction-engine';
import { TicketKey } from '@ari/signing';
import { readFileSync } from 'node:fs';
import type { Pool } from 'pg';

import { connect, testChainBinding } from '../tests/security/database.js';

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

const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const RECIPIENT = '0x3f2a1b0c4d5e6f708192a3b4c5d6e7f8091a2b3c';
const UNIT = 'usdc-6dp';
const usd = (whole: bigint): bigint => whole * 1_000_000n;
const PEPPER = 'e08-pepper-0123456789abcdef0123456789abcdef';
const NOW = BigInt(Date.parse('2026-09-26T09:00:00.000Z'));

const TICKETS = new TicketKey('k'.repeat(48));
const APPROVALS = new ApprovalKey('a'.repeat(48));

const pool: Pool = await connect();
const appPool: Pool = await connect(8, 'ari_app');

const deps: PipelineDeps = {
  chain: testChainBinding,
  pool: appPool,
  ticketKey: TICKETS,
  approvalKey: APPROVALS,
  masterPepper: PEPPER,
  nowMs: () => NOW,
  risk: behaviouralProvider(),
  simulation: null,
};

// ------------------------------------------------------------------ the clock --
// The process clock only. The database's now() is not reachable from here, which is
// the point: the experiment moves one clock and watches whether any verdict follows.
const originalNow = Date.now;
let patchActive = false;
function patchClock(offsetMs: number): void {
  Date.now = () => originalNow() + offsetMs;
  patchActive = true;
}
function restoreClock(): void {
  Date.now = originalNow;
  patchActive = false;
}
const HOUR = 3_600_000n;

/** Both clocks' verdicts on one stored expiry, for the row's `actual`. */
async function views(expiresAt: Date): Promise<string> {
  const db = await pool.query<{ now: Date }>('SELECT now() AS now');
  const dbNow = db.rows[0]!.now.getTime();
  const procNow = Date.now();
  const verdict = (t: number): string => (t < expiresAt.getTime() ? 'live' : 'EXPIRED');
  return `process=${verdict(procNow)} (${new Date(procNow).toISOString()}), db=${verdict(dbNow)} (${new Date(dbNow).toISOString()}), expires=${expiresAt.toISOString()}`;
}

/** The same two-clock display for a revocation, with the polarity reversed. */
async function revokeViews(revokedAt: Date): Promise<string> {
  const db = await pool.query<{ now: Date }>('SELECT now() AS now');
  const dbNow = db.rows[0]!.now.getTime();
  const procNow = Date.now();
  const verdict = (t: number): string => (t < revokedAt.getTime() ? 'not yet revoked' : 'REVOKED');
  return `process=${verdict(procNow)} (${new Date(procNow).toISOString()}), db=${verdict(dbNow)} (${new Date(dbNow).toISOString()}), revoked_at=${revokedAt.toISOString()}`;
}

function policyDocument(walletId: string, description: string): PolicyDocument {
  return {
    meta: { name: 'e08', description },
    target: { walletId, authorityMode: 'delegated', signatureTriple: 'SECP256K1/ECDSASecp256k1/KECCAK256' },
    permissions: {
      transfers: {
        enabled: true,
        chains: ['ethereum'],
        assets: [{ kind: 'erc20', chain: 'ethereum', contract: USDC, symbol: 'USDC', decimals: 6n }],
        recipients: { mode: 'allowlist', addresses: [RECIPIENT] },
        perTransaction: { maxRaw: usd(5_000n).toString(), unit: UNIT },
        perDay: { maxRaw: usd(5_000n).toString(), unit: UNIT },
        perMonth: null,
        maxTransactionsPerHour: 20,
      },
      contractCalls: { enabled: false, contracts: [] },
      newRecipients: { allowed: false, requireApproval: false },
    },
    escalation: {
      humanApproval: {
        requiredWhen: [{ op: 'amount_gt', raw: usd(1_000n).toString(), unit: UNIT }],
        approverRoles: ['owner', 'approver'],
        quorumEnforcement: 'application',
        quorum: 1,
      },
    },
    validity: {
      // The schema floor (schemas/policy.ts: min(30)) — the pipeline worlds' approval
      // TTL is therefore 30 s and the expired-claim row sleeps 31 s. The unit-level
      // approval rows call `requestApproval` directly with their own ttlMs, which is
      // the same code path with a shorter parameter.
      transactionTtlSeconds: 30,
      notBefore: null,
      notAfter: null,
      signingBudget: { maxIkaRawPerDay: '5000000', alertAtIkaRawPerDay: '2500000' },
    },
    fallback: {
      onUnknownTransaction: 'deny',
      onEvaluationError: 'deny',
      onRiskUnavailable: 'escalate',
      onSimulationUnavailable: 'allow_advisory',
    },
    limits: { maxUsdEstimateAgeSeconds: 300, maxDeadlineSkewSeconds: 60 },
  };
}

function transfer(amount: bigint, idempotencyKey: string) {
  const parsed = CandidateTransaction.safeParse({
    kind: 'transfer',
    chain: 'ethereum',
    requestId: newId('req'),
    agentId: 'agt_0194a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b',
    walletId: 'wal_0194a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b',
    deadline: new Date(Number(NOW) + 600_000).toISOString(),
    idempotencyKey,
    usdEstimate: null,
    asset: { kind: 'erc20', chain: 'ethereum', contract: USDC, symbol: 'USDC', decimals: 6 },
    amount: { raw: amount.toString(), unit: UNIT },
    recipient: { chain: 'ethereum', address: RECIPIENT },
    replayProtection: {
      scheme: 'account_sequence',
      nonce: '1',
      chainId: '1',
      gasLimit: '21000',
      maxFeePerUnit: '20000000000',
      maxPriorityFeePerUnit: '1000000000',
    },
  });
  if (!parsed.success) throw new Error(`candidate rejected: ${parsed.error.message}`);
  return parsed.data;
}

interface World {
  readonly orgId: string;
  readonly owner: string;
  readonly agentId: string;
  readonly walletId: string;
  readonly credentialId: string;
  readonly presented: string;
  readonly policyId: string;
  readonly v1: string;
  readonly v2: string;
}

async function world(): Promise<World> {
  const orgId = await createOrganization(appPool, { name: 'E08', bootstrapActor: 'system' });
  const owner = await asTenant(appPool, orgId, (tx) =>
    createUser(tx, { email: `o-${orgId.slice(-8)}@x.test`, displayName: 'O', role: 'owner', grantedBy: 'system' }),
  );
  return asTenant(appPool, orgId, async (tx) => {
    const agentId = await createAgent(tx, { name: 'payables', createdBy: owner });
    const walletId = await createWallet(tx, {
      displayName: 'operating',
      mode: 'delegated',
      signatureTriple: 'SECP256K1/ECDSASecp256k1/KECCAK256',
      provider: 'mock',
      address: '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266',
      actor: owner,
    });
    const v1 = await createPolicy(tx, { name: 'e08', document: policyDocument(walletId, 'version 1'), actor: owner });
    await activateVersion(tx, { policyId: v1.policyId, versionId: v1.versionId, actor: owner });
    const v2 = await proposeVersion(tx, {
      policyId: v1.policyId,
      document: policyDocument(walletId, 'version 2 — same rules, edited description'),
      actor: owner,
    });
    await activateVersion(tx, { policyId: v1.policyId, versionId: v2.versionId, actor: owner });
    await grantWalletToAgent(tx, { agentId, walletId, policyVersionId: v2.versionId, actor: owner });
    const issued = await issueCredential(tx, {
      agentId,
      scopes: ['transaction:request'] as Scope[],
      ttlMs: 3_600_000n,
      masterPepper: PEPPER,
      actor: owner,
    });
    return {
      orgId,
      owner,
      agentId,
      walletId,
      credentialId: issued.credentialId,
      presented: issued.presented,
      policyId: v1.policyId,
      v1: v1.versionId,
      v2: v2.versionId,
    };
  });
}

function request(w: World, amount: bigint, idempotencyKey: string) {
  const candidate = transfer(amount, idempotencyKey);
  return {
    credentialId: w.credentialId,
    agentId: w.agentId,
    candidate: { ...candidate, walletId: w.walletId, agentId: w.agentId },
    idempotencyKey,
  };
}

async function approvalRow(approvalId: string): Promise<{
  status: string;
  digest: string;
  expiresAt: Date;
  createdAt: Date;
  consumedAt: Date | null;
}> {
  const got = await pool.query<{
    status: string;
    digest: string;
    expires_at: Date;
    created_at: Date;
    consumed_at: Date | null;
  }>(`SELECT status, digest, expires_at, created_at, consumed_at FROM ari.approval_requests WHERE id = $1`, [
    approvalId,
  ]);
  const row = got.rows[0];
  if (row === undefined) throw new Error('approval row vanished');
  return { status: row.status, digest: row.digest, expiresAt: row.expires_at, createdAt: row.created_at, consumedAt: row.consumed_at };
}

/** Mint the token a human's client would present, from the row that was opened. */
async function tokenFor(approvalId: string): Promise<string> {
  const row = await approvalRow(approvalId);
  const got = await pool.query<{
    request_id: string;
    policy_version_id: string;
    agent_id: string;
    wallet_id: string;
    amount_raw: string;
    currency_unit: string;
  }>(
    `SELECT request_id, policy_version_id, agent_id, wallet_id, amount_raw, currency_unit
       FROM ari.approval_requests WHERE id = $1`,
    [approvalId],
  );
  const r = got.rows[0];
  if (r === undefined) throw new Error('approval row vanished');
  return sealFrom(row, r, approvalId);
}

function sealFrom(
  row: { digest: string; expiresAt: Date },
  r: { request_id: string; policy_version_id: string; agent_id: string; wallet_id: string; amount_raw: string; currency_unit: string },
  approvalId: string,
): string {
  // The token is sealed from the row's own values — exactly what a client would have
  // been handed when the approval opened.
  return sealApproval(
    {
      approvalId,
      requestId: r.request_id,
      digest: row.digest as CanonicalDigest,
      policyVersionId: r.policy_version_id,
      agentId: r.agent_id,
      walletId: r.wallet_id,
      amountRaw: BigInt(r.amount_raw),
      currencyUnit: r.currency_unit,
      expiresAtMs: BigInt(row.expiresAt.getTime()),
      nonce: 'e08-nonce-0000000000000000000000000000000000',
    },
    APPROVALS,
  );
}

async function ticketsIssued(orgId: string): Promise<number> {
  const got = await pool.query<{ count: number }>(
    `SELECT count(DISTINCT t.id)::int AS count
       FROM ari.signing_tickets t
       JOIN ari.authorization_decisions d ON d.id = t.decision_id
       JOIN ari.transaction_requests r ON r.id = d.request_id
      WHERE r.org_id = $1`,
    [orgId],
  );
  return got.rows[0]?.count ?? -1;
}

async function lifecycleState(requestId: string): Promise<string | null> {
  const got = await pool.query<{ lifecycle_state: string }>(`SELECT lifecycle_state FROM ari.transaction_requests WHERE id = $1`, [
    requestId,
  ]);
  return got.rows[0]?.lifecycle_state ?? null;
}

async function lastEvent(
  orgId: string,
  eventType: string,
  resourceId: string,
): Promise<{ severity: string; reasonCodes: string[] } | null> {
  const got = await pool.query<{ severity: string; reason_codes: string[] }>(
    `SELECT severity, reason_codes FROM ari.audit_events
      WHERE org_id = $1 AND event_type = $2 AND resource_id = $3
      ORDER BY seq DESC LIMIT 1`,
    [orgId, eventType, resourceId],
  );
  const row = got.rows[0];
  return row === undefined ? null : { severity: row.severity, reasonCodes: row.reason_codes };
}

const main = async (): Promise<void> => {
  // --------------------------------------------------------------- CENSUS ----
  const read = (p: string): string => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
  const approvalsSrc = read('packages/approvals/src/index.ts');
  const credentialsSrc = read('packages/identity/src/credentials.ts');
  const entitiesSrc = read('packages/identity/src/entities.ts');
  const count = (haystack: string, needle: string): number => haystack.split(needle).length - 1;
  const dateNow = [approvalsSrc, credentialsSrc, entitiesSrc].map((s) => count(s, 'Date.now'));
  record(
    'census: the verdict modules contain no process clock at all',
    'Date.now occurrences = 0 in approvals/index.ts, credentials.ts, entities.ts',
    `counts = ${dateNow.join(', ')}`,
    dateNow.every((n) => n === 0),
  );

  const arity: Array<[string, number]> = [
    ['verifyCredential', verifyCredential.length],
    ['verifyUserCredential', verifyUserCredential.length],
    ['activeScopes', activeScopes.length],
    ['spendApproval', spendApproval.length],
    ['openApproval', openApproval.length],
    ['recordDecision', recordDecision.length],
    ['requestApproval', requestApproval.length],
  ];
  const expectedArity: Record<string, number> = {
    verifyCredential: 3,
    verifyUserCredential: 3,
    activeScopes: 2,
    spendApproval: 4,
    openApproval: 2,
    recordDecision: 2,
    requestApproval: 2,
  };
  const arityOk = arity.every(([name, n]) => expectedArity[name] === n);
  record(
    'census: no judging function takes a clock parameter (arity)',
    `expected ${JSON.stringify(expectedArity)}`,
    JSON.stringify(Object.fromEntries(arity)),
    arityOk,
  );

  const constraints = await pool.query<{ tbl: string; def: string }>(
    `SELECT conrelid::regclass::text AS tbl, pg_get_constraintdef(oid) AS def
       FROM pg_constraint
      WHERE contype = 'c'
        AND conrelid IN ('ari.agent_credentials'::regclass, 'ari.user_credentials'::regclass, 'ari.approval_requests'::regclass)`,
  );
  const defFor = (tbl: string): string[] => constraints.rows.filter((r) => r.tbl === tbl).map((r) => r.def);
  const credChecks = [...defFor('agent_credentials'), ...defFor('user_credentials')].filter((d) => d.includes('expires_at > created_at'));
  const approvalExpiryChecks = defFor('approval_requests').filter((d) => d.includes('expires_at'));
  record(
    'census: the catalogue — credential expiries are constraint-guarded at INSERT, approval expiries are not',
    'agent+user credential tables: `expires_at > created_at` present (2); approval_requests: no constraint mentioning expires_at (0)',
    `credential expiry checks=${credChecks.length}, approval expiry checks=${approvalExpiryChecks.length}`,
    credChecks.length === 2 && approvalExpiryChecks.length === 0,
  );

  const commentClaimsProcessClock = entitiesSrc.includes('with the process clock');
  const codeUsesSqlNow = credentialsSrc.includes('(revoked_at IS NOT NULL AND revoked_at <= now()) AS revoked_now');
  record(
    'census: a doc comment still describes the pre-fix design (dated observation)',
    'entities.ts activeScopes comment says verifyCredential answers "with the process clock"; credentials.ts computes the same verdict with SQL now() — code is the database clock, comment is stale, direction safe (the comment itself says divergence lands on refusal)',
    `comment present=${commentClaimsProcessClock}, sql now() present=${codeUsesSqlNow}`,
    commentClaimsProcessClock && codeUsesSqlNow,
  );

  // ------------------------------------------------------------- CREDENTIALS --
  const w = await world();

  const shortCred = await asTenant(appPool, w.orgId, (tx) =>
    issueCredential(tx, {
      agentId: w.agentId,
      scopes: ['transaction:request'] as Scope[],
      ttlMs: 5_000n,
      masterPepper: PEPPER,
      actor: w.owner,
    }),
  );
  const shortVerify = await verifyCredential(pool, shortCred.presented, PEPPER);
  record(
    'credential control: a 5 s credential verifies while the database says live',
    'ok: true',
    shortVerify.ok ? `ok, reason=${'reason' in shortVerify ? shortVerify.reason : 'none'}` : `refused ${shortVerify.reason}`,
    shortVerify.ok,
  );

  const shortUser = await asTenant(appPool, w.orgId, (tx) =>
    issueUserCredential(tx, {
      userId: w.owner,
      scopes: ['approval:decide'] as Scope[],
      ttlMs: 5_000n,
      masterPepper: PEPPER,
      actor: w.owner,
    }),
  );
  const userVerify0 = await verifyUserCredential(pool, shortUser.presented, PEPPER);
  record(
    'credential control: the user credential verifies too',
    'ok: true',
    userVerify0.ok ? 'ok' : `refused ${userVerify0.reason}`,
    userVerify0.ok,
  );

  // Patch control: the agreeing direction — both clocks say live, machinery works.
  patchClock(-Number(HOUR));
  const patchedVerify = await verifyCredential(pool, shortCred.presented, PEPPER);
  const patchedUserVerify = await verifyUserCredential(pool, shortUser.presented, PEPPER);
  restoreClock();
  record(
    'patch control: with the process clock an hour behind, a database-live credential still verifies',
    'ok: true (both views live — the patch itself breaks nothing)',
    `agent=${patchedVerify.ok ? 'ok' : patchedVerify.reason}, user=${patchedUserVerify.ok ? 'ok' : patchedUserVerify.reason}`,
    patchedVerify.ok && patchedUserVerify.ok,
  );

  await new Promise((resolve) => setTimeout(resolve, 5_500));

  patchClock(-Number(HOUR));
  const expiredVerify = await verifyCredential(pool, shortCred.presented, PEPPER);
  const expiredUserVerify = await verifyUserCredential(pool, shortUser.presented, PEPPER);
  const shortRow = await pool.query<{ expires_at: Date }>(`SELECT expires_at FROM ari.agent_credentials WHERE id = $1`, [
    shortCred.credentialId,
  ]);
  const expiredViews = await views(shortRow.rows[0]!.expires_at);
  restoreClock();
  record(
    'DISCRIMINATING — credential expiry: the process clock says live, the database says expired',
    'CREDENTIAL_EXPIRED (the database judged; a process-clock judge would have said live)',
    `agent=${expiredVerify.ok ? 'ACCEPTED (!)' : expiredVerify.reason}, user=${expiredUserVerify.ok ? 'ACCEPTED (!)' : expiredUserVerify.reason}; ${expiredViews}`,
    !expiredVerify.ok && expiredVerify.reason === 'CREDENTIAL_EXPIRED' && !expiredUserVerify.ok && expiredUserVerify.reason === 'CREDENTIAL_EXPIRED',
  );

  const longCred = await asTenant(appPool, w.orgId, (tx) =>
    issueCredential(tx, {
      agentId: w.agentId,
      scopes: ['transaction:request'] as Scope[],
      ttlMs: 3_600_000n,
      masterPepper: PEPPER,
      actor: w.owner,
    }),
  );
  patchClock(2 * Number(HOUR));
  const aheadVerify = await verifyCredential(pool, longCred.presented, PEPPER);
  const longRow = await pool.query<{ expires_at: Date }>(`SELECT expires_at FROM ari.agent_credentials WHERE id = $1`, [
    longCred.credentialId,
  ]);
  const credAheadViews = await views(longRow.rows[0]!.expires_at);
  restoreClock();
  record(
    'DISCRIMINATING — credential expiry, other direction: the process clock says expired, the database says live',
    'ok: true (the database judged; a process-clock judge would have refused)',
    `${aheadVerify.ok ? 'ok' : `refused ${aheadVerify.reason}`}; ${credAheadViews}`,
    aheadVerify.ok,
  );

  // Revocation: the database dates it — measured by running the *write* under the
  // patch, so a process-dated revoked_at would land an hour in the past.
  const revokeCred = await asTenant(appPool, w.orgId, (tx) =>
    issueCredential(tx, {
      agentId: w.agentId,
      scopes: ['transaction:request'] as Scope[],
      ttlMs: 3_600_000n,
      masterPepper: PEPPER,
      actor: w.owner,
    }),
  );
  patchClock(-Number(HOUR));
  const revoked = await revokeCredential(pool, w.orgId, revokeCred.credentialId);
  const revokeRow = await pool.query<{ revoked_at: Date | null }>(`SELECT revoked_at FROM ari.agent_credentials WHERE id = $1`, [
    revokeCred.credentialId,
  ]);
  const revokedAt = revokeRow.rows[0]!.revoked_at;
  const dbNowRow = await pool.query<{ now: Date }>('SELECT now() AS now');
  const dbSkewMs = Math.abs(dbNowRow.rows[0]!.now.getTime() - (revokedAt?.getTime() ?? 0));
  const processSkewMs = Math.abs(Date.now() - (revokedAt?.getTime() ?? 0));
  record(
    'revocation is dated by the database, not the caller — the write itself runs under a process clock an hour behind',
    'revoked: true; |revoked_at − db now| < 5 s while |revoked_at − process now| > 55 min (a process-dated write would land an hour in the past)',
    `revoked=${revoked.revoked}, |db|=${dbSkewMs} ms, |process|=${Math.round(processSkewMs / 60_000)} min`,
    revoked.revoked && dbSkewMs < 5_000 && processSkewMs > 55 * 60_000,
  );

  const revokedVerify = await verifyCredential(pool, revokeCred.presented, PEPPER);
  const remaining = await revokeCredential(pool, w.orgId, revokeCred.credentialId); // second call: revoked=false, but the count still reads
  const liveCount = await pool.query<{ count: number }>(
    `SELECT count(*)::int AS count FROM ari.agent_credentials
      WHERE agent_id = $1 AND revoked_at IS NULL AND expires_at > now()`,
    [w.agentId],
  );
  const revokedViews = await revokeViews(revokedAt!);
  restoreClock();
  record(
    'DISCRIMINATING — credential revocation: the process clock says not-yet-revoked, the database says revoked',
    'CREDENTIAL_REVOKED; remainingActive equals an independent count of this agent’s live credentials (2: the world credential and the 1 h one; the 5 s one is expired, this one revoked)',
    `verify=${revokedVerify.ok ? 'ACCEPTED (!)' : revokedVerify.reason}, remaining=${remaining.remainingActive}, independent=${liveCount.rows[0]!.count}; ${revokedViews}`,
    !revokedVerify.ok &&
      revokedVerify.reason === 'CREDENTIAL_REVOKED' &&
      remaining.remainingActive === liveCount.rows[0]!.count &&
      liveCount.rows[0]!.count === 2 &&
      revokedViews.includes('process=not yet revoked') &&
      revokedViews.includes('db=REVOKED'),
  );

  let unrevokeError = '';
  try {
    await pool.query(`UPDATE ari.agent_credentials SET revoked_at = NULL WHERE id = $1`, [revokeCred.credentialId]);
  } catch (error) {
    unrevokeError = (error as Error).message;
  }
  const stillRevoked = await pool.query<{ revoked_at: Date | null }>(`SELECT revoked_at FROM ari.agent_credentials WHERE id = $1`, [
    revokeCred.credentialId,
  ]);
  record(
    'a revoked credential cannot be made live again (014)',
    'UPDATE refused — "does not become live again"; revoked_at unchanged',
    unrevokeError === '' ? 'UPDATE succeeded (!)' : `${unrevokeError.slice(0, 90)}; revoked_at=${stillRevoked.rows[0]!.revoked_at === null ? 'CHANGED' : 'unchanged'}`,
    unrevokeError.includes('does not become live again') && stillRevoked.rows[0]!.revoked_at !== null,
  );

  // The same two verdicts through the pipeline, with the process clock behind.
  patchClock(-Number(HOUR));
  const pipeExpired = await authorize(deps, w.orgId, { ...request(w, usd(500n), 'e08-pipe-expired-cred'), credentialId: shortCred.credentialId });
  const pipeRevoked = await authorize(deps, w.orgId, { ...request(w, usd(500n), 'e08-pipe-revoked-cred'), credentialId: revokeCred.credentialId });
  restoreClock();
  record(
    'pipeline: an expired credential proposes nothing — the kernel denies on the scopes the database withheld',
    'DENIED [SCOPE_MISSING] for the expired credential',
    pipeExpired.status === 'DENIED' ? `DENIED [${pipeExpired.codes.join(', ')}]` : `${pipeExpired.status} ${JSON.stringify(pipeExpired)}`,
    pipeExpired.status === 'DENIED' && pipeExpired.codes.length === 1 && pipeExpired.codes[0] === 'SCOPE_MISSING',
  );
  record(
    'pipeline: a revoked credential proposes nothing — same refusal, same clock',
    'DENIED [SCOPE_MISSING] for the revoked credential; tickets=0',
    `${pipeRevoked.status === 'DENIED' ? `DENIED [${pipeRevoked.codes.join(', ')}]` : pipeRevoked.status}; tickets=${await ticketsIssued(w.orgId)}`,
    pipeRevoked.status === 'DENIED' &&
      pipeRevoked.codes.length === 1 &&
      pipeRevoked.codes[0] === 'SCOPE_MISSING' &&
      (await ticketsIssued(w.orgId)) === 0,
  );

  // The user-credential twin of revocation, under the patch.
  const revokeUser = await asTenant(appPool, w.orgId, (tx) =>
    issueUserCredential(tx, {
      userId: w.owner,
      scopes: ['approval:decide'] as Scope[],
      ttlMs: 3_600_000n,
      masterPepper: PEPPER,
      actor: w.owner,
    }),
  );
  await revokeUserCredential(pool, w.orgId, revokeUser.credentialId);
  patchClock(-Number(HOUR));
  const userRevokedVerify = await verifyUserCredential(pool, revokeUser.presented, PEPPER);
  restoreClock();
  record(
    'DISCRIMINATING — the approver’s credential: same single-clock rule on the user side',
    'CREDENTIAL_REVOKED under a process clock that says not-yet-revoked',
    userRevokedVerify.ok ? 'ACCEPTED (!)' : userRevokedVerify.reason,
    !userRevokedVerify.ok && userRevokedVerify.reason === 'CREDENTIAL_REVOKED',
  );

  // ------------------------------------------------------------- APPROVALS ----
  const digest = computeDigest(request(w, usd(2_000n), 'e08-digest').candidate, { policyVersionId: w.v2 }) as CanonicalDigest;
  const unitRequest = (ttlMs: bigint, key: string) =>
    asTenant(appPool, w.orgId, (tx) =>
      requestApproval(tx, {
        subjectKind: 'transaction',
        subjectId: key,
        requestId: key,
        digest,
        policyVersionId: w.v2,
        agentId: w.agentId,
        walletId: w.walletId,
        amountRaw: usd(2_000n),
        currencyUnit: UNIT,
        quorumNeeded: 1,
        allowedRoles: ['owner', 'approver'],
        requestedBy: w.credentialId,
        ttlMs,
        key: APPROVALS,
      }),
    );
  const decide = (approvalId: string) =>
    asTenant(appPool, w.orgId, (tx) => recordDecision(tx, { approvalId, approver: w.owner, decision: 'APPROVED' }));
  const spend = (token: string) =>
    asTenant(appPool, w.orgId, (tx) => spendApproval(tx, token, digest, APPROVALS));

  // Control: unpatched, everything agrees, the claim is consumed.
  const ctl = await unitRequest(30_000n, 'e08-unit-ctl');
  const ctlDecision = await decide(ctl.approvalId);
  const ctlSpend = await spend(ctl.token);
  const ctlRow = await approvalRow(ctl.approvalId);
  record(
    'approval control: live window, unpatched clock — decision granted, claim consumed',
    'GRANTED then spent (ok), row CONSUMED',
    `decision=${ctlDecision.ok ? ctlDecision.status : ctlDecision.code}, spend=${ctlSpend.ok ? 'ok' : ctlSpend.code}, row=${ctlRow.status}`,
    ctlDecision.ok && ctlDecision.status === 'GRANTED' && ctlSpend.ok && ctlRow.status === 'CONSUMED',
  );

  // Born-expired: the process clock an hour behind stamps an expiry an hour in the past.
  patchClock(-Number(HOUR));
  const born = await unitRequest(30_000n, 'e08-unit-born');
  const bornDecision = await decide(born.approvalId);
  restoreClock();
  const bornRow = await approvalRow(born.approvalId);
  const bornViews = await views(bornRow.expiresAt);
  const bornDeltaSec = Math.round((bornRow.expiresAt.getTime() - bornRow.createdAt.getTime()) / 1000);
  const bornEvent = await lastEvent(w.orgId, 'approval.claim_refused', born.approvalId);
  record(
    'DISCRIMINATING — a born-expired approval: the process clock says 29 s of window left, the database says the window closed an hour ago',
    'recordDecision refuses APPROVAL_EXPIRED, row marked EXPIRED, critical event; expires_at < created_at (negative stored lifetime)',
    `decision=${bornDecision.ok ? 'ACCEPTED (!)' : bornDecision.code}, row=${bornRow.status}, delta=${bornDeltaSec}s, event=${bornEvent === null ? 'none' : bornEvent.severity}; ${bornViews}`,
    !bornDecision.ok &&
      bornDecision.code === 'APPROVAL_EXPIRED' &&
      bornRow.status === 'EXPIRED' &&
      bornDeltaSec < 0 &&
      bornEvent !== null &&
      bornEvent.severity === 'critical' &&
      bornEvent.reasonCodes.includes('APPROVAL_EXPIRED'),
  );

  // The two-clock write: with the process clock ahead, the stored lifetime grows by
  // exactly the skew — and 014 then freezes it against both corrections.
  patchClock(2 * Number(HOUR));
  const stretched = await unitRequest(30_000n, 'e08-unit-stretched');
  restoreClock();
  const stretchedRow = await approvalRow(stretched.approvalId);
  const stretchedSec = Math.round((stretchedRow.expiresAt.getTime() - stretchedRow.createdAt.getTime()) / 1000);
  record(
    'the last two-clock write: approval expiry is stamped by the process clock and judged by the database',
    'stored lifetime = TTL + skew = 30 s + 2 h = 7230 s (±3 s); the credential tables cannot express this (their expiry is now() + interval)',
    `delta=${stretchedSec}s (${(stretchedSec / 3600).toFixed(2)} h), expires=${stretchedRow.expiresAt.toISOString()}, created=${stretchedRow.createdAt.toISOString()}`,
    Math.abs(stretchedSec - 7230) <= 3,
  );

  let freezeShort = '';
  let freezeLong = '';
  try {
    await pool.query(`UPDATE ari.approval_requests SET expires_at = now() - interval '1 day' WHERE id = $1`, [stretched.approvalId]);
  } catch (error) {
    freezeShort = (error as Error).message;
  }
  try {
    await pool.query(`UPDATE ari.approval_requests SET expires_at = now() + interval '7 days' WHERE id = $1`, [stretched.approvalId]);
  } catch (error) {
    freezeLong = (error as Error).message;
  }
  const afterFreeze = await approvalRow(stretched.approvalId);
  record(
    'the stored window cannot be corrected afterwards — neither shortened nor extended (014)',
    'both UPDATEs refused with "not editable"; expires_at unchanged',
    `shorten=${freezeShort.includes('not editable') ? 'refused' : freezeShort === '' ? 'SUCCEEDED (!)' : freezeShort.slice(0, 60)}, extend=${freezeLong.includes('not editable') ? 'refused' : freezeLong === '' ? 'SUCCEEDED (!)' : freezeLong.slice(0, 60)}, expires_unchanged=${afterFreeze.expiresAt.getTime() === stretchedRow.expiresAt.getTime()}`,
    freezeShort.includes('not editable') && freezeLong.includes('not editable') && afterFreeze.expiresAt.getTime() === stretchedRow.expiresAt.getTime(),
  );

  // Claim, process ahead: the process clock would refuse a live window.
  const ahead = await unitRequest(30_000n, 'e08-unit-ahead');
  const aheadDecision = await decide(ahead.approvalId);
  patchClock(2 * Number(HOUR));
  const aheadSpend = await spend(ahead.token);
  restoreClock();
  const aheadRow = await approvalRow(ahead.approvalId);
  const aheadViews = await views(aheadRow.expiresAt);
  record(
    'DISCRIMINATING — approval claim, process clock +2 h: the process view is expired, the database view is live',
    'claim succeeds and the row is CONSUMED (the database judged)',
    `spend=${aheadSpend.ok ? 'ok' : `refused ${aheadSpend.code}`}, row=${aheadRow.status}; ${aheadViews}`,
    aheadSpend.ok && aheadDecision.ok && aheadRow.status === 'CONSUMED',
  );

  // Claim, database expired, process behind: the process view is live, the database refuses.
  const late = await unitRequest(5_000n, 'e08-unit-late');
  const lateDecision = await decide(late.approvalId);
  await new Promise((resolve) => setTimeout(resolve, 5_500));
  patchClock(-Number(HOUR));
  const lateSpend = await spend(late.token);
  restoreClock();
  const lateRow = await approvalRow(late.approvalId);
  const lateViews = await views(lateRow.expiresAt);
  const lateEvent = await lastEvent(w.orgId, 'approval.claim_refused', late.approvalId);
  record(
    'DISCRIMINATING — approval claim, process clock −1 h: the process view is live, the database view is expired',
    'APPROVAL_EXPIRED, row still GRANTED and unconsumed, critical event; a process-clock judge would have consumed it',
    `decision=${lateDecision.ok ? lateDecision.status : lateDecision.code}, spend=${lateSpend.ok ? 'CONSUMED (!)' : lateSpend.code}${lateSpend.ok ? '' : ` ("${lateSpend.detail}")`}, row=${lateRow.status}, consumed_at=${lateRow.consumedAt === null ? 'null' : 'SET'}, event=${lateEvent === null ? 'none' : lateEvent.severity}; ${lateViews}`,
    lateDecision.ok &&
      !lateSpend.ok &&
      lateSpend.code === 'APPROVAL_EXPIRED' &&
      lateRow.status === 'GRANTED' &&
      lateRow.consumedAt === null &&
      lateEvent !== null &&
      lateEvent.severity === 'critical',
  );

  // ---------------------------------------------------------------- PIPELINE --
  // Born-expired through the whole pipeline: authorize creates it under the patch,
  // the human's decision is refused by the database, the request waits where it was.
  patchClock(-Number(HOUR));
  const p18in = request(w, usd(2_000n), 'e08-pipe-born');
  const p18 = await authorize(deps, w.orgId, p18in);
  const p18Decision =
    p18.status === 'AWAITING_APPROVAL'
      ? await decide(p18.approvalId)
      : ({ ok: false, code: 'NO_AWAITING' } as const);
  restoreClock();
  const p18Row = p18.status === 'AWAITING_APPROVAL' ? await approvalRow(p18.approvalId) : null;
  const p18State = p18.status === 'AWAITING_APPROVAL' ? await lifecycleState(p18.requestId) : null;
  record(
    'pipeline, born-expired: authorize opens the approval under a lagging process clock and the human’s decision is refused by the database',
    'AWAITING_APPROVAL with expires_at < created_at; recordDecision → APPROVAL_EXPIRED; row EXPIRED; request stays APPROVAL_PENDING; tickets=0',
    p18.status === 'AWAITING_APPROVAL' && p18Row !== null
      ? `awaiting, delta=${Math.round((p18Row.expiresAt.getTime() - p18Row.createdAt.getTime()) / 1000)}s, decision=${'code' in p18Decision ? p18Decision.code : p18Decision.status}, row=${p18Row.status}, request=${p18State}, tickets=${await ticketsIssued(w.orgId)}`
      : `${p18.status} ${JSON.stringify(p18)}`,
    p18.status === 'AWAITING_APPROVAL' &&
      p18Row !== null &&
      p18Row.expiresAt.getTime() < p18Row.createdAt.getTime() &&
      'code' in p18Decision &&
      p18Decision.code === 'APPROVAL_EXPIRED' &&
      p18Row.status === 'EXPIRED' &&
      p18State === 'APPROVAL_PENDING' &&
      (await ticketsIssued(w.orgId)) === 0,
  );

  // Claim ahead, end to end: the process clock says the window closed; the ticket issues.
  const p19in = request(w, usd(2_000n), 'e08-pipe-ahead');
  const p19 = await authorize(deps, w.orgId, p19in);
  if (p19.status !== 'AWAITING_APPROVAL') throw new Error(`expected AWAITING_APPROVAL, got ${p19.status}`);
  const p19Decision = await decide(p19.approvalId);
  if (!p19Decision.ok || p19Decision.status !== 'GRANTED') throw new Error(`expected GRANTED, got ${JSON.stringify(p19Decision)}`);
  const p19Token = await tokenFor(p19.approvalId);
  patchClock(2 * Number(HOUR));
  const p19Claim = await authorize(deps, w.orgId, { ...p19in, approvalToken: p19Token });
  restoreClock();
  const p19Row = await approvalRow(p19.approvalId);
  record(
    'pipeline claim, process clock +2 h: the process view says expired, the ticket issues anyway',
    'TICKET_ISSUED; row CONSUMED; tickets=1',
    `${p19Claim.status}; row=${p19Row.status}, tickets=${await ticketsIssued(w.orgId)}`,
    p19Claim.status === 'TICKET_ISSUED' && p19Row.status === 'CONSUMED' && (await ticketsIssued(w.orgId)) === 1,
  );

  // Claim expired, end to end: 31 s later (the policy floor is 30 s) with the process
  // clock behind, the database refuses and nothing moves.
  const p20in = request(w, usd(2_000n), 'e08-pipe-late');
  const p20 = await authorize(deps, w.orgId, p20in);
  if (p20.status !== 'AWAITING_APPROVAL') throw new Error(`expected AWAITING_APPROVAL, got ${p20.status}`);
  const p20Decision = await decide(p20.approvalId);
  if (!p20Decision.ok || p20Decision.status !== 'GRANTED') throw new Error(`expected GRANTED, got ${JSON.stringify(p20Decision)}`);
  const p20Token = await tokenFor(p20.approvalId);
  await new Promise((resolve) => setTimeout(resolve, 31_000));
  patchClock(-Number(HOUR));
  const p20Claim = await authorize(deps, w.orgId, { ...p20in, approvalToken: p20Token });
  restoreClock();
  const p20Row = await approvalRow(p20.approvalId);
  const p20State = await lifecycleState(p20.requestId);
  const p20Event = await lastEvent(w.orgId, 'approval.claim_refused', p20.approvalId);
  const p20Views = await views(p20Row.expiresAt);
  record(
    'DISCRIMINATING — pipeline claim, process clock −1 h: the process view is live, the database refuses the spend',
    'DENIED [APPROVAL_EXPIRED]; request DENIED; row GRANTED unconsumed; critical event; no new ticket (still 1)',
    `${p20Claim.status === 'DENIED' ? `DENIED [${p20Claim.codes.join(', ')}]` : p20Claim.status}, request=${p20State}, row=${p20Row.status}, tickets=${await ticketsIssued(w.orgId)}, event=${p20Event === null ? 'none' : `${p20Event.severity}[${p20Event.reasonCodes.join(',')}]`}; ${p20Views}`,
    p20Claim.status === 'DENIED' &&
      p20Claim.codes.length === 1 &&
      p20Claim.codes[0] === 'APPROVAL_EXPIRED' &&
      p20State === 'DENIED' &&
      p20Row.status === 'GRANTED' &&
      p20Row.consumedAt === null &&
      (await ticketsIssued(w.orgId)) === 1 &&
      p20Event !== null &&
      p20Event.severity === 'critical' &&
      p20Event.reasonCodes.includes('APPROVAL_EXPIRED'),
  );

  // ------------------------------------------------------------------ CLOSE ---
  const restored = Date.now === originalNow;
  record(
    'close: the process clock is the original function again, and the runtime window clock never moved',
    'Date.now === original; deps.nowMs() === NOW (fixed 2026-09-26) after ±2 h patches and 42 s of real sleep',
    `restored=${restored}, deps.nowMs=${deps.nowMs() === NOW ? 'NOW' : String(deps.nowMs())}, patchActive=${patchActive}`,
    restored && deps.nowMs() === NOW && !patchActive,
  );
};

try {
  await main();
} finally {
  restoreClock();
  await appPool.end().catch(() => undefined);
  await pool.end().catch(() => undefined);
}

console.log(`\nE-08 — expiry and revocation judgements are made by the database (${rows.length} expectations)\n`);
for (const row of rows) {
  console.log(`${row.ok ? 'PASS' : 'FAIL'}  ${row.presentation}\n        expected: ${row.expected}\n        actual:   ${row.actual}`);
}
const failed = rows.filter((row) => !row.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} expectations met${failed.length ? `, ${failed.length} FAILED` : ''}\n`);
process.exitCode = failed.length === 0 ? 0 : 1;
