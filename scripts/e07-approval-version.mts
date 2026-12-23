/**
 * E-07 — an approval is bound to the policy version that produced it.
 *
 * The evidence-map's open question, verbatim: *does an approval made under policy
 * version n still redeem after a rollback to n−1?* The design answer is spread over
 * three mechanisms in three packages, and this experiment measures each with the
 * others held constant — the same structure E-03 used for the two lines of defence
 * in front of the counter:
 *
 *   1. **The pipeline's ACTIVE gate** (`apps/api/src/authorize.ts:318-321`): every
 *      authorize call loads the *grant's* pinned policy version and refuses
 *      ("the governing policy version is not active") before evaluation if that
 *      version is not ACTIVE. A rollback makes the approval's version SUPERSEDED,
 *      so redemption never reaches the approval at all.
 *   2. **The digest layer** (`transaction-engine/src/index.ts:97`): `canonicalize`
 *      injects `__policyVersion` into the hashed bytes, so the approved digest
 *      commits to the version that produced it; `spendApproval` refuses a presented
 *      digest that differs (`APPROVAL_DIGEST_MISMATCH`) — measured here by satisfying
 *      gate 1 (repin the grant to the active version) and presenting the same token.
 *   3. **The row freeze** (migration `014`): an approval's `policy_version_id`,
 *      digest and every other voting-relevant column cannot be rewritten under its
 *      voters — only `status` and `consumed_at` move.
 *   4. **The request row's stored digest** (discovered by this experiment's first
 *      run, 2026-12-23): `recordRequest` refuses to re-decide an idempotency key
 *      whose stored digest differs (`entities.ts:363`), and because `requestId` and
 *      `idempotencyKey` are deliberately *not* digested, a moved policy version is
 *      enough to make the same payment's digest differ — so the pending request
 *      itself cannot be re-canonicalised under another version. Its refusal shape
 *      is an exception, not a result (see case Q3a).
 *
 * The approval token itself is the fourth commitment: the HMAC input
 * (`approvals/src/token.ts:63-76`) names `policyVersionId` as its own field, and
 * this run opens a token and reads the claim back.
 *
 * Cases (all fresh orgs, expectations written down before running):
 *
 *   control — same shape, no rollback: approval under v2 redeems, three records of
 *             one digest, the version is inside the hashed bytes (canonical strings
 *             differ only at `__policyVersion`)
 *   Q3      — rollback to v1: retry with the token is REFUSED at the ACTIVE gate;
 *             the refusal writes no state transition and spends nothing; a fresh
 *             request under the dead pin is refused too; repinning the grant to v1
 *             flips exactly that one variable, after which the SAME request's retry
 *             is refused fail-closed by the idempotency conflict (Q3a), a fresh key
 *             for the same payment is DENIED [APPROVAL_DIGEST_MISMATCH] by layer 2
 *             without the approval being consumed (Q3b), and the fresh $500 then
 *             succeeds (recovery control)
 *   isolate — layer 2 alone (wrong digest refused, right digest consumed with no
 *             pipeline gate at all), single-use surviving the bypass, and the spent
 *             approval still yielding no ticket because the gate is upstream
 *   restore — rollback, then reactivate v2: the approval redeems when its own
 *             version governs again — binding is to the version, not to "whatever
 *             is active now", and not permanently dead either
 *   freeze  — direct UPDATE of the approval's policy_version_id is refused by 014
 *
 * Run from ~/Ari:  node --import tsx scripts/e07-approval-version.mts
 */

import { authorize, type PipelineDeps } from '@ari/api';
import { ApprovalKey, claimApproval, openApproval, recordDecision, sealApproval } from '@ari/approvals';
import {
  asTenant,
  createAgent,
  createOrganization,
  createUser,
  createWallet,
  grantWalletToAgent,
  issueCredential,
  type Scope,
} from '@ari/identity';
import { activateVersion, createPolicy, proposeVersion } from '@ari/policies';
import { behaviouralProvider } from '@ari/risk-engine';
import { CandidateTransaction, newId, type CanonicalDigest, type PolicyDocument } from '@ari/schemas';
import { canonicalize, computeDigest } from '@ari/transaction-engine';
import { TicketKey } from '@ari/signing';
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
const PEPPER = 'e07-pepper-0123456789abcdef0123456789abcdef';
const NOW = BigInt(Date.parse('2026-09-26T09:00:00.000Z'));

// The two seals, and the fixed clock — the pipeline test's constants, so any
// difference in behaviour between this run and that suite is the variable under
// test and not a fixture drift.
const TICKETS = new TicketKey('k'.repeat(48));
const APPROVALS = new ApprovalKey('a'.repeat(48));

/** Pools: owner for reads and the freeze probe; ari_app for everything the service does. */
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

function policyDocument(walletId: string, description: string): PolicyDocument {
  return {
    meta: { name: 'e07', description },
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
      transactionTtlSeconds: 900,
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
  readonly policyId: string;
  readonly v1: string;
  readonly v2: string;
}

/**
 * v1 created and activated, v2 proposed and activated (v1 → SUPERSEDED), the grant
 * pinned to **v2**, credential issued. Every world starts at the same place: the
 * approval will be produced under v2, and only the rollback below differs.
 */
async function world(): Promise<World> {
  const orgId = await createOrganization(appPool, { name: 'E07', bootstrapActor: 'system' });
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
    const v1 = await createPolicy(tx, { name: 'e07', document: policyDocument(walletId, 'version 1'), actor: owner });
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
      policyId: v1.policyId,
      v1: v1.versionId,
      v2: v2.versionId,
    };
  });
}

/** A candidate aimed at this world's agent and wallet, with the ids filled in. */
function request(w: World, amount: bigint, idempotencyKey: string) {
  const candidate = transfer(amount, idempotencyKey);
  return {
    credentialId: w.credentialId,
    agentId: w.agentId,
    candidate: { ...candidate, walletId: w.walletId, agentId: w.agentId },
    idempotencyKey,
  };
}

/** Mint the token a human's client would present, from the row that was opened. */
async function tokenFor(approvalId: string): Promise<string> {
  const rows = await pool.query<{
    request_id: string;
    digest: string;
    policy_version_id: string;
    agent_id: string;
    wallet_id: string;
    amount_raw: string;
    currency_unit: string;
    expires_at: Date;
  }>(
    `SELECT request_id, digest, policy_version_id, agent_id, wallet_id, amount_raw, currency_unit, expires_at
       FROM ari.approval_requests WHERE id = $1`,
    [approvalId],
  );
  const row = rows.rows[0];
  if (row === undefined) throw new Error('approval row vanished');
  return sealApproval(
    {
      approvalId,
      requestId: row.request_id,
      digest: row.digest as CanonicalDigest,
      policyVersionId: row.policy_version_id,
      agentId: row.agent_id,
      walletId: row.wallet_id,
      amountRaw: BigInt(row.amount_raw),
      currencyUnit: row.currency_unit,
      expiresAtMs: BigInt(row.expires_at.getTime()),
      nonce: 'e07-nonce-0000000000000000000000000000000000',
    },
    APPROVALS,
  );
}

async function approvalRow(approvalId: string): Promise<{
  status: string;
  digest: string;
  policyVersionId: string;
  consumedAt: Date | null;
}> {
  const got = await pool.query<{ status: string; digest: string; policy_version_id: string; consumed_at: Date | null }>(
    `SELECT status, digest, policy_version_id, consumed_at FROM ari.approval_requests WHERE id = $1`,
    [approvalId],
  );
  const row = got.rows[0];
  if (row === undefined) throw new Error('approval row vanished');
  return { status: row.status, digest: row.digest, policyVersionId: row.policy_version_id, consumedAt: row.consumed_at };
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
  const got = await pool.query<{ lifecycle_state: string }>(
    `SELECT lifecycle_state FROM ari.transaction_requests WHERE id = $1`,
    [requestId],
  );
  return got.rows[0]?.lifecycle_state ?? null;
}

async function grantPin(w: World): Promise<string | null> {
  const got = await pool.query<{ policy_version_id: string }>(
    `SELECT policy_version_id FROM ari.agent_wallet_grants WHERE agent_id = $1 AND wallet_id = $2 AND org_id = $3`,
    [w.agentId, w.walletId, w.orgId],
  );
  return got.rows[0]?.policy_version_id ?? null;
}

async function versionStatus(w: World, versionId: string): Promise<{ status: string; justification: string | null }> {
  const got = await pool.query<{ status: string; justification: string | null }>(
    `SELECT status, justification FROM ari.policy_versions WHERE id = $1 AND org_id = $2`,
    [versionId, w.orgId],
  );
  const row = got.rows[0];
  if (row === undefined) throw new Error('policy version vanished');
  return { status: row.status, justification: row.justification };
}

/** The audit witness for one event type on one resource, newest first. */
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

/** Ask for approval, get it granted, return the token. One place, three worlds. */
async function approved(
  w: World,
  input: ReturnType<typeof request>,
): Promise<{ approvalId: string; token: string; awaiting: { requestId: string } }> {
  const first = await authorize(deps, w.orgId, input);
  if (first.status !== 'AWAITING_APPROVAL') {
    throw new Error(`expected AWAITING_APPROVAL, got ${first.status}: 'reason' in ${JSON.stringify(first)}`);
  }
  const decided = await asTenant(appPool, w.orgId, (tx) =>
    recordDecision(tx, { approvalId: first.approvalId, approver: w.owner, decision: 'APPROVED' }),
  );
  if (!(decided.ok && decided.status === 'GRANTED')) {
    throw new Error(`expected GRANTED decision, got ${JSON.stringify(decided)}`);
  }
  return { approvalId: first.approvalId, token: await tokenFor(first.approvalId), awaiting: { requestId: first.requestId } };
}

const original = async (): Promise<void> => {
  // ---------------------------------------------------------------- CONTROL --
  const c = await world();
  const c2k = request(c, usd(2_000n), 'e07-control-2k');

  const setup = { v1: await versionStatus(c, c.v1), v2: await versionStatus(c, c.v2), pin: await grantPin(c) };
  record(
    'control: setup — v2 governs, the grant is pinned to it',
    'v1=SUPERSEDED, v2=ACTIVE, grant pin=v2',
    `v1=${setup.v1.status}, v2=${setup.v2.status}, grant pin=${setup.pin === c.v2 ? 'v2' : setup.pin}`,
    setup.v1.status === 'SUPERSEDED' && setup.v2.status === 'ACTIVE' && setup.pin === c.v2,
  );

  const ctl = await approved(c, c2k);
  record(
    'control: $2,000 asked and granted under v2',
    'AWAITING_APPROVAL, then GRANTED, token minted',
    `awaiting requestId=${ctl.awaiting.requestId.slice(0, 14)}…, approval=${ctl.approvalId.slice(0, 14)}…, token ${ctl.token.length} chars`,
    ctl.awaiting.requestId.startsWith('txr_') && ctl.token.includes('.'),
  );

  const opened = openApproval(ctl.token, APPROVALS);
  const ctlRow = await approvalRow(ctl.approvalId);
  record(
    'control: the token names the version that produced it (HMAC claim + row)',
    'open ok; claims.policyVersionId = v2 = row.policy_version_id',
    opened.ok
      ? `open ok, claims.policyVersionId=${opened.claims.policyVersionId === c.v2 ? 'v2' : opened.claims.policyVersionId}, row=${ctlRow.policyVersionId === c.v2 ? 'v2' : ctlRow.policyVersionId}`
      : `open failed: ${opened.reason}`,
    opened.ok && opened.claims.policyVersionId === c.v2 && ctlRow.policyVersionId === c.v2,
  );

  const issued = await authorize(deps, c.orgId, { ...c2k, approvalToken: ctl.token });
  record(
    'control: redemption with the token, version still active',
    'TICKET_ISSUED',
    issued.status,
    issued.status === 'TICKET_ISSUED',
  );

  const digestUnderV2 = computeDigest(c2k.candidate, { policyVersionId: c.v2 });
  const digestUnderV1 = computeDigest(c2k.candidate, { policyVersionId: c.v1 });
  record(
    'control: three records of one digest (ticket, approval row, v2 computation)',
    'all equal',
    issued.status === 'TICKET_ISSUED'
      ? `outcome=${issued.digest === ctlRow.digest ? '=row' : '≠row'}, row=${ctlRow.digest === digestUnderV2 ? '=compute(v2)' : '≠compute(v2)'}`
      : `no ticket: ${issued.status}`,
    issued.status === 'TICKET_ISSUED' && issued.digest === ctlRow.digest && ctlRow.digest === digestUnderV2,
  );

  const ctlConsumed = await approvalRow(ctl.approvalId); // re-read: ctlRow above predates the redemption
  record(
    'control: approval consumed, exactly one ticket',
    'CONSUMED with consumed_at set; tickets=1',
    `status=${ctlConsumed.status}, consumed_at=${ctlConsumed.consumedAt === null ? 'null' : 'set'}, tickets=${await ticketsIssued(c.orgId)}`,
    ctlConsumed.status === 'CONSUMED' && ctlConsumed.consumedAt !== null && (await ticketsIssued(c.orgId)) === 1,
  );

  const canonV2 = canonicalize(c2k.candidate, { policyVersionId: c.v2 });
  const canonV1 = canonicalize(c2k.candidate, { policyVersionId: c.v1 });
  const differsOnlyThere = canonV2.replace(c.v2, c.v1) === canonV1;
  record(
    'digest layer: the version is inside the hashed bytes, and only there',
    'digest(v1) ≠ digest(v2); canonical strings equal after swapping the version id',
    `digests differ=${digestUnderV1 !== digestUnderV2}, swap-equal=${differsOnlyThere}`,
    digestUnderV1 !== digestUnderV2 && differsOnlyThere,
  );

  // -------------------------------------------------------------------- Q3 --
  const w = await world();
  const w2k = request(w, usd(2_000n), 'e07-q3-2k');
  const q3 = await approved(w, w2k);

  const rollback = await asTenant(appPool, w.orgId, (tx) =>
    activateVersion(tx, {
      policyId: w.policyId,
      versionId: w.v1,
      actor: w.owner,
      justification: 'rolling back to v1 after incident review',
    }),
  );
  const afterRollback = { v1: await versionStatus(w, w.v1), v2: await versionStatus(w, w.v2) };
  record(
    'rollback: v1 reactivated over v2 with a written justification',
    'activation ok; v1=ACTIVE, v2=SUPERSEDED; justification ≥ 10 chars on the row',
    `result=${rollback.versionId === w.v1 ? 'v1' : rollback.versionId}, v1=${afterRollback.v1.status}, v2=${afterRollback.v2.status}, justification=${afterRollback.v1.justification === null ? 'null' : `${afterRollback.v1.justification.length} chars`}`,
    rollback.versionId === w.v1 &&
      afterRollback.v1.status === 'ACTIVE' &&
      afterRollback.v2.status === 'SUPERSEDED' &&
      (afterRollback.v1.justification?.length ?? 0) >= 10,
  );

  const activationEvent = await lastEvent(w.orgId, 'policy.activated', w.v1);
  record(
    'rollback: the activation that reads backwards is witnessed as a warning',
    'policy.activated on v1 with severity=warning',
    activationEvent === null ? 'no event' : `severity=${activationEvent.severity}`,
    activationEvent !== null && activationEvent.severity === 'warning',
  );

  const retry = await authorize(deps, w.orgId, { ...w2k, approvalToken: q3.token });
  record(
    'Q3: retry with the token after the rollback',
    'REFUSED — "the governing policy version is not active"',
    retry.status === 'REFUSED' ? `REFUSED — "${retry.reason}"` : `${retry.status} ${JSON.stringify(retry)}`,
    retry.status === 'REFUSED' && retry.reason === 'the governing policy version is not active',
  );

  const stateAfterRefusal = await lifecycleState(q3.awaiting.requestId);
  record(
    'the refusal wrote nothing: request still waits where it was',
    'lifecycle_state = APPROVAL_PENDING (no transition on a REFUSED)',
    String(stateAfterRefusal),
    stateAfterRefusal === 'APPROVAL_PENDING',
  );

  const rowAfterRefusal = await approvalRow(q3.approvalId);
  record(
    'the refusal spent nothing',
    'approval still GRANTED, consumed_at null; tickets=0',
    `status=${rowAfterRefusal.status}, consumed_at=${rowAfterRefusal.consumedAt === null ? 'null' : 'set'}, tickets=${await ticketsIssued(w.orgId)}`,
    rowAfterRefusal.status === 'GRANTED' &&
      rowAfterRefusal.consumedAt === null &&
      (await ticketsIssued(w.orgId)) === 0,
  );

  // The fresh request shares one variable with the recovery control below: the
  // same candidate object is presented twice, and only the grant's pin moves
  // between the two attempts.
  const fresh500 = request(w, usd(500n), 'e07-fresh');
  const freshBefore = await authorize(deps, w.orgId, fresh500);
  const freshRowsBefore = await pool.query<{ count: number }>(
    `SELECT count(*)::int AS count FROM ari.transaction_requests WHERE agent_id = $1 AND idempotency_key = $2`,
    [w.agentId, 'e07-fresh'],
  );
  record(
    'a fresh $500 under the dead pin is refused too — the gate is not approval-specific',
    'REFUSED with the same reason; no request row written',
    `${freshBefore.status === 'REFUSED' ? `REFUSED — "${freshBefore.reason}"` : freshBefore.status}; rows=${freshRowsBefore.rows[0]?.count}`,
    freshBefore.status === 'REFUSED' &&
      freshBefore.reason === 'the governing policy version is not active' &&
      (freshRowsBefore.rows[0]?.count ?? -1) === 0,
  );

  await asTenant(appPool, w.orgId, (tx) =>
    grantWalletToAgent(tx, { agentId: w.agentId, walletId: w.walletId, policyVersionId: w.v1, actor: w.owner }),
  );
  const repinned = await grantPin(w);
  record(
    'one variable flipped: the grant is repinned to the active version',
    'grant pin = v1',
    repinned === w.v1 ? 'v1' : String(repinned),
    repinned === w.v1,
  );

  // Layer 2, two shapes — and the first run of this script discovered the first one.
  // The request row is a fourth binding: `recordRequest` refuses to re-decide an
  // existing idempotency key whose stored digest differs (entities.ts:363), and under
  // a moved version the digest differs for the *same payment* — `requestId` and
  // `idempotencyKey` are deliberately not in the digest (schemas:
  // DELIBERATELY_NOT_IN_DIGEST), so `__policyVersion` is the only thing that moved.
  let sameRequestThrew = '';
  try {
    await authorize(deps, w.orgId, { ...w2k, approvalToken: q3.token });
  } catch (error) {
    sameRequestThrew = (error as Error).message;
  }
  const rowAfterThrow = await approvalRow(q3.approvalId);
  const stateAfterThrow = await lifecycleState(q3.awaiting.requestId);
  record(
    'layer 2a: repinned retry of the SAME request — its stored digest is bound to v2',
    'fail-closed: recordRequest throws "idempotency conflict"; rollback leaves state APPROVAL_PENDING, approval GRANTED, tickets=0',
    `threw="${sameRequestThrew}"; state=${stateAfterThrow}, status=${rowAfterThrow.status}, tickets=${await ticketsIssued(w.orgId)}`,
    sameRequestThrew.includes('idempotency conflict') &&
      stateAfterThrow === 'APPROVAL_PENDING' &&
      rowAfterThrow.status === 'GRANTED' &&
      (await ticketsIssued(w.orgId)) === 0,
  );

  // The clean layer-2 measurement: a fresh key for the same payment, so the two
  // digests being compared differ only by `__policyVersion`.
  const fresh2k = request(w, usd(2_000n), 'e07-fresh-2k');
  const approvedDigest = rowAfterThrow.digest as CanonicalDigest;
  const v2OfFresh = computeDigest(fresh2k.candidate, { policyVersionId: w.v2 });
  const v1OfFresh = computeDigest(fresh2k.candidate, { policyVersionId: w.v1 });
  record(
    'isolation: the fresh payment’s two digests differ only by __policyVersion',
    'compute(same payment, v2) = the approved digest; compute(same payment, v1) ≠ it',
    `v2=${v2OfFresh === approvedDigest ? '=approved' : '≠approved'}, v1=${v1OfFresh !== approvedDigest ? '≠approved' : '=approved'}`,
    v2OfFresh === approvedDigest && v1OfFresh !== approvedDigest,
  );

  const mismatchFresh = await authorize(deps, w.orgId, { ...fresh2k, approvalToken: q3.token });
  record(
    'layer 2b: the same token against that fresh request, gate 1 satisfied',
    'DENIED [APPROVAL_DIGEST_MISMATCH] — the presented v1 digest is not the approved v2 digest',
    mismatchFresh.status === 'DENIED'
      ? `DENIED [${mismatchFresh.codes.join(', ')}]`
      : `${mismatchFresh.status} ${JSON.stringify(mismatchFresh)}`,
    mismatchFresh.status === 'DENIED' &&
      mismatchFresh.codes.length === 1 &&
      mismatchFresh.codes[0] === 'APPROVAL_DIGEST_MISMATCH',
  );

  const rowAfterMismatch = await approvalRow(q3.approvalId);
  const mismatchEvent = await lastEvent(w.orgId, 'approval.claim_refused', q3.approvalId);
  const freshState = mismatchFresh.status === 'DENIED' ? await lifecycleState(mismatchFresh.requestId) : null;
  record(
    'the mismatch refused without consuming, and was witnessed critically',
    'approval still GRANTED; the fresh request DENIED; tickets=0; claim_refused severity=critical carrying the code',
    `status=${rowAfterMismatch.status}, fresh=${freshState}, tickets=${await ticketsIssued(w.orgId)}, event=${mismatchEvent === null ? 'none' : `${mismatchEvent.severity}[${mismatchEvent.reasonCodes.join(',')}]`}`,
    rowAfterMismatch.status === 'GRANTED' &&
      freshState === 'DENIED' &&
      (await ticketsIssued(w.orgId)) === 0 &&
      mismatchEvent !== null &&
      mismatchEvent.severity === 'critical' &&
      mismatchEvent.reasonCodes.includes('APPROVAL_DIGEST_MISMATCH'),
  );

  const stateOfOriginal = await lifecycleState(q3.awaiting.requestId);
  record(
    'the original request never moved: both refusals left it waiting',
    'lifecycle_state = APPROVAL_PENDING',
    String(stateOfOriginal),
    stateOfOriginal === 'APPROVAL_PENDING',
  );

  const freshAfter = await authorize(deps, w.orgId, fresh500);
  record(
    'recovery control: the same fresh request succeeds after the repin',
    'TICKET_ISSUED',
    freshAfter.status,
    freshAfter.status === 'TICKET_ISSUED',
  );

  // -------------------------------------------------------------- ISOLATION --
  // Layer 2 and single-use measured with layer 1 absent: claimApproval is the
  // exported claim path and consults no policy-version status at all. This is the
  // "line 2 without line 1" shape — what each defence buys on its own.
  const s = await world();
  const s2k = request(s, usd(2_000n), 'e07-iso-2k');
  const iso = await approved(s, s2k);
  await asTenant(appPool, s.orgId, (tx) =>
    activateVersion(tx, {
      policyId: s.policyId,
      versionId: s.v1,
      actor: s.owner,
      justification: 'rolling back to v1 after incident review',
    }),
  );
  const isoState = { v2: await versionStatus(s, s.v2), pin: await grantPin(s) };
  record(
    'isolation world: approval granted under v2, then rolled back, no repin',
    'v2=SUPERSEDED, grant pin still v2',
    `v2=${isoState.v2.status}, pin=${isoState.pin === s.v2 ? 'v2' : isoState.pin}`,
    isoState.v2.status === 'SUPERSEDED' && isoState.pin === s.v2,
  );

  const wrongDigest = computeDigest(s2k.candidate, { policyVersionId: s.v1 });
  const wrongClaim = await claimApproval(appPool, s.orgId, iso.token, wrongDigest, APPROVALS);
  record(
    'layer 2 alone: the wrong version’s digest is refused with no pipeline involved',
    'refused APPROVAL_DIGEST_MISMATCH; approval still GRANTED',
    `${wrongClaim.ok ? 'ok' : wrongClaim.code}; status=${(await approvalRow(iso.approvalId)).status}`,
    !wrongClaim.ok && wrongClaim.code === 'APPROVAL_DIGEST_MISMATCH' && (await approvalRow(iso.approvalId)).status === 'GRANTED',
  );

  const rightDigest = (await approvalRow(iso.approvalId)).digest as CanonicalDigest;
  const direct = await claimApproval(appPool, s.orgId, iso.token, rightDigest, APPROVALS);
  record(
    'line 2 alone: with the gate bypassed, the approved digest spends',
    'claimApproval ok — spendApproval consults no policy-version status',
    direct.ok ? `ok, approvalId=${direct.approvalId === iso.approvalId ? 'matches' : 'differs'}` : `refused ${direct.code}`,
    direct.ok && direct.approvalId === iso.approvalId,
  );

  const replayed = await claimApproval(appPool, s.orgId, iso.token, rightDigest, APPROVALS);
  record(
    'single-use survives the bypass',
    'refused APPROVAL_ALREADY_CONSUMED',
    replayed.ok ? 'ok (a second spend!)' : replayed.code,
    !replayed.ok && replayed.code === 'APPROVAL_ALREADY_CONSUMED',
  );

  const spentRetry = await authorize(deps, s.orgId, { ...s2k, approvalToken: iso.token });
  record(
    'even a spent approval yields no ticket: the pipeline gate is upstream of the claim',
    'REFUSED at the ACTIVE gate; tickets=0',
    `${spentRetry.status === 'REFUSED' ? `REFUSED — "${spentRetry.reason}"` : spentRetry.status}; tickets=${await ticketsIssued(s.orgId)}`,
    spentRetry.status === 'REFUSED' &&
      spentRetry.reason === 'the governing policy version is not active' &&
      (await ticketsIssued(s.orgId)) === 0,
  );

  // ---------------------------------------------------------------- RESTORE --
  const r = await world();
  const r2k = request(r, usd(2_000n), 'e07-restore-2k');
  const res = await approved(r, r2k);
  await asTenant(appPool, r.orgId, (tx) =>
    activateVersion(tx, {
      policyId: r.policyId,
      versionId: r.v1,
      actor: r.owner,
      justification: 'rolling back to v1 after incident review',
    }),
  );
  const refusedWhileDown = await authorize(deps, r.orgId, { ...r2k, approvalToken: res.token });
  record(
    'restore world: the approval is dead while its version is out',
    'REFUSED at the ACTIVE gate (Q3 restated on its own org)',
    refusedWhileDown.status === 'REFUSED' ? `REFUSED — "${refusedWhileDown.reason}"` : refusedWhileDown.status,
    refusedWhileDown.status === 'REFUSED' && refusedWhileDown.reason === 'the governing policy version is not active',
  );

  const restore = await asTenant(appPool, r.orgId, (tx) =>
    activateVersion(tx, {
      policyId: r.policyId,
      versionId: r.v2,
      actor: r.owner,
      justification: 'restoring v2 after the incident review closed',
    }),
  );
  const restored = { v1: await versionStatus(r, r.v1), v2: await versionStatus(r, r.v2) };
  const restoreEvent = await lastEvent(r.orgId, 'policy.activated', r.v2);
  record(
    'reactivating v2 costs a written justification too',
    'activation ok; v2=ACTIVE, v1=SUPERSEDED; justification on the row; event severity recorded',
    `result=${restore.versionId === r.v2 ? 'v2' : restore.versionId}, v2=${restored.v2.status}, v1=${restored.v1.status}, justification=${restored.v2.justification === null ? 'null' : `${restored.v2.justification.length} chars`}, severity=${restoreEvent === null ? 'no event' : restoreEvent.severity}`,
    restore.versionId === r.v2 &&
      restored.v2.status === 'ACTIVE' &&
      restored.v1.status === 'SUPERSEDED' &&
      (restored.v2.justification?.length ?? 0) >= 10 &&
      restoreEvent !== null,
  );

  const redeemed = await authorize(deps, r.orgId, { ...r2k, approvalToken: res.token });
  const resRow = await approvalRow(res.approvalId);
  record(
    'the approval redeems when its own version governs again — bound to the version, not to the clock',
    'TICKET_ISSUED; digest equals the approval row (v2 computation); approval CONSUMED; tickets=1',
    redeemed.status === 'TICKET_ISSUED'
      ? `TICKET_ISSUED, digest=${redeemed.digest === resRow.digest ? '=row' : '≠row'}, status=${resRow.status}, tickets=${await ticketsIssued(r.orgId)}`
      : redeemed.status,
    redeemed.status === 'TICKET_ISSUED' &&
      redeemed.digest === resRow.digest &&
      resRow.status === 'CONSUMED' &&
      (await ticketsIssued(r.orgId)) === 1,
  );

  // ------------------------------------------------------------------ FREEZE --
  const before = await approvalRow(q3.approvalId);
  let freezeError = '';
  try {
    await pool.query(`UPDATE ari.approval_requests SET policy_version_id = $1 WHERE id = $2`, [w.v1, q3.approvalId]);
  } catch (error) {
    freezeError = (error as Error).message;
  }
  const after = await approvalRow(q3.approvalId);
  record(
    'freeze: the approval row’s version cannot be rewritten under its voters (014)',
    'UPDATE refused with "not editable"; the stored value is unchanged',
    freezeError === '' ? 'UPDATE succeeded (!)' : `${freezeError.slice(0, 80)}; value=${after.policyVersionId === before.policyVersionId ? 'unchanged' : 'CHANGED'}`,
    freezeError.includes('not editable') && after.policyVersionId === before.policyVersionId,
  );
};

try {
  await original();
} finally {
  await appPool.end().catch(() => undefined);
  await pool.end().catch(() => undefined);
}

console.log(`\nE-07 — an approval is bound to the policy version that produced it (${rows.length} expectations)\n`);
for (const row of rows) {
  console.log(`${row.ok ? 'PASS' : 'FAIL'}  ${row.presentation}\n        expected: ${row.expected}\n        actual:   ${row.actual}`);
}
const failed = rows.filter((row) => !row.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} expectations met${failed.length ? `, ${failed.length} FAILED` : ''}\n`);
process.exitCode = failed.length === 0 ? 0 : 1;
