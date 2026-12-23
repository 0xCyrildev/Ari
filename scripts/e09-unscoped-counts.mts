/**
 * E-09 — unscoped row counts no longer hide behind history.
 *
 * The claim under test (C10 in the evidence map, and open question 4: "Are there
 * unscoped row counts left in the suite that would pass on history?"). C10 is
 * historical — a count assertion that passed on rows it did not create, fixed
 * 2026-10-24 by scoping every count by `org_id` — so this run does two things the
 * source citation cannot:
 *
 *   1. **Census the current tree.** Every `count(` in `tests/` and in the shipped
 *      source (`packages/`, `apps/`) is found mechanically, its SQL extracted from
 *      the literal that contains it, and classified: SCOPED (a tenant, agent,
 *      wallet, request or reference id in the WHERE), SPLICE (a table name spliced
 *      into the statement — the shape row-security tests use, where the *unscoped*
 *      read is the assertion), PREMISE (a count over generated ids, not database
 *      rows), or UNKNOWN — an unscoped count of tenant data with nothing guarding
 *      it. UNKNOWN is the failure this experiment exists to find. A second scan
 *      looks for loose-direction assertions (`toBeGreaterThan*`) within twelve
 *      lines after a count site: a count whose assertion only says "more than
 *      zero" is the shape that passes on history even when scoped to a tenant
 *      that never acted.
 *   2. **Reproduce the mechanism behaviourally.** On the connection the suite's
 *      counts actually run on (the owner pool — row security does not bind it),
 *      two tenants each leave one denied request; history then grows for one of
 *      them between two reads. The scoped count must not move while the unscoped
 *      count does — and for a third tenant that did nothing, the scoped count
 *      reads 0 while the unscoped count reads the other two tenants' work, which
 *      is exactly the shape of an assertion that would pass on history. The
 *      suite's own helper queries, extracted verbatim from the test files rather
 *      than copied, are read on both sides of the growth. The row-security
 *      backstop gets its own control: the same unscoped statement through the
 *      `ari_app` role, with and without a tenant scope.
 *
 * Cases (expectations written down before running):
 *
 *   census — tests: 0 UNKNOWN, exactly 2 SPLICE (the two row-security
 *            test-under-test reads: `schema.test.ts`'s paired assertions and
 *            `api.test.ts`'s literal-list loop) and 1 PREMISE (the 32-bit
 *            hash-collision CTE), everything else SCOPED, 0 OTHER; source: 0
 *            UNKNOWN / SPLICE / PREMISE / OTHER, every non-SQL `count(` is the
 *            CLI flags helper; the five dated guard comments that document C10's
 *            fix are still in place; the loose-direction scan finds exactly its
 *            two known hits (a JS statement counter, an org-scoped audit tally)
 *            and classifies both; and `sql-hygiene`'s actual scope (packages +
 *            apps) is recorded against the test comment that cites it as keeping
 *            the splice rule true "repo-wide" — a dated citation gap, safe
 *            direction, both test splices being local literal lists
 *   seed   — two tenants, one over-cap denial each (the suite's own path: a
 *            denial writes the request row, the decision and its audit events):
 *            scoped A=1, scoped B=1, owner-unscoped=2, each tenant ≥2 events
 *   growth — history grows for B only: scoped A unchanged (Δ0), scoped B +1,
 *            unscoped +1 — and the audit-event twin: scoped A Δ0, unscoped ≥+1
 *   C10    — a third tenant that did nothing: scoped=0 while unscoped≥3, i.e. an
 *            unscoped `toBeGreaterThan(0)` passes for a tenant with no history of
 *            its own; the scoped count correctly refuses to
 *   helpers — the suite's verbatim `requestCount` (api.test.ts) and five-table
 *            `counts()` (reconciliation.test.ts) texts read tenant A on both
 *            sides of B's growth: every value Δ0 while the unscoped read on the
 *            same table moved +1
 *   rls    — the same unscoped statement on audit_events through `ari_app`: with
 *            A's scope set it returns exactly A's owner-scoped count (B's rows
 *            invisible), with no scope it returns 0 — history cannot satisfy it
 *            through row security either
 *
 * Run from ~/Ari:  node --import tsx scripts/e09-unscoped-counts.mts
 */

import { authorize, type PipelineDeps } from '@ari/api';
import { ApprovalKey } from '@ari/approvals';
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
import { activateVersion, createPolicy } from '@ari/policies';
import { behaviouralProvider } from '@ari/risk-engine';
import { CandidateTransaction, newId, type PolicyDocument } from '@ari/schemas';
import { TicketKey } from '@ari/signing';
import { readdirSync, readFileSync, type Dirent } from 'node:fs';
import { fileURLToPath } from 'node:url';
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
const PEPPER = 'e09-pepper-0123456789abcdef0123456789abcdef';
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

function policyDocument(walletId: string, description: string): PolicyDocument {
  return {
    meta: { name: 'e09', description },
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
}

async function world(tag: string): Promise<World> {
  const orgId = await createOrganization(appPool, { name: `E09-${tag}`, bootstrapActor: 'system' });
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
    const policy = await createPolicy(tx, { name: `e09-${tag}`, document: policyDocument(walletId, tag), actor: owner });
    await activateVersion(tx, { policyId: policy.policyId, versionId: policy.versionId, actor: owner });
    await grantWalletToAgent(tx, { agentId, walletId, policyVersionId: policy.versionId, actor: owner });
    const issued = await issueCredential(tx, {
      agentId,
      scopes: ['transaction:request'] as Scope[],
      ttlMs: 3_600_000n,
      masterPepper: PEPPER,
      actor: owner,
    });
    return { orgId, owner, agentId, walletId, credentialId: issued.credentialId };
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

/** The suite's own over-cap path: a denial writes the row, the decision and the events. */
const deny = (w: World, key: string) => authorize(deps, w.orgId, request(w, usd(6_000n), key));

// ------------------------------------------------------------------- census ---

const ROOT = fileURLToPath(new URL('..', import.meta.url));

function walk(dir: string, out: string[] = []): string[] {
  let entries: Dirent[];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git') continue;
    const full = `${dir}/${entry.name}`;
    if (entry.isDirectory()) walk(full, out);
    else if (entry.name.endsWith('.ts')) out.push(full);
  }
  return out;
}

type SiteClass = 'SCOPED' | 'SPLICE' | 'PREMISE' | 'UNKNOWN';
type SiteKind = 'COMMENT' | 'NON_SQL' | 'SQL' | 'OTHER';
interface Site {
  readonly file: string;
  readonly line: number;
  readonly kind: SiteKind;
  readonly sql: string;
  readonly cls?: SiteClass;
}

/** The scope markers that make a count about one tenant's rows, not everyone's. */
const SCOPE =
  /\b(org_id|agent_id|wallet_id|approval_request_id|idempotency_key|user_id|resource_id|decision_id|request_id|dimension|regclass|hashtext)\b/;

/**
 * The statement a `count(` sits in: the nearest enclosing literal, tried from the
 * inside out, accepted only when it opens on SELECT/WITH — which is what separates
 * a real query from a comment that quotes one or a string that happens to sit
 * between the match and an older literal.
 */
function extractSql(text: string, at: number): string | null {
  const lastBacktick = text.lastIndexOf('`', at - 1);
  const lastQuote = text.lastIndexOf("'", at - 1);
  const candidates: Array<{ start: number; close: string }> = [];
  if (lastBacktick >= 0) candidates.push({ start: lastBacktick, close: '`' });
  if (lastQuote >= 0) candidates.push({ start: lastQuote, close: "'" });
  candidates.sort((a, b) => b.start - a.start);
  for (const candidate of candidates) {
    const end = text.indexOf(candidate.close, at);
    if (end === -1) continue;
    const content = text.slice(candidate.start + 1, end);
    if (/^(SELECT|WITH)\b/i.test(content.trim())) return content;
  }
  return null;
}

function classify(sql: string): SiteClass {
  // The row-security test shapes: a table name spliced in, where the unscoped read
  // *is* the assertion (and the paired scoped reads keep it from passing vacuously).
  if (/FROM ari\.\s*$/i.test(sql.trim()) || /ari\.\$\{table\}/.test(sql)) return 'SPLICE';
  // A count over generated ids, not over tenant rows.
  if (/generate_series/.test(sql)) return 'PREMISE';
  if (SCOPE.test(sql)) return 'SCOPED';
  return 'UNKNOWN';
}

function scan(files: readonly string[]): Site[] {
  const sites: Site[] = [];
  const countRe = /(?<![A-Za-z0-9_$])count\s*\(/gi;
  for (const file of files) {
    const text = readFileSync(file, 'utf8');
    const lines = text.split('\n');
    countRe.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = countRe.exec(text)) !== null) {
      const at = match.index;
      const lineNo = text.slice(0, at).split('\n').length;
      const line = lines[lineNo - 1] ?? '';
      const trimmed = line.trim();
      if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*')) {
        sites.push({ file, line: lineNo, kind: 'COMMENT', sql: line.trim() });
        continue;
      }
      const after = text.slice(at + match[0].length, at + match[0].length + 12);
      if (/^\s*flags\b/.test(after)) {
        sites.push({ file, line: lineNo, kind: 'NON_SQL', sql: line.trim() });
        continue;
      }
      const sql = extractSql(text, at);
      if (sql === null) {
        sites.push({ file, line: lineNo, kind: 'OTHER', sql: line.trim() });
        continue;
      }
      sites.push({ file, line: lineNo, kind: 'SQL', sql, cls: classify(sql) });
    }
  }
  return sites;
}

const short = (site: Site): string => `${site.file.split('/').pop()}:${site.line}`;

interface Census {
  SQL: number;
  SCOPED: number;
  SPLICE: number;
  PREMISE: number;
  UNKNOWN: number;
  COMMENT: number;
  NON_SQL: number;
  OTHER: number;
}

function tally(sites: readonly Site[]): Census {
  const counts: Census = { SQL: 0, SCOPED: 0, SPLICE: 0, PREMISE: 0, UNKNOWN: 0, COMMENT: 0, NON_SQL: 0, OTHER: 0 };
  for (const site of sites) {
    counts[site.kind] += 1;
    if (site.kind === 'SQL' && site.cls !== undefined) counts[site.cls] += 1;
  }
  return counts;
}

// ------------------------------------------------------------ count queries ---

const REQUESTS_SCOPED = `SELECT count(*)::int AS count FROM ari.transaction_requests WHERE org_id = $1`;
const REQUESTS_UNSCOPED = `SELECT count(*)::int AS count FROM ari.transaction_requests`;
const AUDIT_SCOPED = `SELECT count(*)::int AS count FROM ari.audit_events WHERE org_id = $1`;
const AUDIT_UNSCOPED = `SELECT count(*)::int AS count FROM ari.audit_events`;

async function count1(sql: string, orgId?: string): Promise<number> {
  const got = await pool.query<{ count: number }>(sql, orgId === undefined ? [] : [orgId]);
  return got.rows[0]?.count ?? -1;
}

const requestsScoped = (orgId: string): Promise<number> => count1(REQUESTS_SCOPED, orgId);
const requestsUnscoped = (): Promise<number> => count1(REQUESTS_UNSCOPED);
const auditScoped = (orgId: string): Promise<number> => count1(AUDIT_SCOPED, orgId);
const auditUnscoped = (): Promise<number> => count1(AUDIT_UNSCOPED);

const main = async (): Promise<void> => {
  const read = (p: string): string => readFileSync(`${ROOT}/${p}`, 'utf8');

  // --------------------------------------------------------------- CENSUS ----
  const all = [...walk(`${ROOT}/tests`), ...walk(`${ROOT}/packages`), ...walk(`${ROOT}/apps`)];
  const testFiles = all.filter((f) => f.includes('/tests/'));
  const sourceFiles = all.filter((f) => !f.includes('/tests/'));

  const testSites = scan(testFiles);
  const testT = tally(testSites);
  const testNonScoped = testSites.filter((s) => s.kind === 'SQL' && s.cls !== 'SCOPED');
  record(
    'census: every count in tests/ classifies — no unscoped count of tenant data without a guard',
    'UNKNOWN=0, SPLICE=2 (the two row-security test-under-test reads), PREMISE=1 (the hash-collision CTE), OTHER=0, SCOPED≥20',
    `SQL=${testT.SQL}, scoped=${testT.SCOPED}, splice=${testT.SPLICE} [${testNonScoped.filter((s) => s.cls === 'SPLICE').map(short).join(', ')}], premise=${testT.PREMISE} [${testNonScoped.filter((s) => s.cls === 'PREMISE').map(short).join(', ')}], unknown=${testT.UNKNOWN} [${testNonScoped.filter((s) => s.cls === 'UNKNOWN').map(short).join(', ')}], other=${testT.OTHER}, comment-skips=${testT.COMMENT}, non-sql=${testT.NON_SQL}`,
    testT.UNKNOWN === 0 &&
      testT.SPLICE === 2 &&
      testT.PREMISE === 1 &&
      testT.OTHER === 0 &&
      testT.SCOPED >= 20,
  );

  const sourceSites = scan(sourceFiles);
  const sourceT = tally(sourceSites);
  const sourceNonScoped = sourceSites.filter((s) => s.kind === 'SQL' && s.cls !== 'SCOPED');
  const nonSqlFlags = sourceSites.filter((s) => s.kind === 'NON_SQL').every((s) => /flags/.test(s.sql));
  record(
    'census: every count in the shipped source classifies — all scoped, none spliced, none unscoped',
    'UNKNOWN=0, SPLICE=0, PREMISE=0, OTHER=0, SCOPED≥20; every non-SQL count( is the CLI flags helper',
    `SQL=${sourceT.SQL}, scoped=${sourceT.SCOPED}, splice=${sourceT.SPLICE}, premise=${sourceT.PREMISE}, unknown=${sourceT.UNKNOWN} [${sourceNonScoped.map(short).join(', ')}], other=${sourceT.OTHER}, comment-skips=${sourceT.COMMENT}, non-sql=${sourceT.NON_SQL} (all flags-shaped=${nonSqlFlags})`,
    sourceT.UNKNOWN === 0 &&
      sourceT.SPLICE === 0 &&
      sourceT.PREMISE === 0 &&
      sourceT.OTHER === 0 &&
      sourceT.SCOPED >= 20 &&
      nonSqlFlags,
  );

  const apiSrc = read('tests/security/api.test.ts');
  const pipeSrc = read('tests/security/pipeline.test.ts');
  const resSrc = read('tests/security/reservations.test.ts');
  const auditSrc = read('tests/security/audit.test.ts');
  const guards: Array<[string, boolean]> = [
    ['api.test.ts: "Scoped on purpose"', apiSrc.includes('Scoped on purpose')],
    ['pipeline.test.ts: "assertion about other people\'s traffic" (line-wrapped in the file)', pipeSrc.includes("assertion about other people's traffic")],
    ['api.test.ts: "counts every earlier run"', apiSrc.includes('counts every earlier run')],
    ['reservations.test.ts: "an unscoped read would return zero rows"', resSrc.includes('an unscoped read would return zero rows')],
    ['audit.test.ts: "or count nothing"', auditSrc.includes('or count nothing')],
  ];
  record(
    'census: the five dated guard comments that document C10’s fix are still in place',
    'all five present (content match, not line numbers)',
    guards.map(([name, ok]) => `${ok ? 'present' : 'MISSING'} ${name}`).join('; '),
    guards.every(([, ok]) => ok),
  );

  // Loose-direction assertions within twelve lines after a count site: "more than
  // zero" is the shape that passes on history even inside one tenant.
  const looseRe = /toBeGreaterThan\w*|toBeLessThan\w*/;
  const fileLines = new Map<string, string[]>();
  const hits = new Map<string, { text: string; site: Site }>();
  let unclassified = 0;
  for (const site of testSites) {
    if (site.kind !== 'SQL') continue;
    if (!fileLines.has(site.file)) fileLines.set(site.file, readFileSync(site.file, 'utf8').split('\n'));
    const lines = fileLines.get(site.file)!;
    for (let j = site.line - 1; j < site.line + 12 && j < lines.length; j++) {
      const text = lines[j] ?? '';
      if (!looseRe.test(text)) continue;
      const key = `${site.file}:${j + 1}`;
      if (hits.has(key)) continue;
      const classified = text.includes('statements')
        ? 'COUNTER (a JS statement counter, not a row count)'
        : site.cls === 'SCOPED'
          ? 'SCOPED-ASSERTION (the count under it is tenant-scoped)'
          : 'UNCLASSIFIED';
      if (classified === 'UNCLASSIFIED') unclassified += 1;
      hits.set(key, { text: text.trim(), site });
    }
  }
  record(
    'census: loose-direction assertions near count sites are all classified',
    'exactly 2 hits — a JS statement counter and an org-scoped audit tally; UNCLASSIFIED=0',
    `${hits.size} hit(s): ${[...hits.entries()].map(([k, v]) => `${k.split('/').pop()} → ${v.text.includes('statements') ? 'COUNTER' : 'SCOPED-ASSERTION'}`).join(' | ') || 'none'}; unclassified=${unclassified}`,
    hits.size === 2 && unclassified === 0,
  );

  const hygiene = read('tests/unit/sql-hygiene.test.ts');
  const targetsOnly = hygiene.includes(`const TARGETS = [...sourcesUnder('packages'), ...sourcesUnder('apps')]`);
  const noTests = !hygiene.includes(`sourcesUnder('tests')`);
  const repoWideClaim = apiSrc.includes('keeps that true repo-wide');
  record(
    'census: the guard cited by the splice site’s own comment does not scan tests/ (dated observation)',
    'sql-hygiene TARGETS = packages+apps only (no tests), while api.test.ts says it keeps the rule true "repo-wide" — citation gap, safe direction: both test splices are local literal lists guarded by their comments',
    `targets=packages+apps only=${targetsOnly && noTests}, repo-wide claim present=${repoWideClaim}`,
    targetsOnly && noTests && repoWideClaim,
  );

  // ------------------------------------------------------------ BEHAVIOURAL ---
  const a = await world('A');
  const b = await world('B');

  const denyA = await deny(a, 'e09-a-1');
  const denyB = await deny(b, 'e09-b-1');
  const reqA = await requestsScoped(a.orgId);
  const reqB = await requestsScoped(b.orgId);
  const reqU = await requestsUnscoped();
  const audA = await auditScoped(a.orgId);
  const audB = await auditScoped(b.orgId);
  const audU = await auditUnscoped();
  record(
    'seed control: two tenants, one over-cap denial each — the suite’s own path leaves row, decision and events',
    'A: DENIED, scoped A=1; B: DENIED, scoped B=1 (exact); owner-unscoped ≥2 and > the two tenants’ own rows — earlier runs’ history is present, the database is never truncated; each tenant ≥2 audit events',
    `A=${denyA.status}, B=${denyB.status}; scopedA=${reqA}, scopedB=${reqB}, unscoped=${reqU} (history=${reqU - reqA - reqB}); events A=${audA}, B=${audB}, unscoped=${audU}`,
    denyA.status === 'DENIED' && denyB.status === 'DENIED' && reqA === 1 && reqB === 1 && reqU >= 2 && reqU > reqA + reqB && audA >= 2 && audB >= 2,
  );

  // The suite's own helper texts, extracted from the files rather than copied.
  const REQUEST_COUNT_SQL = 'SELECT count(*)::int AS count FROM ari.transaction_requests WHERE org_id = $1';
  const recSrc = read('tests/security/reconciliation.test.ts');
  const recStart = recSrc.indexOf("SELECT 'transaction_requests' AS table_name");
  const recEnd = recStart === -1 ? -1 : recSrc.indexOf('`', recStart);
  const COUNTS_SQL = recStart === -1 || recEnd === -1 ? '' : recSrc.slice(recStart, recEnd);
  const rcBefore = await count1(REQUEST_COUNT_SQL, a.orgId);
  const countsBefore = await pool.query<{ table_name: string; n: string }>(COUNTS_SQL, [a.orgId]);
  const beforeMap = new Map(countsBefore.rows.map((r) => [r.table_name, Number(r.n)]));

  // History grows for B only, between the reads.
  const denyB2 = await deny(b, 'e09-b-2');
  const reqA2 = await requestsScoped(a.orgId);
  const reqB2 = await requestsScoped(b.orgId);
  const reqU2 = await requestsUnscoped();
  record(
    'DISCRIMINATING — history appears between two reads: the scoped count does not move, the unscoped count does',
    'B’s second denial: scoped A Δ0 (=1), scoped B +1 (=2), owner-unscoped Δ exactly +1 off its history base (never truncated)',
    `denyB2=${denyB2.status}; scopedA ${reqA}→${reqA2} (Δ${reqA2 - reqA}), scopedB ${reqB}→${reqB2} (Δ${reqB2 - reqB}), unscoped ${reqU}→${reqU2} (Δ${reqU2 - reqU})`,
    denyB2.status === 'DENIED' && reqA2 === 1 && reqB2 === 2 && reqU2 === reqU + 1,
  );

  const audA2 = await auditScoped(a.orgId);
  const audU2 = await auditUnscoped();
  record(
    'the same differential on the audit trail — the table every count-shaped test in the suite also reads',
    'scoped A Δ0; owner-unscoped ≥ +1 (B’s second denial wrote its events)',
    `scopedA ${audA}→${audA2} (Δ${audA2 - audA}), unscoped ${audU}→${audU2} (Δ${audU2 - audU})`,
    audA2 === audA && audU2 >= audU + 1,
  );

  const orgC = await createOrganization(appPool, { name: 'E09-C', bootstrapActor: 'system' });
  const reqC = await requestsScoped(orgC);
  record(
    'DISCRIMINATING — C10’s failure mode, reproduced: a tenant that did nothing reads >0 unscoped and 0 scoped',
    'for a fresh tenant C with no rows: scoped=0 while owner-unscoped≥3 — an unscoped `toBeGreaterThan(0)` would pass on the other two tenants’ work; the scoped count correctly refuses to',
    `scopedC=${reqC}, unscoped=${reqU2}`,
    reqC === 0 && reqU2 >= 3,
  );

  const rcAfter = await count1(REQUEST_COUNT_SQL, a.orgId);
  const countsAfter = await pool.query<{ table_name: string; n: string }>(COUNTS_SQL, [a.orgId]);
  const afterMap = new Map(countsAfter.rows.map((r) => [r.table_name, Number(r.n)]));
  const keys = [...new Set([...beforeMap.keys(), ...afterMap.keys()])];
  const deltas = keys.map((k) => `${k}:${(beforeMap.get(k) ?? -1)}→${afterMap.get(k) ?? -1}`);
  const allStable = keys.every((k) => beforeMap.get(k) === afterMap.get(k));
  record(
    'the suite’s verbatim helper queries, read on both sides of the growth',
    'api.test.ts’s requestCount text: A=1 before and after (Δ0); reconciliation’s five-table counts(): every table Δ0; the unscoped read on the same table moved +1 in the same window',
    `extraction: api text found=${apiSrc.includes(REQUEST_COUNT_SQL)}, reconciliation text found=${COUNTS_SQL.length > 0 && COUNTS_SQL.includes('count(*)')}; requestCount ${rcBefore}→${rcAfter}; counts ${deltas.join(', ')}; unscoped ${reqU}→${reqU2}`,
    apiSrc.includes(REQUEST_COUNT_SQL) &&
      COUNTS_SQL.length > 0 &&
      rcBefore === 1 &&
      rcAfter === 1 &&
      allStable &&
      reqU2 === reqU + 1,
  );

  // Row security, the backstop for the unscoped shape: same statement, the role the
  // API itself runs as, with and without a tenant scope.
  const rls = await connect(1, 'ari_app');
  let rlsScoped = -1;
  try {
    await rls.query(`SELECT set_config('ari.org_id', $1, false)`, [a.orgId]);
    rlsScoped = await count1On(rls, AUDIT_UNSCOPED);
  } finally {
    await rls.end().catch(() => undefined);
  }
  const rlsNone = await connect(1, 'ari_app');
  let rlsZero = -1;
  try {
    rlsZero = await count1On(rlsNone, AUDIT_UNSCOPED);
  } finally {
    await rlsNone.end().catch(() => undefined);
  }
  const audA3 = await auditScoped(a.orgId);
  const audU3 = await auditUnscoped();
  record(
    'row security backstop: the unscoped statement through the API’s own role',
    'with A’s scope: exactly A’s owner-scoped count (B invisible, < owner-unscoped); with no scope: 0 — history cannot satisfy it through RLS either',
    `with scope=${rlsScoped} (owner-scoped A=${audA3}, owner-unscoped=${audU3}), no scope=${rlsZero}`,
    rlsScoped === audA3 && rlsScoped < audU3 && rlsZero === 0,
  );
};

async function count1On(client: Pool, sql: string): Promise<number> {
  const got = await client.query<{ count: number }>(sql);
  return got.rows[0]?.count ?? -1;
}

try {
  await main();
} finally {
  await appPool.end().catch(() => undefined);
  await pool.end().catch(() => undefined);
}

console.log(`\nE-09 — unscoped row counts no longer hide behind history (${rows.length} expectations)\n`);
for (const row of rows) {
  console.log(`${row.ok ? 'PASS' : 'FAIL'}  ${row.presentation}\n        expected: ${row.expected}\n        actual:   ${row.actual}`);
}
const failed = rows.filter((row) => !row.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} expectations met${failed.length ? `, ${failed.length} FAILED` : ''}\n`);
process.exitCode = failed.length === 0 ? 0 : 1;
