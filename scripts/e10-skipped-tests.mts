/**
 * E-10 — the 12 skipped tests: what they skip, and whether anything is silently unproven.
 *
 * The question under test (evidence-map open question 5): *which* of the 12 tests skipped in
 * the 2026-11-01 run are skipped **always** rather than for a missing dependency, and does
 * any of them carry a security assertion?
 *
 * The historical fact, located in the original session record rather than recalled: on
 * 2026-11-01 the branch's combined security run reported `14 failed | 245 passed | 12
 * skipped (271)`, and the per-file runs in the same session show the 12 were **the whole of
 * `tests/security/reconciliation.test.ts`** (`Test Files 1 failed (1)` / `Tests 12 skipped
 * (12)`), caused by the file's `beforeAll` booting the API without the five chain keys
 * `migrations/017` made mandatory — `readConfig` refuses to start, the hook throws, and
 * vitest reports a hook failure as *skipped tests in a failed file*.
 *
 * So this run answers the question with four kinds of evidence:
 *
 *   1. **Census** — authored skip constructs (`.skip`, `.todo`, `.skipIf`, `.runIf`,
 *      `xit`/`xdescribe`/`fit`/`fdescribe`, `vi.skip`, `.only`, skip flags in the test
 *      scripts or vitest config) across every test file: expect **0**. Also the implicit
 *      shapes — conditional guards that could silently not assert — each classified
 *      FAIL-LOUD or SILENT, and a scan for early `return;` in test bodies: every site must
 *      have asserted before it returns (2 known sites, both post-assertion branch exits).
 *   2. **Documentary** — the 12 are named from the 2026-11-01 session file and the original
 *      session transcript (substring checks against both files on disk).
 *   3. **Behavioural controls** — (a) the same file today: `12 passed`, 0 skipped, rc=0 —
 *      so none of the 12 is skipped *always*; (b) the historical cause reproduced exactly:
 *      a copy of the file with `EVM_ALLOWED_CHAIN_IDS` removed — `readConfig` refuses,
 *      `beforeAll` throws, and vitest prints the same signature the transcript holds
 *      (`Tests 12 skipped (12)` in a failed file); (c) a dead `DATABASE_URL` — the one
 *      quiet warn path (`global-setup`'s "migrations skipped") still ends in a red run
 *      naming `Postgres is not usable`; (d) port 8561 occupied — `simulation.test.ts`
 *      refuses rather than testing against a node it did not start.
 *   4. **Assertion inventory** — the file's 12 `it(` titles extracted verbatim from source
 *      and classified: the question's second half is whether any carries a security
 *      assertion. (All 12 live in `tests/security/`; the count of titles asserting a
 *      tenant boundary, a refusal, or an integrity property is measured against a
 *      pre-registered keyword set.)
 *
 * Cases (expectations written down before running):
 *
 *   census      — 0 authored skip constructs of any of the eight shapes; 0 `.only`; the
 *                 test scripts contain no skip flags; vitest.config.ts configures no skip;
 *                 0 early `return;` in any test file
 *   shapes      — the three conditional guards all FAIL-LOUD: `connect()` throws "Postgres
 *                 is not usable" (its comment says a skipped gate reads as a passed one),
 *                 `simulation.test.ts` throws "anvil is already listening", and
 *                 `global-setup.ts`'s quiet warn is bounded by (c)
 *   history     — both source files on disk name the 12 and the cause: the session file
 *                 holds `14 failed / 245 passed / 12 skipped` and the fixture diagnosis;
 *                 the transcript holds the per-file pairing (reconciliation + 12 skipped)
 *   titles      — exactly 12 `it(` titles extracted; ≥6 match the security-keyword set
 *   control     — reconciliation.test.ts as it stands: rc=0, `12 passed`, summary line
 *                 contains no `skipped`
 *   inversion   — copy minus one chain key: rc≠0, `Tests 12 skipped (12)`, output names
 *                 the unconfigured chain binding — the 2026-11-01 signature reproduced
 *                 from the 2026-11-01 cause; the copy is deleted in a `finally`
 *   dead-db     — rc≠0 and `Postgres is not usable`: the quiet warn path cannot produce
 *                 a green run
 *   port        — rc≠0 and `anvil is already listening`: the foreign-node refusal fires
 *
 * Run from ~/Ari:  node --import tsx scripts/e10-skipped-tests.mts
 */

import { spawn } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, unlinkSync, writeFileSync, type Dirent } from 'node:fs';
import { homedir } from 'node:os';
import { createServer } from 'node:net';
import { fileURLToPath } from 'node:url';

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

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const read = (p: string): string => readFileSync(`${ROOT}/${p}`, 'utf8');

interface Capture {
  readonly rc: number;
  readonly out: string;
}

/** Run a command, keep going on a non-zero exit — a red run is data here, not an error. */
function capture(cmd: string, args: readonly string[], env: Record<string, string> = {}): Promise<Capture> {
  return new Promise((resolve) => {
    const child = spawn(cmd, [...args], {
      cwd: ROOT,
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    child.stdout.on('data', (chunk: Buffer) => { out += chunk.toString(); });
    child.stderr.on('data', (chunk: Buffer) => { out += chunk.toString(); });
    child.on('close', (code) => resolve({ rc: code ?? -1, out }));
    child.on('error', (error) => resolve({ rc: -1, out: `${out}\nspawn error: ${(error as Error).message}` }));
  });
}

/** The Tests summary line of a vitest run, e.g. `      Tests  12 passed (12)`. */
function summary(out: string): string {
  return out.split('\n').find((line) => /^\s*Tests\s/.test(line))?.trim() ?? '<no Tests summary>';
}

// -------------------------------------------------------------------- census ---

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

/** Every directory named `test` under a workspace package — the other half of the suite. */
function packageTestDirs(): string[] {
  const out: string[] = [];
  for (const base of ['packages', 'apps']) {
    for (const entry of readdirSync(`${ROOT}/${base}`, { withFileTypes: true })) {
      if (entry.isDirectory() && existsSync(`${ROOT}/${base}/${entry.name}/test`)) {
        out.push(`${ROOT}/${base}/${entry.name}/test`);
      }
    }
  }
  return out;
}

const main = async (): Promise<void> => {
  // --------------------------------------------------------------- CENSUS ----
  const files = [...walk(`${ROOT}/tests`), ...packageTestDirs().flatMap((dir) => walk(dir))];
  const authored: Array<[string, RegExp]> = [
    ['it/describe/test .skip/.todo/.skipIf/.runIf', /\.(skip|todo|skipIf|runIf)\s*\(/],
    ['xit/xdescribe/fit/fdescribe (focused or disabled)', /\b(xit|xdescribe|fit|fdescribe)\s*\(/],
    ['vi.skip / each.skip', /vi\.skip|\.each\.\s*skip\s*\(/],
    ['.only (a focused test shrinks the run)', /\.only\s*\(/],
  ];
  const hits: string[] = [];
  for (const file of files) {
    const text = readFileSync(file, 'utf8');
    for (const [name, pattern] of authored) {
      const re = new RegExp(pattern.source, 'g');
      let match: RegExpExecArray | null;
      while ((match = re.exec(text)) !== null) {
        const line = text.slice(0, match.index).split('\n').length;
        hits.push(`${file.split('/').slice(-2).join('/')}:${line} ${name}`);
      }
    }
  }
  record(
    'census: no authored skip, focus or disable construct exists anywhere in the suite',
    '0 hits across tests/ and every package/app test/ directory (8 patterns: skip, todo, skipIf, runIf, xit, xdescribe, fit, fdescribe, vi.skip, each.skip, only)',
    hits.length === 0 ? `0 hits in ${files.length} files` : `${hits.length} hit(s): ${hits.join('; ')}`,
    hits.length === 0,
  );

  const pkg = JSON.parse(read('package.json')) as { scripts: Record<string, string> };
  const scriptFlags = Object.entries(pkg.scripts)
    .filter(([, value]) => /--skip|--todo|--allowOnly|\.skip\b/.test(value))
    .map(([name]) => name);
  const config = read('vitest.config.ts');
  const configSkip = /\bskip\b|allowOnly/.test(config);
  // An early return is only a silent skip if it leaves the test asserting nothing:
  // classify each site by whether an assertion or an explicit throw sits above it in
  // the same branch (20-line window).
  const earlySites: Array<{ file: string; line: number; asserted: boolean }> = [];
  for (const file of files) {
    const lines = readFileSync(file, 'utf8').split('\n');
    lines.forEach((text, index) => {
      if (!/^\s*return;\s*$/.test(text)) return;
      const window = lines.slice(Math.max(0, index - 20), index).join('\n');
      earlySites.push({ file: file.split('/').pop() ?? file, line: index + 1, asserted: /expect\(|throw new Error/.test(window) });
    });
  }
  const silent = earlySites.filter((site) => !site.asserted);
  record(
    'census: nothing in the runner configuration or a test body can quietly shrink the run',
    'no skip flag in any package.json test script; vitest.config.ts configures no skip/allowOnly; 0 early `return;` that reaches it without asserting (the 2 known sites are post-assertion branch exits)',
    `script flags: ${scriptFlags.length === 0 ? 'none' : scriptFlags.join(', ')}; config skip/allowOnly=${configSkip}; early returns=${earlySites.length}${earlySites.length ? ` [${earlySites.map((s) => `${s.file}:${s.line} asserted=${s.asserted}`).join(', ')}]` : ''}; unasserted (silent skips)=${silent.length}`,
    scriptFlags.length === 0 && !configSkip && silent.length === 0,
  );

  // -------------------------------------------------- IMPLICIT SKIP SHAPES ---
  const dbSrc = read('tests/security/database.ts');
  const shapeDb = dbSrc.includes('It does not skip when the database is absent')
    && /throw new Error\(\s*\n?\s*`Postgres is not usable/.test(dbSrc);
  const simSrc = read('tests/security/simulation.test.ts');
  const shapeSim = simSrc.includes('anvil is already listening')
    && simSrc.includes('will not run against a node it did not');
  const gsSrc = read('tests/security/global-setup.ts');
  const shapeGs = gsSrc.includes('security migrations skipped')
    && gsSrc.includes('A missing database is not an error here');
  record(
    'the three conditional guards in the suite are all fail-loud by construction (the quiet warn path is bounded by the dead-db control below)',
    'connect() throws "Postgres is not usable"; simulation.test.ts throws "anvil is already listening"; global-setup warns only when nothing answers, and every security test then fails on connect',
    `connect throws=${shapeDb}; simulation refuses=${shapeSim}; global-setup quiet-warn present=${shapeGs} (bounded by dead-db row)`,
    shapeDb && shapeSim && shapeGs,
  );

  // ---------------------------------------------------------------- HISTORY ---
  const sessionPath = `${homedir()}/ari.SESSION.2026-11-01.md`;
  const session = existsSync(sessionPath) ? readFileSync(sessionPath, 'utf8') : '';
  const transcriptPath = `${homedir()}/.qoder/projects/-home-zeroxcyril/fda39e5b-3f21-4c39-b64e-8bc701d90930.jsonl`;
  const transcript = existsSync(transcriptPath) ? readFileSync(transcriptPath, 'utf8') : '';
  // In the raw transcript the tool result's newlines are JSON-escaped: literal backslash-n.
  const pairing = '=== FILE: tests/security/reconciliation.test.ts ===\\nRC=1\\n Test Files  1 failed (1)\\n      Tests  12 skipped (12)';
  const sessionTotal = session.includes('14 failed / 245 passed / 12 skipped');
  const sessionCause = session.includes('booted the API without the five chain keys');
  const transcriptPairing = transcript.includes(pairing);
  record(
    'history: the 12 skipped are named from the 2026-11-01 record — the whole of reconciliation.test.ts, for a missing dependency',
    'session file holds the run total (14 failed / 245 passed / 12 skipped) and the cause (fixture booted the API without the five chain keys 017 made mandatory); the original transcript holds the per-file pairing (reconciliation → 12 skipped in a failed file)',
    `session total=${sessionTotal}, session cause=${sessionCause}, transcript pairing=${transcriptPairing} (${existsSync(transcriptPath) ? 'file present' : 'TRANSCRIPT MISSING'}); the 12 = tests/security/reconciliation.test.ts's entire file`,
    sessionTotal && sessionCause && transcriptPairing,
  );

  // ----------------------------------------------------------------- TITLES ---
  const recSrc = read('tests/security/reconciliation.test.ts');
  const titles = [...recSrc.matchAll(/^\s*it\(\s*'([^']+)'/gm)].map((match) => match[1] ?? '');
  const securityShape = /other tenant|refus|chain intact|without writing|except the one event|operator act/i;
  const securityTitles = titles.filter((title) => securityShape.test(title));
  record(
    'the 12 tests: every title extracted from source, and how many carry a security assertion',
    'exactly 12 titles; ≥6 assert a tenant boundary, a refusal or an integrity property (pre-registered keyword set)',
    `${titles.length} titles; ${securityTitles.length} security-shaped: ${securityTitles.map((t) => `"${t}"`).join('; ')} | other ${titles.length - securityTitles.length}: ${titles.filter((t) => !securityShape.test(t)).map((t) => `"${t}"`).join('; ')}`,
    titles.length === 12 && securityTitles.length >= 6,
  );

  // --------------------------------------------------------------- CONTROLS ---
  const vitest = `${ROOT}/node_modules/.bin/vitest`;
  if (!existsSync(vitest)) throw new Error(`vitest binary not found at ${vitest}`);

  // (a) The same file today: none of the 12 is skipped always.
  const control = await capture(vitest, ['run', 'tests/security/reconciliation.test.ts']);
  const controlSummary = summary(control.out);
  record(
    'CONTROL — the same file as it stands: none of the 12 is skipped always',
    'rc=0, `12 passed (12)`, and the summary line contains no `skipped`',
    `rc=${control.rc}; ${controlSummary}`,
    control.rc === 0 && /12 passed \(12\)/.test(controlSummary) && !controlSummary.includes('skipped'),
  );

  // (b) The historical cause, reproduced exactly: one chain key removed from a copy.
  const invertedPath = `${ROOT}/tests/security/e10-inverted-reconciliation.test.ts`;
  const invertedKey = /^.*EVM_ALLOWED_CHAIN_IDS: '1',\s*$/m;
  if (!invertedKey.test(recSrc)) throw new Error('could not find the EVM_ALLOWED_CHAIN_IDS line to remove');
  writeFileSync(invertedPath, recSrc.replace(invertedKey, ''));
  let inverted: Capture = { rc: -1, out: '<not run>' };
  try {
    inverted = await capture(vitest, ['run', 'tests/security/e10-inverted-reconciliation.test.ts']);
  } finally {
    unlinkSync(invertedPath);
  }
  const invertedSummary = summary(inverted.out);
  const namesCause = inverted.out.includes('chain binding is unconfigured')
    || inverted.out.includes('EVM_ALLOWED_CHAIN_IDS');
  record(
    'INVERSION — the 2026-11-01 signature, reproduced from the 2026-11-01 cause: a hook failure reports its tests as skipped in a failed file',
    'rc≠0, `12 skipped (12)`, `Test Files 1 failed`, output names the unconfigured chain binding — and the copy is deleted afterwards',
    `rc=${inverted.rc}; ${invertedSummary}; file left behind=${existsSync(invertedPath)}; names cause=${namesCause}`,
    inverted.rc !== 0
      && /12 skipped \(12\)/.test(invertedSummary)
      && namesCause
      && !existsSync(invertedPath),
  );

  // (c) The one quiet warn path: a dead database must still end in a red run.
  const dead = await capture(vitest, ['run', 'tests/security/decisions.test.ts'], {
    DATABASE_URL: 'postgresql://ari:ari@127.0.0.1:9/ari',
  });
  record(
    'the quiet warn path cannot produce a green run — a missing dependency fails loudly with its reason',
    'rc≠0 and the output names `Postgres is not usable` (global-setup may warn; the tests do not pass)',
    `rc=${dead.rc}; ${summary(dead.out)}; names reason=${dead.out.includes('Postgres is not usable')}`,
    dead.rc !== 0 && dead.out.includes('Postgres is not usable'),
  );

  // (d) The foreign-node guard: hold 8561 and the simulation suite refuses.
  const server = createServer(() => undefined);
  await new Promise<void>((resolve) => server.listen(8561, '127.0.0.1', resolve));
  let held: Capture = { rc: -1, out: '<not run>' };
  try {
    held = await capture(vitest, ['run', 'tests/security/simulation.test.ts']);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  record(
    'the foreign-node guard fires: with port 8561 held, the simulation suite refuses rather than asserting against a node it did not start',
    'rc≠0 and the output contains `anvil is already listening` (a skipped run here would be a passed-looking one, so it must be red)',
    `rc=${held.rc}; ${summary(held.out)}; refuses=${held.out.includes('anvil is already listening')}`,
    held.rc !== 0 && held.out.includes('anvil is already listening'),
  );
};

try {
  await main();
} catch (error) {
  record('experiment aborted before completing', 'no abort', `abort: ${(error as Error).message}`, false);
}

console.log(`\nE-10 — the 12 skipped tests: what they skip, and whether anything is silently unproven (${rows.length} expectations)\n`);
for (const row of rows) {
  console.log(`${row.ok ? 'PASS' : 'FAIL'}  ${row.presentation}\n        expected: ${row.expected}\n        actual:   ${row.actual}`);
}
const failed = rows.filter((row) => !row.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} expectations met${failed.length ? `, ${failed.length} FAILED` : ''}\n`);
process.exitCode = failed.length === 0 ? 0 : 1;
