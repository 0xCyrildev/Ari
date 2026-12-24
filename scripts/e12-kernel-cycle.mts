/**
 * E-12 — what the `chain-core ↔ schemas` cycle costs, and whether the kernel lost a rule.
 *
 * The question under test (evidence-map open question 7, A37): *what does the cycle cost:
 * is there a rule the kernel can no longer enforce because the schema package now imports
 * the adapter layer?*
 *
 * Three claims are on the table, each measured rather than argued:
 *
 *   1. **The cycle's shape.** pnpm warns about it at install. But a cycle needs two
 *      edges, and only one of them carries traffic: `schemas → chain-core` is real
 *      (`contracts.ts` imports `ChainFamily` and `ChainTransactionDigest` — runtime zod
 *      values, not types — through the package barrel every consumer loads), while
 *      `chain-core → schemas` is a **declared dependency nothing imports** (added
 *      `7761aea`, 2026-10-27; the only mention of `@ari/schemas` in the package is a
 *      comment). The graph is computed and the cycle enumerated by DFS, then re-computed
 *      with the dead declaration removed: if one deletion ends every cycle, the warning
 *      is about dead weight, not design.
 *   2. **What the kernel's closure now contains.** `docs/ARCHITECTURE.md` §12 states the
 *      rule — `policy-engine` and `transaction-engine` import nothing from
 *      `intent-engine`, `risk-engine`, `simulation`, `ledger`, or `signing` ("that import
 *      graph *is* the statement 'the LLM is not the security boundary'"). The package
 *      closure is computed from `package.json` dependencies and, independently, at
 *      **runtime** by a module-resolution logger: a loader records every specifier that
 *      resolves while `@ari/policy-engine` is imported. Expected: `chain-core` (the
 *      adapter *contract*) is in the closure; the five forbidden packages — and the
 *      adapter *implementations* `chain-evm`/`chain-sui` — are not. And `chain-core`
 *      itself carries no I/O (contract + zod only), so the property the rule protects
 *      (evaluation has no I/O to be surprised by) survives the cycle.
 *   3. **The enforcement the docs claim.** §12 says the rule is *"enforced by lint"*
 *      (the phrase dates to the baseline commit `eca6f3f`, 2026-09-25). This run checks
 *      mechanically whether that enforcement exists: a `lint` script in any workspace
 *      `package.json`, an eslint/biome/oxlint dependency or config file anywhere, a CI
 *      workflow, and a test that *asserts* the rule — names `intent-engine` and both
 *      kernel roots it governs (`policy-engine`, `transaction-engine`) — plus the
 *      negative control that the claim is still in today's docs. The expected
 *      finding is that the rule is **enforced by nothing**: it holds because nobody has
 *      violated it, and this script's own closure rows are the check the docs promise.
 *
 *      Surface 5's proxy was refined 2026-12-24, after Phase 4: it originally counted any
 *      test file mentioning `intent-engine`, which no file could do for any other reason.
 *      The intent boundary's own tests then landed and legitimately mention the package
 *      they test, so the literal proxy fired without any test asserting the import rule.
 *      The count now requires the rule's subjects to be named too, and the literal mention
 *      count is printed beside it — the proxy's change is reported, not hidden.
 *
 * Cases (expectations written down before running):
 *
 *   cycle     — both edges declared in `package.json`; `pnpm install --frozen-lockfile
 *               --dry-run` prints the cyclic-workspace warning naming both packages
 *   dead edge — 0 imports of `@ari/schemas` anywhere in chain-core (only a comment
 *               mentions it); declared in `7761aea`
 *   real edge — `contracts.ts:19` is a value import (no `type` keyword) of two runtime
 *               zod schemas; `schemas/src/index.ts` re-exports `contracts.js`, so the
 *               barrel every consumer loads pulls chain-core
 *   closure   — package-level: from each of the two kernel packages, the closure contains
 *               `chain-core` and excludes all five forbidden packages and both adapter
 *               implementations; runtime: the loader log after importing
 *               `@ari/policy-engine` contains `@ari/chain-core`, `@ari/schemas` and
 *               `@ari/transaction-engine`, and contains none of the six excluded names
 *   purity    — chain-core imports no I/O module (fs/net/http/child_process/fetch); its
 *               only external dependency is zod
 *   lint      — the "enforced by lint" claim is in today's docs and its origin commit is
 *               findable; but: no lint script, no linter dependency, no linter config,
 *               no CI workflow, no boundary test — 0 of 5 enforcement surfaces exist
 *   cycles    — DFS over workspace dependencies finds exactly 1 cycle
 *               (schemas → chain-core → schemas); removing the dead declaration leaves 0
 *
 * Run from ~/Ari:  node --import tsx scripts/e12-kernel-cycle.mts
 */

import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync, type Dirent } from 'node:fs';
import { register } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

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

interface Pkg {
  readonly name?: string;
  readonly dependencies?: Record<string, string>;
  readonly devDependencies?: Record<string, string>;
  readonly scripts?: Record<string, string>;
}
const pkg = (p: string): Pkg => JSON.parse(read(p)) as Pkg;

/** Every workspace package.json: name → (path, dependencies). */
function workspace(): Map<string, { path: string; deps: Record<string, string> }> {
  const out = new Map<string, { path: string; deps: Record<string, string> }>();
  for (const base of ['packages', 'apps']) {
    for (const entry of readdirSync(`${ROOT}/${base}`)) {
      const path = `${base}/${entry}/package.json`;
      if (!existsSync(`${ROOT}/${path}`)) continue;
      const parsed = pkg(path);
      if (parsed.name !== undefined) out.set(parsed.name, { path, deps: parsed.dependencies ?? {} });
    }
  }
  return out;
}

/** Workspace-only dependency edges (workspace:*), as an adjacency map. */
function edges(ws: ReturnType<typeof workspace>): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const [name, { deps }] of ws) {
    out.set(name, Object.keys(deps).filter((dep) => dep.startsWith('@ari/') && ws.has(dep)));
  }
  return out;
}

/** Every elementary cycle, by DFS with the path stack (the graph is ~15 nodes). */
function cycles(graph: Map<string, string[]>): string[][] {
  const found: string[][] = [];
  const walk = (node: string, path: string[]): void => {
    for (const next of graph.get(node) ?? []) {
      if (path.includes(next)) {
        found.push([...path.slice(path.indexOf(next)), next]);
      } else {
        walk(next, [...path, next]);
      }
    }
  };
  for (const node of graph.keys()) walk(node, [node]);
  // Each cycle is discovered once per starting node on it; dedupe by sorted members.
  const seen = new Set<string>();
  return found.filter((cycle) => {
    const key = [...new Set(cycle)].sort().join('|');
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Package-level transitive closure over workspace edges. */
function closure(graph: Map<string, string[]>, start: string): Set<string> {
  const seen = new Set<string>();
  const queue = [start];
  while (queue.length > 0) {
    const node = queue.pop() as string;
    for (const next of graph.get(node) ?? []) {
      if (!seen.has(next)) {
        seen.add(next);
        queue.push(next);
      }
    }
  }
  return seen;
}

function capture(cmd: string, args: readonly string[], cwd = ROOT): Promise<{ rc: number; out: string }> {
  return new Promise((resolve) => {
    const child = spawn(cmd, [...args], { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', (chunk: Buffer) => { out += chunk.toString(); });
    child.stderr.on('data', (chunk: Buffer) => { out += chunk.toString(); });
    child.on('close', (code) => resolve({ rc: code ?? -1, out }));
    child.on('error', (error) => resolve({ rc: -1, out: `${out}\nspawn error: ${(error as Error).message}` }));
  });
}

/** Every *.ts under a root, node_modules and dist excluded. */
function walkTs(dir: string, out: string[] = []): string[] {
  let entries: Dirent[];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git') continue;
    const full = `${dir}/${entry.name}`;
    if (entry.isDirectory()) walkTs(full, out);
    else if (entry.name.endsWith('.ts')) out.push(full);
  }
  return out;
}

const FORBIDDEN = ['intent-engine', 'risk-engine', 'simulation', 'ledger', 'signing'];
const IMPLEMENTATIONS = ['chain-evm', 'chain-sui'];

const main = async (): Promise<void> => {
  const ws = workspace();
  const graph = edges(ws);

  // ---------------------------------------------------------------- CYCLE ----
  const coreDeps = ws.get('@ari/chain-core')?.deps ?? {};
  const schemasDeps = ws.get('@ari/schemas')?.deps ?? {};
  const edgeCoreToSchemas = '@ari/schemas' in coreDeps;
  const edgeSchemasToCore = '@ari/chain-core' in schemasDeps;

  const pnpm = await capture('pnpm', ['install', '--frozen-lockfile', '--dry-run']);
  const warns = pnpm.out.includes('cyclic workspace dependencies')
    && pnpm.out.includes('chain-core')
    && pnpm.out.includes('schemas');
  record(
    'cycle: both edges are declared, and pnpm itself warns about them at install',
    'schemas→chain-core and chain-core→schemas both in package.json; `pnpm install --frozen-lockfile --dry-run` prints the cyclic-workspace warning naming both packages',
    `edge schemas→chain-core=${edgeSchemasToCore}; edge chain-core→schemas=${edgeCoreToSchemas}; pnpm warns=${warns} (rc=${pnpm.rc})`,
    edgeCoreToSchemas && edgeSchemasToCore && warns,
  );

  // ----------------------------------------------------------- DEAD EDGE ----
  const coreSrc = ['src/adapter.ts', 'src/expiry.ts', 'src/index.ts'];
  let importSites = 0;
  let commentMentions = 0;
  for (const file of coreSrc) {
    const text = read(`packages/chain-core/${file}`);
    importSites += [...text.matchAll(/from\s+'@ari\/schemas'/g)].length;
    commentMentions += [...text.matchAll(/@ari\/schemas/g)].length;
  }
  const introduced = (await capture('git', ['log', '--format=%h', '-S"@ari/schemas"', '--', 'packages/chain-core/package.json']))
    .out.trim().split('\n').filter((line) => /^[0-9a-f]{7,}$/.test(line));
  record(
    'the cycle\'s other edge carries no traffic: chain-core declares @ari/schemas and imports nothing from it',
    '0 import sites across chain-core\'s source (a comment mention is not an import); the declaration exists and its introducing commit is findable',
    `imports=${importSites}, comment mentions=${commentMentions}, declared=${edgeCoreToSchemas}, touched by ${introduced.length} commit(s): ${introduced.join(', ') || '<none>'}`,
    importSites === 0 && edgeCoreToSchemas && introduced.length >= 1,
  );

  // ----------------------------------------------------------- REAL EDGE ----
  const contracts = read('packages/schemas/src/contracts.ts');
  const importLine = contracts.split('\n').find((line) => line.includes("from '@ari/chain-core'")) ?? '';
  const isTypeOnly = /\bimport\s+type\b/.test(importLine) || /\btype\s+\{[^}]*\}\s+from/.test(importLine);
  const barrelPullsContracts = read('packages/schemas/src/index.ts').includes("export * from './contracts.js'");
  const coreAdapter = read('packages/chain-core/src/adapter.ts');
  const runtimeValues = /export const ChainFamily = z\.enum/.test(coreAdapter)
    && /export const ChainTransactionDigest = z[\s\S]*?\.brand\('ChainTransactionDigest'\)/.test(coreAdapter);
  record(
    'the live edge is a runtime import through the barrel every consumer loads — not a type that erases',
    'contracts.ts imports both symbols without `type`; both are exported runtime zod schemas in chain-core; schemas/index.ts re-exports contracts.js',
    `import line: "${importLine.trim()}"; type-only=${isTypeOnly}; barrel re-exports contracts=${barrelPullsContracts}; runtime zod values=${runtimeValues}`,
    !isTypeOnly && barrelPullsContracts && runtimeValues,
  );

  // ------------------------------------------------------ PACKAGE CLOSURE ----
  const kernelStarts = ['@ari/policy-engine', '@ari/transaction-engine'];
  const closures = kernelStarts.map((start) => ({ start, set: closure(graph, start) }));
  const inAll = closures.every(({ set }) => set.has('@ari/chain-core'));
  const forbiddenIn = closures.flatMap(({ start, set }) =>
    FORBIDDEN.filter((name) => set.has(name)).map((name) => `${start}→${name}`));
  const implIn = closures.flatMap(({ start, set }) =>
    IMPLEMENTATIONS.filter((name) => set.has(name)).map((name) => `${start}→${name}`));
  const closureText = closures
    .map(({ start, set }) => `${start.replace('@ari/', '')} → {${[...set].map((n) => n.replace('@ari/', '')).sort().join(', ')}}`)
    .join(' | ');
  record(
    'package closure: the adapter contract is now inside the kernel\'s dependency closure — the five forbidden peripherals and both adapter implementations are not',
    'from each kernel package (policy-engine, transaction-engine): closure contains chain-core; contains none of intent-engine/risk-engine/simulation/ledger/signing; contains neither chain-evm nor chain-sui',
    `${closureText}; forbidden in closure: ${forbiddenIn.length === 0 ? 'none' : forbiddenIn.join(', ')}; implementations in closure: ${implIn.length === 0 ? 'none' : implIn.join(', ')}`,
    inAll && forbiddenIn.length === 0 && implIn.length === 0,
  );

  // ------------------------------------------------------ RUNTIME CLOSURE ---
  const workDir = join(tmpdir(), `e12-${process.pid}`);
  mkdirSync(workDir, { recursive: true });
  const logPath = join(workDir, 'resolved.log');
  const loaderPath = join(workDir, 'loader.mjs');
  writeFileSync(
    loaderPath,
    [
      "import { appendFileSync } from 'node:fs';",
      "let logPath = '';",
      'export function initialize(data) { logPath = data.logPath; }',
      'export async function resolve(specifier, context, nextResolve) {',
      "  try { appendFileSync(logPath, specifier + '\\n'); } catch {}",
      '  return nextResolve(specifier, context);',
      '}',
      '',
    ].join('\n'),
  );
  let runtimeLog = '';
  let runtimeError = '';
  try {
    register(pathToFileURL(loaderPath).href, { parentURL: import.meta.url, data: { logPath } });
    await import('@ari/policy-engine');
    runtimeLog = readFileSync(logPath, 'utf8');
  } catch (error) {
    runtimeError = (error as Error).message;
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
  // tsx rewrites some bare specifiers to file URLs before this hook sees them, so a
  // package counts as loaded if it appears either as its bare name or as a path segment
  // (`/packages/<name>/`) — the probe that established this printed both forms.
  const loaded = (name: string): boolean =>
    runtimeLog.split('\n').some((line) => line === `@ari/${name}` || line.includes(`@ari/${name}`) || line.includes(`/${name}/`));
  const forbiddenLoaded = FORBIDDEN.filter(loaded);
  const implLoaded = IMPLEMENTATIONS.filter(loaded);
  const resolutionCount = runtimeLog.split('\n').filter(Boolean).length;
  record(
    'runtime closure: importing the kernel actually loads the adapter contract — and none of the six packages the rule keeps out',
    "a resolution logger registered before `import('@ari/policy-engine')` records chain-core (via schemas' barrel → contracts.ts), schemas and transaction-engine — as bare specifier or resolved path, since tsx rewrites some before the hook sees them; no forbidden peripheral and no adapter implementation appears in the log",
    runtimeError !== ''
      ? `loader failed: ${runtimeError}`
      : `resolved: chain-core=${loaded('chain-core')}, schemas=${loaded('schemas')}, transaction-engine=${loaded('transaction-engine')} (${resolutionCount} resolutions total); forbidden loaded: ${forbiddenLoaded.length === 0 ? 'none' : forbiddenLoaded.join(', ')}; implementations loaded: ${implLoaded.length === 0 ? 'none' : implLoaded.join(', ')}`,
    runtimeError === '' && loaded('chain-core') && loaded('schemas') && loaded('transaction-engine')
      && forbiddenLoaded.length === 0 && implLoaded.length === 0,
  );

  // ------------------------------------------------------------- PURITY -----
  const ioPattern = /from\s+'(node:(fs|net|http|https|child_process|dgram|tls)|undici)[^']*'|[^.\w]fetch\s*\(/;
  const ioHits: string[] = [];
  for (const file of coreSrc) {
    const text = read(`packages/chain-core/${file}`);
    for (const match of text.matchAll(new RegExp(ioPattern.source, 'g'))) {
      ioHits.push(`${file}: ${match[0].trim()}`);
    }
  }
  const corePkg = pkg('packages/chain-core/package.json');
  const externalDeps = Object.keys(corePkg.dependencies ?? {}).filter((dep) => !dep.startsWith('@ari/'));
  record(
    'the price of the live edge is contract + zod, not I/O: chain-core imports no filesystem, socket, HTTP or fetch',
    '0 I/O imports across chain-core\'s source; its only external dependency is zod',
    `I/O imports=${ioHits.length}${ioHits.length ? ` [${ioHits.join('; ')}]` : ''}; external deps=${externalDeps.join(', ') || 'none'}`,
    ioHits.length === 0 && externalDeps.length === 1 && externalDeps[0] === 'zod',
  );

  // --------------------------------------------------- THE LINT CLAIM ------
  const arch = read('docs/ARCHITECTURE.md');
  const claimInDocs = arch.includes('enforced by lint');
  const origin = (await capture('git', ['log', '--format=%h', '-Senforced by lint', '--', 'docs/ARCHITECTURE.md']))
    .out.trim().split('\n').filter((line) => /^[0-9a-f]{7,}$/.test(line));

  const allPkgPaths = ['package.json', ...[...ws.values()].map(({ path }) => path)];
  const lintScriptIn = allPkgPaths.filter((path) => Object.keys(pkg(path).scripts ?? {}).some((name) => name === 'lint'));
  const linterDepIn = allPkgPaths.filter((path) => {
    const parsed = pkg(path);
    const deps = { ...(parsed.dependencies ?? {}), ...(parsed.devDependencies ?? {}) };
    return Object.keys(deps).some((name) => /eslint|biome|oxlint/.test(name));
  });
  const configFiles = [
    'eslint.config.js', 'eslint.config.mjs', 'eslint.config.ts',
    '.eslintrc', '.eslintrc.json', '.eslintrc.js',
    'biome.json', 'biome.jsonc', '.oxlintrc.json',
  ].filter((name) => existsSync(`${ROOT}/${name}`));
  const workflowsDir = `${ROOT}/.github/workflows`;
  const ciWorkflows = existsSync(workflowsDir) ? readdirSync(workflowsDir) : [];
  const testFiles = ['tests', 'packages', 'apps']
    .flatMap((base) => walkTs(`${ROOT}/${base}`))
    .filter((file) => /(\.test|spec)\.ts$/.test(file));
  // Surface 5 (refined 2026-12-24): a test that merely mentions `intent-engine` may be a
  // behavioral test that *uses* the package — Phase 4 added those. A test that could
  // enforce the rule must name both subjects the rule governs alongside the vocabulary.
  // Both counts are printed: the literal one documents the proxy's own change.
  const vocabMentions = testFiles
    .filter((file) => readFileSync(file, 'utf8').includes('intent-engine'))
    .map((file) => file.slice(ROOT.length + 1));
  const boundaryTests = testFiles
    .filter((file) => {
      const src = readFileSync(file, 'utf8');
      return src.includes('intent-engine') && src.includes('policy-engine') && src.includes('transaction-engine');
    })
    .map((file) => file.slice(ROOT.length + 1));
  const surfaces = [lintScriptIn.length > 0, linterDepIn.length > 0, configFiles.length > 0, ciWorkflows.length > 0, boundaryTests.length > 0];
  const existCount = surfaces.filter(Boolean).length;
  record(
    'the docs\' "enforced by lint" — measured against every enforcement surface that could exist',
    'the claim is in today\'s docs and its origin commit is findable; but 0 of 5 enforcement surfaces exist: no lint script, no linter dependency, no linter config, no CI workflow, no test asserting the rule (intent-engine + both kernel roots)',
    `claim in docs=${claimInDocs}; origin commits=${origin.join(', ') || '<none>'}; lint script in=${lintScriptIn.length} package.json(s); linter dep in=${linterDepIn.length}; configs=${configFiles.length === 0 ? 'none' : configFiles.join(', ')}; CI workflows=${ciWorkflows.length === 0 ? 'none' : ciWorkflows.join(', ')}; tests mentioning intent-engine=${vocabMentions.length === 0 ? 'none' : vocabMentions.join(', ')}; tests asserting the rule=${boundaryTests.length === 0 ? 'none' : boundaryTests.join(', ')} → ${existCount}/5 surfaces exist`,
    claimInDocs && origin.length >= 1 && existCount === 0,
  );

  // ------------------------------------------------------- CYCLE COUNT -----
  const before = cycles(graph);
  const pruned = new Map(graph);
  pruned.set('@ari/chain-core', (pruned.get('@ari/chain-core') ?? []).filter((dep) => dep !== '@ari/schemas'));
  const after = cycles(pruned);
  const expectedCycle = before.length === 1
    && before[0]?.includes('@ari/schemas') === true
    && before[0]?.includes('@ari/chain-core') === true;
  record(
    'the whole warning is one dead edge: removing chain-core\'s unused declaration ends every cycle',
    'DFS over workspace dependencies finds exactly 1 cycle (schemas → chain-core → schemas); the same graph minus the unused declaration finds 0',
    `cycles now=${before.length} [${before.map((c) => c.join(' → ')).join(' | ')}]; after removing chain-core→schemas=${after.length}`,
    expectedCycle && after.length === 0,
  );
};

try {
  await main();
} catch (error) {
  record('experiment aborted before completing', 'no abort', `abort: ${(error as Error).message}`, false);
}

console.log(`\nE-12 — what the chain-core ↔ schemas cycle costs, and whether the kernel lost a rule (${rows.length} expectations)\n`);
for (const row of rows) {
  console.log(`${row.ok ? 'PASS' : 'FAIL'}  ${row.presentation}\n        expected: ${row.expected}\n        actual:   ${row.actual}`);
}
const failed = rows.filter((row) => !row.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} expectations met${failed.length ? `, ${failed.length} FAILED` : ''}\n`);
process.exitCode = failed.length === 0 ? 0 : 1;
