/**
 * Interpretation: raw output in, a Zod-validated union out — and nothing in between
 * that any other component could read (ASSUMPTIONS A5, ARCHITECTURE §13, S13).
 *
 * The three arms are the ones `@ari/schemas` declares, and the precedence between
 * them is the whole design:
 *
 * - **INVALID** means the output broke the contract: unparseable prose, a key the
 *   vocabulary never had, two recipient statements that cannot both be true. Nothing
 *   can be asked about a broken answer, so it terminates.
 * - **NEEDS_CLARIFICATION** means the output is well-formed but *incomplete* — a
 *   missing amount, a name the contact book does not know. This is T5's hard rule
 *   made executable: "Pay John" produces an open question and no candidate
 *   transaction anywhere, because a wrong address is worse than no address.
 * - **VALID** means every claim resolved against the caller's registries. Every
 *   money-path string in a VALID intent is therefore a deployment value, a
 *   contact-book value, or a closed-vocabulary tag — never a model invention
 *   (T5, T3).
 *
 * When a run would produce both problems and questions, INVALID wins: asking a
 * human to clarify a malformed answer invites them to bless the malformed part.
 *
 * Every arm is built by parsing it through `IntentInterpretation`, so "Zod-validated
 * union" is a fact about each returned value rather than a description of intent.
 */

import { IntentInterpretation, type FieldProvenance } from '@ari/schemas';
import { parseContext, type Contact, type IntentContext, type RegisteredAsset } from './context.js';
import { ModelTransferOutput } from './output.js';

/**
 * Hard cap on model output. A boundary whose job is to refuse prose should not be
 * willing to parse megabytes of it first.
 */
const MAX_OUTPUT_CHARS = 50_000;

/** What the interpreter records as "the model" for a structured (unmodelled) input. */
export const STRUCTURED_SOURCE = 'structured';

/** Build the INVALID arm. `reason` is a code string this file composes — never model text. */
export function invalidInterpretation(reason: string, model: string): IntentInterpretation {
  return IntentInterpretation.parse({
    status: 'INVALID',
    reason: reason.slice(0, 500),
    model,
  });
}

function clarification(
  missing: readonly string[],
  suggestions: readonly string[],
  model: string,
): IntentInterpretation {
  return IntentInterpretation.parse({
    status: 'NEEDS_CLARIFICATION',
    missing: [...missing].slice(0, 20),
    suggestions: [...suggestions].slice(0, 20),
    model,
  });
}

/**
 * Zod issues as a code path, never as prose: issue *messages* can quote the input,
 * and the input is model text (A5 — the rest of the system never sees model text).
 * Path plus issue code is what a log and a retry need, and no more.
 */
export function schemaReason(
  error: { issues: readonly { path: readonly unknown[]; code: string }[] },
  prefix: string,
): string {
  const shown = error.issues.slice(0, 5).map((issue) => {
    const path = issue.path.map(String).join('.') || 'root';
    return `${prefix}@${path}:${issue.code}`;
  });
  const rest = error.issues.length > 5 ? ` (+${error.issues.length - 5} more)` : '';
  return `${shown.join(';')}${rest}`;
}

function findAsset(context: IntentContext, symbol: string): RegisteredAsset | undefined {
  const wanted = symbol.trim().toLowerCase();
  return context.assets.find((asset) => asset.symbol.toLowerCase() === wanted);
}

function matchesByName(contact: Contact, name: string): boolean {
  return contact.name.trim().toLowerCase() === name.trim().toLowerCase();
}

// ---------------------------------------------------------------------------
// Recipient resolution — T5's hard rule, as code
// ---------------------------------------------------------------------------

type Lookup =
  | { readonly contact: Contact; readonly via: 'address' | 'name' }
  | { readonly ambiguous: readonly Contact[] }
  | null;

/**
 * One stated identifier against the contact book. An address match wins first —
 * a name lookup on an address string would be nonsense — then an exact,
 * case-insensitive name match. No fuzzy search: a near-match is a guess, and a
 * guess is T5.
 */
function lookup(stated: string, registries: IntentContext): Lookup {
  const byAddress = registries.contacts.find((contact) => contact.address.address === stated);
  if (byAddress !== undefined) return { contact: byAddress, via: 'address' };
  const named = registries.contacts.filter((contact) => matchesByName(contact, stated));
  const first = named[0];
  if (named.length === 1 && first !== undefined) return { contact: first, via: 'name' };
  if (named.length > 1) return { ambiguous: named };
  return null;
}

type RecipientOutcome =
  | {
      readonly kind: 'resolved';
      readonly value: string;
      readonly provenance: FieldProvenance;
      readonly chain: Contact['address']['chain'];
      readonly handleToDisplay: string | null;
    }
  | { readonly kind: 'conflict' }
  | { readonly kind: 'ambiguous'; readonly suggestions: readonly string[] }
  | { readonly kind: 'unresolved' };

function resolveRecipient(
  out: {
    readonly recipient?: { value: string; provenance: FieldProvenance } | undefined;
    readonly recipientHandle?: string | undefined;
  },
  registries: IntentContext,
): RecipientOutcome {
  const claim = out.recipient;
  const handle = out.recipientHandle;
  if (claim === undefined && handle === undefined) return { kind: 'unresolved' };

  // The same identifier twice is one statement, not two: `recipient: "John"` with
  // `recipientHandle: "john"` must not read as a conflict with itself.
  const sameStatement = claim !== undefined && handle !== undefined
    && claim.value.trim().toLowerCase() === handle.trim().toLowerCase();

  const claimR = claim === undefined ? null : lookup(claim.value, registries);
  const handleR = handle === undefined || sameStatement ? null : lookup(handle, registries);

  if (claim !== undefined && handle !== undefined && !sameStatement) {
    const claimResolved = claimR !== null && 'contact' in claimR ? claimR : null;
    const handleResolved = handleR !== null && 'contact' in handleR ? handleR : null;
    if (claimResolved === null || handleResolved === null) {
      // Two different identifiers were stated and at least one resolves to nothing:
      // refusing is not conservatism for its own sake. Preferring the resolvable one
      // is exactly how a pasted address gets replaced by an address from context —
      // the substitution this system exists to refuse (T10's shape, at intent level).
      return { kind: 'conflict' };
    }
    const claimAddress = claimResolved.contact.address.address;
    if (claimAddress !== handleResolved.contact.address.address) return { kind: 'conflict' };
    return {
      kind: 'resolved',
      value: claimAddress,
      // An address claim carries the model's provenance claim through to the human;
      // a name claim produced an address by our lookup, and `resolved` is the honest
      // label for a value the model never stated (the name stays visible as handle).
      provenance: claimResolved.via === 'address' ? claim.provenance : 'resolved',
      chain: claimResolved.contact.address.chain,
      handleToDisplay: handle,
    };
  }

  const single = claim !== undefined ? claimR : handleR;
  if (single === null) return { kind: 'unresolved' };
  if ('ambiguous' in single) {
    return { kind: 'ambiguous', suggestions: single.ambiguous.map((contact) => contact.address.address) };
  }
  const viaName = single.via === 'name';
  return {
    kind: 'resolved',
    value: single.contact.address.address,
    provenance: claim !== undefined && !viaName ? claim.provenance : 'resolved',
    chain: single.contact.address.chain,
    handleToDisplay: handle ?? (claim !== undefined && viaName ? claim.value : null),
  };
}

// ---------------------------------------------------------------------------
// The boundary
// ---------------------------------------------------------------------------

/**
 * Validate one already-structured value — the shared half of both channels.
 *
 * `context` is parsed here rather than trusted: a malformed registry is the caller's
 * bug and throws (IntentContextError), so it can never be mistaken for the model
 * failing.
 */
export function interpretStructuredValue(
  value: unknown,
  context: unknown,
  model: string,
): IntentInterpretation {
  const registries = parseContext(context);

  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return invalidInterpretation('NOT_AN_OBJECT', model);
  }
  const output = value as Record<string, unknown>;

  // The action is read before the schema so that an absent one is a question and
  // anything that is not a transfer is a refusal. This build has one builder —
  // transfers — and a contract call it cannot construct would be worse than
  // uninterpretable: it would be VALID with nowhere to go (fail closed, S15).
  const action = output['action'];
  if (action === undefined) {
    return clarification(['action'], [], model);
  }
  if (action !== 'transfer') {
    return invalidInterpretation('UNSUPPORTED_ACTION', model);
  }

  const parsed = ModelTransferOutput.safeParse(output);
  if (!parsed.success) {
    return invalidInterpretation(schemaReason(parsed.error, 'SCHEMA_INVALID'), model);
  }
  const out = parsed.data;

  const problems: string[] = [];
  const missing = new Set<string>();
  let suggestions: string[] = [];

  // --- amount -------------------------------------------------------------
  if (out.amount === undefined) {
    missing.add('amount');
  } else if (out.amount.value.raw === 0n) {
    // Zero is well-typed and meaningless: a transfer of nothing is a transaction
    // nobody asked for, and building it would put a real payload in front of policy.
    problems.push('ZERO_AMOUNT');
  }

  // --- asset --------------------------------------------------------------
  // A symbol the registry does not hold is a question, not a refusal: the human
  // can name the asset, and an invented contract address is T5 in a different
  // costume. A symbol the registry *does* hold, paired with a unit or chain that
  // disagrees with it, is two deployment values contradicting each other and
  // cannot be asked away.
  let asset: RegisteredAsset | undefined;
  if (out.asset === undefined) {
    missing.add('asset');
  } else {
    asset = findAsset(registries, out.asset);
    if (asset === undefined) {
      missing.add('asset');
    } else {
      if (out.amount !== undefined && out.amount.value.unit !== asset.unit) {
        problems.push('ASSET_UNIT_MISMATCH');
      }
      if (out.chain !== undefined && asset.ref.chain !== out.chain) {
        problems.push('ASSET_CHAIN_MISMATCH');
      }
    }
  }

  // --- chain ---------------------------------------------------------------
  if (out.chain === undefined) {
    missing.add('chain');
  }

  // --- recipient ------------------------------------------------------------
  const recipient = resolveRecipient(out, registries);
  let resolved: { value: string; provenance: FieldProvenance } | null = null;
  switch (recipient.kind) {
    case 'conflict':
      problems.push('RECIPIENT_CONFLICT');
      break;
    case 'resolved':
      resolved = { value: recipient.value, provenance: recipient.provenance };
      if (out.chain !== undefined && recipient.chain !== out.chain) {
        problems.push('RECIPIENT_CHAIN_MISMATCH');
      }
      break;
    case 'ambiguous':
      missing.add('recipient');
      suggestions = [...recipient.suggestions];
      break;
    case 'unresolved':
      // Stated but resolving to nothing — an address nobody has, a name nobody
      // answers to, or no recipient at all — is the T5 case verbatim: an open
      // question, never a plausible substitute.
      missing.add('recipient');
      break;
  }

  // --- verdict ---------------------------------------------------------------
  if (problems.length > 0) {
    return invalidInterpretation([...new Set(problems)].join(';'), model);
  }
  if (missing.size > 0) {
    return clarification([...missing], suggestions, model);
  }

  // Everything resolved. The values below are registry/contact/closed-vocabulary
  // values by construction — the model's prose reached only `purpose`, which
  // authorises nothing, and `confidence`, which the schema bounded.
  return IntentInterpretation.parse({
    status: 'VALID',
    action: 'transfer',
    amount: out.amount ?? null,
    // The canonical registry symbol, not the model's casing: a VALID intent carries
    // deployment values, and two spellings of one asset are two facts.
    asset: asset?.symbol ?? null,
    chain: out.chain ?? null,
    recipient: resolved,
    recipientHandle: recipient.kind === 'resolved' ? recipient.handleToDisplay : null,
    contract: null,
    purpose: out.purpose ?? null,
    model,
    confidence: out.confidence,
  });
}

/**
 * The model channel: text in, interpretation out. Prose that is not JSON terminates
 * here as INVALID — free prose is never parsed as security-critical data (T5 [S]).
 */
export function interpretModelOutput(text: unknown, context: unknown, model: string): IntentInterpretation {
  if (typeof text !== 'string') {
    return invalidInterpretation('UNPARSEABLE', model);
  }
  if (text.length > MAX_OUTPUT_CHARS) {
    return invalidInterpretation('OUTPUT_TOO_LARGE', model);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return invalidInterpretation('UNPARSEABLE', model);
  }
  return interpretStructuredValue(raw, context, model);
}

/**
 * What the approval view must render next to the amount and the recipient: the fields
 * whose value the user did not state (T3 [B] — provenance is the thing a human should
 * be most suspicious of). Empty for every non-VALID arm: there is nothing to approve.
 */
export function notUserStated(interpretation: IntentInterpretation): readonly string[] {
  if (interpretation.status !== 'VALID') return [];
  const out: string[] = [];
  if (interpretation.amount !== null && interpretation.amount.provenance !== 'user') out.push('amount');
  if (interpretation.recipient !== null && interpretation.recipient.provenance !== 'user') out.push('recipient');
  return out;
}
