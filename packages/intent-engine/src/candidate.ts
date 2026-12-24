/**
 * The bridge a VALID interpretation crosses to become something policy can
 * evaluate: "an `Intent` becomes a `CandidateTransaction` only through the
 * transaction builder plus deterministic resolution" (`@ari/schemas`,
 * IntentInterpretation's own doc comment, T3 [S]).
 *
 * Three properties this function holds:
 *
 * 1. **Only VALID builds.** Every other arm returns `null` — not a partial
 *    candidate, not an empty one. The ROADMAP gate ("the 'Pay John $2,500' case
 *    … creates no candidate transaction") is this branch, asserted.
 * 2. **Resolution happens again, here.** The intent carries the registry's *symbol*,
 *    not the contract; the caller's registry supplies the contract at build time.
 *    A symbol that was registered at interpret time and is not registered now
 *    throws rather than building an asset nobody vouched for — a changed registry
 *    between ask and build must fail closed, not pick a plausible match.
 * 3. **The built candidate is re-parsed, always.** The interpretation was validated
 *    as intent; this is validation as transaction. Two schemas, one object, and the
 *    second one is the one every downstream component already trusts.
 *
 * What this deliberately does *not* do: decide anything. The candidate goes to
 * policy like any other — the intent authorises nothing by existing (T3).
 */

import { z } from 'zod';
import {
  ReplayProtection,
  TransferTransaction,
  UsdEstimate,
  type IntentInterpretation,
  type TransferTx,
} from '@ari/schemas';
import { parseContext } from './context.js';

/**
 * The fields a candidate carries that intent does not own: identity, deadline and
 * replay protection are assigned by the caller (Ari), never by a model — the nonce
 * in particular is "assigned by Ari, … never by the caller" (transaction.ts).
 */
export interface CandidateCommon {
  readonly requestId: string;
  readonly agentId: string;
  readonly walletId: string;
  /** Wall-clock ceiling; enforced again at signing. */
  readonly deadline: string;
  readonly idempotencyKey: string;
  readonly usdEstimate: z.input<typeof UsdEstimate> | null;
  readonly replayProtection: z.input<typeof ReplayProtection>;
}

export class CandidateConstructionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CandidateConstructionError';
  }
}

/**
 * Build the transfer candidate for a VALID interpretation; `null` for every other
 * arm. Throws only when a VALID intent cannot be built against the context it is
 * handed — a caller bug (a registry that changed under it), never model output.
 */
export function candidateFrom(
  interpretation: IntentInterpretation,
  context: unknown,
  common: CandidateCommon,
): TransferTx | null {
  if (interpretation.status !== 'VALID') return null;
  if (interpretation.action !== 'transfer') {
    // Unreachable while the interpreter only ever VALIDs transfers; kept as a
    // refusal rather than a cast so a future builder cannot arrive unnoticed.
    throw new CandidateConstructionError(`no builder for action "${interpretation.action}"`);
  }

  const registries = parseContext(context);
  const intent = interpretation;

  // VALID guarantees these are non-null (a missing one is a clarification), and
  // the checks below are the schema's nullability meeting that fact: a null here
  // is a bug in the interpreter, and a bug fails closed.
  if (intent.asset === null) throw new CandidateConstructionError('VALID intent carries no asset');
  if (intent.chain === null) throw new CandidateConstructionError('VALID intent carries no chain');
  if (intent.amount === null) throw new CandidateConstructionError('VALID intent carries no amount');
  if (intent.recipient === null) throw new CandidateConstructionError('VALID intent carries no recipient');

  const wanted = intent.asset.trim().toLowerCase();
  const asset = registries.assets.find((entry) => entry.symbol.toLowerCase() === wanted);
  if (asset === undefined) {
    throw new CandidateConstructionError(
      `asset "${intent.asset}" is not in the registry at build time`,
    );
  }

  const parsed = TransferTransaction.safeParse({
    kind: 'transfer',
    chain: intent.chain,
    asset: asset.ref,
    amount: intent.amount.value,
    // The recipient's chain comes from the intent's chain; the grammar inside
    // `RecipientAddress` refuses an address that does not belong to it, so a
    // mismatched pair cannot be built even if a future caller skips interpretation.
    recipient: { chain: intent.chain, address: intent.recipient.value },
    replayProtection: common.replayProtection,
    requestId: common.requestId,
    agentId: common.agentId,
    walletId: common.walletId,
    deadline: common.deadline,
    idempotencyKey: common.idempotencyKey,
    usdEstimate: common.usdEstimate,
  });
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const where = first === undefined ? 'unknown field' : first.path.map(String).join('.') || 'root';
    throw new CandidateConstructionError(`intent does not build a transfer at ${where}`);
  }
  return parsed.data;
}
