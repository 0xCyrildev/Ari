/**
 * The resolution context: what Ari already knows, against which a claim becomes a value.
 *
 * Two registries, both caller-supplied rather than fetched by the interpreter, for the
 * same reason policy evaluation reads no storage: a pure function of its inputs is
 * replayable, and the "Pay John" test is then a test rather than a fixture of a
 * database's mood (ARCHITECTURE §13, ASSUMPTIONS A5).
 *
 * T5's hard rule lives on this file. A recipient claim that resolves to nothing in
 * `contacts` is NEEDS_CLARIFICATION, never a guess; an asset symbol that resolves to
 * nothing in `assets` is the same, because a hallucinated contract address is the same
 * theft as a hallucinated recipient. Both registries are therefore inputs the caller
 * must resolve — the interpreter invents nothing.
 */

import { z } from 'zod';
import { AssetRef, RecipientAddress } from '@ari/schemas';

/**
 * A counterparty the tenant has said who they are: a name and the address that name
 * binds to. The binding is the whole point — "John" is only payable because a human
 * put this address behind that name once, and every later lookup is a deterministic
 * string match against that decision.
 */
export const Contact = z
  .object({
    name: z.string().min(1).max(120),
    address: RecipientAddress,
  })
  .strict();
export type Contact = z.infer<typeof Contact>;

/**
 * An asset the deployment will actually move, with the unit its amounts speak.
 *
 * `unit` sits beside `ref` because the two must agree: a model that pairs the USDC
 * symbol with a wei amount is not ambiguous, it is wrong, and `ASSET_UNIT_MISMATCH`
 * is a refusal rather than a preference.
 */
export const RegisteredAsset = z
  .object({
    symbol: z.string().min(1).max(16),
    ref: AssetRef,
    unit: z.string().min(1).max(32),
  })
  .strict();
export type RegisteredAsset = z.infer<typeof RegisteredAsset>;

/**
 * What the interpreter is given per call. Named as ARCHITECTURE §13 names it.
 *
 * Deliberately narrow: no clock, no policy, no decision — a context that could answer
 * "is this allowed" would make the interpreter part of the decision path, which is
 * exactly what A5 forbids. It answers only "what does this word mean here".
 */
export const IntentContext = z
  .object({
    contacts: z.array(Contact).max(10_000),
    assets: z.array(RegisteredAsset).max(1_000),
  })
  .strict();
export type IntentContext = z.infer<typeof IntentContext>;

/**
 * A context that does not parse is the *caller's* bug — a malformed registry or a
 * forgotten field — not the model's, so it throws instead of returning an
 * interpretation. A caller that sees INVALID for its own mistake would retry a bad
 * request forever; a throw names the contract it broke.
 */
export class IntentContextError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IntentContextError';
  }
}

export function parseContext(context: unknown): IntentContext {
  const parsed = IntentContext.safeParse(context);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const where = first === undefined ? 'context' : first.path.map(String).join('.') || 'context';
    throw new IntentContextError(`intent context is invalid at ${where}: ${first?.message ?? 'unknown issue'}`);
  }
  return parsed.data;
}
