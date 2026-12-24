/**
 * The model-facing contract: what structured output must look like before anything
 * in Ari is willing to read it.
 *
 * The *parsed* half of this vocabulary lives in `@ari/schemas` as
 * `IntentInterpretation` — that is the half other components see, and it is the only
 * half they see (A5, S13). This file is the raw half: the claims a model makes before
 * resolution, private to the boundary that resolves them, because a schema only the
 * interpreter understands is no use to a route and a danger to share.
 *
 * Three rules the shape encodes:
 *
 * 1. **Strict, always.** An unknown key is a refusal, not a dropped field. That is
 *    what stops an injection from writing `decision: "ALLOW"` into JSON that Ari
 *    then parses — the key never existed in the vocabulary, so it cannot survive
 *    validation (T3).
 * 2. **Business fields are optional; contract fields are not.** A model that omits
 *    the amount has said something incomplete that a human can answer — that is
 *    NEEDS_CLARIFICATION. A model that omits provenance, or states confidence
 *    outside [0, 1], has produced malformed output — that is INVALID. The difference
 *    is the difference between a question and a broken promise.
 * 3. **No money as a JSON number.** `Money`'s raw amount is a decimal string or a
 *    bigint, never a float — a JSON number anywhere in the money path would quietly
 *    round it (primitives.ts), and a rounded amount is an amount nobody authorised.
 *
 * `model` is deliberately absent: the interpreter records which model answered from
 * its own pinned config, so an output cannot claim an identity it did not have (T22).
 */

import { z } from 'zod';
import { FieldProvenance, Money, SupportedChain } from '@ari/schemas';

/**
 * A value plus where it came from — the model's *claim* about provenance, carried
 * into the interpretation and shown to a human at approval time (T3 [B]).
 *
 * The claim is the model's to make and Ari's to display, not Ari's to verify against
 * the utterance: THREAT_MODEL T3 names the poisoned document that gets a value in as
 * though it were user-supplied, and the mitigation it records is the tag plus the
 * policy gate downstream, not a parser that second-guesses the model. What a human
 * sees is `document` next to a recipient — that is the control.
 */
const claimed = <T extends z.ZodType>(value: T) =>
  z
    .object({ value, provenance: FieldProvenance })
    .strict();

/**
 * A transfer ask, as the model may state it.
 *
 * `chain` and `action` are the closed vocabulary; everything a human would have to
 * *supply* when the model could not is optional, because the correct answer to a
 * missing field is a question (NEEDS_CLARIFICATION), not a guess (T5).
 */
export const ModelTransferOutput = z
  .object({
    action: z.literal('transfer'),
    chain: SupportedChain.optional(),
    /** A registry symbol, never a contract address: resolution decides what it means. */
    asset: z.string().min(1).max(32).optional(),
    amount: claimed(Money).optional(),
    /** An address *or* a contact name — either way, the contact book must confirm it. */
    recipient: claimed(z.string().min(1).max(200)).optional(),
    /** The name the user actually said, when the model put the claim elsewhere. */
    recipientHandle: z.string().min(1).max(200).optional(),
    /** Display text that authorises nothing (T5 residual: a lying memo still succeeds). */
    purpose: z.string().max(500).optional(),
    /** Required, because the interpretation carries it and an invented default would be a lie. */
    confidence: z.number().min(0).max(1),
  })
  .strict();
export type ModelTransferOutput = z.infer<typeof ModelTransferOutput>;
