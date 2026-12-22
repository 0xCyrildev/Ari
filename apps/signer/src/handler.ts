/**
 * The signer's request handling, kept free of transport so it can be tested and
 * reused without a socket.
 *
 * This is the authority plane: it does not evaluate policy, does not know what a
 * candidate transaction is, and cannot be told to sign something whose digest was
 * not sealed. What it decides is only whether *this ticket* is spendable, and it
 * reaches that decision with its own key, its own clock and its own record of
 * what has already been redeemed.
 */

import type { SignerOutcome } from '@ari/signing';

export interface SignRequest {
  readonly ticket: string;
  readonly canonical: string;
  /**
   * The serialized transaction the signature will cover, base64. Required: the signer's verification
   * of the chain artifact has nothing to check without it, and a request that omits it is a request to
   * sign something unnameable. Bounded below like `canonical`, because both are caller-supplied length.
   */
  readonly serializedBytes: string;
}

export type SignResponse = { readonly status: number; readonly body: Record<string, unknown> };

/** The HTTP status per outcome, and nothing more informative than the code. */
export function responseFor(outcome: SignerOutcome): SignResponse {
  switch (outcome.status) {
    case 'SIGNED':
      return {
        status: 202,
        body: {
          ticketId: outcome.ticketId,
          state: outcome.result.state,
          // The reconciliation key. The signature itself is deliberately absent:
          // whoever holds a signature can broadcast it (ASSUMPTIONS §4.5), so it
          // never leaves this process, and `providerRef` is what lets a caller
          // look up *whether* it happened without holding the thing that makes it
          // happen (S16).
          providerRef: outcome.ref.providerRef,
        },
      };
    case 'AWAITING_USER_SHARE':
      return {
        status: 202,
        body: {
          ticketId: outcome.ticketId,
          state: 'SIGNING_PENDING',
          awaiting: 'USER_SHARE',
        },
      };
    default:
      return { status: 403, body: { state: 'REJECTED', code: outcome.code, detail: outcome.detail } };
  }
}

export interface HandlerDeps {
  readonly sign: (request: SignRequest) => Promise<SignerOutcome>;
  /** Rejects anything that is not two strings before it reaches the verifier. */
  readonly maxCanonicalBytes?: number;
  /** Ceiling on the serialized transaction, in decoded bytes. */
  readonly maxArtifactBytes?: number;
}

const DEFAULT_MAX_CANONICAL_BYTES = 64 * 1024;
/**
 * Matches `@ari/chain-evm`'s own transaction bound, so the transport never rejects a payload the
 * verifier would have accepted. Canonical base64: padded, standard alphabet, no whitespace — which is
 * also what the byte-for-byte re-encode check downstream assumes.
 */
const DEFAULT_MAX_ARTIFACT_BYTES = 102_400;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function createSignHandler(deps: HandlerDeps) {
  const maxBytes = deps.maxCanonicalBytes ?? DEFAULT_MAX_CANONICAL_BYTES;
  return async function handle(input: unknown): Promise<SignResponse> {
    if (
      typeof input !== 'object' ||
      input === null ||
      typeof (input as SignRequest).ticket !== 'string' ||
      typeof (input as SignRequest).canonical !== 'string' ||
      typeof (input as SignRequest).serializedBytes !== 'string'
    ) {
      return {
        status: 400,
        body: { state: 'REJECTED', code: 'TICKET_INVALID', detail: 'expected ticket, canonical, and serializedBytes' },
      };
    }
    const request = input as SignRequest;
    if (request.canonical.length === 0 || Buffer.byteLength(request.canonical, 'utf8') > maxBytes) {
      // A bounded size, because the canonical blob is attacker-influenced in
      // length through the transaction's own fields and this process should not
      // be the one place a large payload becomes an availability event (T23).
      return { status: 400, body: { state: 'REJECTED', code: 'TICKET_INVALID', detail: 'canonical blob out of range' } };
    }
    const maxArtifactBytes = deps.maxArtifactBytes ?? DEFAULT_MAX_ARTIFACT_BYTES;
    if (
      request.serializedBytes.length === 0 ||
      !BASE64.test(request.serializedBytes) ||
      Math.floor((request.serializedBytes.length * 3) / 4) > maxArtifactBytes
    ) {
      // Shape and size only — the *content* is verified against the ticket downstream, where the
      // seal has been opened. Refusing a non-base64 or oversized string here keeps a caller from
      // making this process allocate on somebody else's behalf, which is the same T23 reasoning as
      // the canonical bound above with one more surface: a transaction is larger than a description.
      return { status: 400, body: { state: 'REJECTED', code: 'TICKET_INVALID', detail: 'serialized transaction out of range' } };
    }
    return responseFor(await deps.sign(request));
  };
}
