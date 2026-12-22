import { createHash } from 'node:crypto';

import { MAX_EVM_TX_BYTES, decodeSigningPayload } from './envelope.js';
import { evmSigningDigestOf } from './index.js';

/**
 * The signing plane's own answer to one question: *are these the bytes the ticket authorised?*
 *
 * Until now the signer verified a seal, a lifetime, a clock, a wallet and a digest over a canonical
 * **string the caller handed it**. That is a real boundary and it is not this one: nothing in it
 * consulted the serialized transaction, so a decision plane that sealed a consistent pair could get
 * different bytes signed and the audit trail would read as clean at both ends (Invariant 3). This
 * module is the check that closes that, and it recomputes everything from the bytes rather than
 * believing any value that arrived beside them.
 *
 * Order matters, and each refusal is distinct because an operator has to tell these apart:
 *
 *   1. `CHAIN_BINDING_MISSING` — the ticket seals no artifact at all. It predates byte binding
 *      (`017`'s columns are nullable for exactly that history), so there is nothing to compare
 *      against. Refusing is the only honest answer: signing anyway would make the binding optional,
 *      which is the property the columns exist to remove.
 *   2. `CHAIN_IDENTITY_MISMATCH` — the ticket binds a chain this verifier cannot read. This build
 *      verifies EVM payloads; a Sui ticket is refused rather than waved through by a decoder that
 *      would be guessing at bytes it does not parse.
 *   3. `CHAIN_BYTES_DIGEST_MISMATCH` — the bytes are readable but not the bytes the ticket named:
 *      the SHA-256 of the payload, its length, its decodability, or the signing digest recomputed
 *      from it disagrees with the seal.
 *
 * The digest is recomputed with `evmSigningDigestOf`, the same function the decision plane's
 * construction path uses, so the two sides of the boundary cannot drift. The non-minimal-encoding
 * refusal that `test/construct.test.ts` pins is what makes "a different byte string with the same
 * digest" a measured impossibility here rather than an assumption.
 */

export type ArtifactRefusal =
  | 'CHAIN_BINDING_MISSING'
  | 'CHAIN_IDENTITY_MISMATCH'
  | 'CHAIN_BYTES_DIGEST_MISMATCH';

export type ArtifactVerdict = { readonly ok: true } | { readonly ok: false; readonly code: ArtifactRefusal; readonly detail: string };

/** The binding fields of a ticket, structurally, so `@ari/signing` need not import this package. */
export interface TicketArtifactBinding {
  readonly chain?: string | null;
  readonly signingDigest?: string | null;
  readonly bytesSha256?: string | null;
  readonly byteLength?: bigint | number | string | null;
}

function refuse(code: ArtifactRefusal, detail: string): ArtifactVerdict {
  return { ok: false, code, detail };
}

export function verifyEvmArtifact(binding: TicketArtifactBinding, serializedBytes: Uint8Array): ArtifactVerdict {
  if (
    binding.chain === null || binding.chain === undefined ||
    binding.signingDigest === null || binding.signingDigest === undefined ||
    binding.bytesSha256 === null || binding.bytesSha256 === undefined ||
    binding.byteLength === null || binding.byteLength === undefined
  ) {
    return refuse(
      'CHAIN_BINDING_MISSING',
      'the ticket seals no chain artifact, so these bytes cannot be checked against an authorization',
    );
  }

  if (binding.chain !== 'evm') {
    return refuse(
      'CHAIN_IDENTITY_MISMATCH',
      `this signer verifies EVM payloads; the ticket binds chain "${binding.chain}" and no decoder for it is loaded`,
    );
  }

  if (serializedBytes.byteLength === 0) {
    return refuse('CHAIN_BYTES_DIGEST_MISMATCH', 'an empty artifact is not a transaction');
  }
  if (serializedBytes.byteLength > MAX_EVM_TX_BYTES) {
    return refuse(
      'CHAIN_BYTES_DIGEST_MISMATCH',
      `the artifact is ${serializedBytes.byteLength} bytes, over this build's ${MAX_EVM_TX_BYTES}-byte transaction bound`,
    );
  }

  const sha = createHash('sha256').update(serializedBytes).digest('hex');
  if (sha !== binding.bytesSha256) {
    return refuse(
      'CHAIN_BYTES_DIGEST_MISMATCH',
      `the payload handed to the signer hashes to ${sha.slice(0, 16)}…, not the ${binding.bytesSha256.slice(0, 16)}… the ticket seals`,
    );
  }

  if (BigInt(binding.byteLength) !== BigInt(serializedBytes.byteLength)) {
    return refuse(
      'CHAIN_BYTES_DIGEST_MISMATCH',
      `the payload is ${serializedBytes.byteLength} bytes; the ticket seals ${binding.byteLength}`,
    );
  }

  // Decode before hashing: a payload that does not parse has no signing digest to compare, and the
  // reader is what refuses non-canonical encodings. Answering "mismatch" here without the reason
  // would hide the one signal an operator needs — was this a substitution, or a corrupted transport?
  const decoded = decodeSigningPayload(serializedBytes);
  if (!decoded.ok) {
    return refuse(
      'CHAIN_BYTES_DIGEST_MISMATCH',
      `the payload does not decode as an unsigned EIP-1559 transaction: ${decoded.kind}: ${decoded.detail}`,
    );
  }

  const recomputed = evmSigningDigestOf(serializedBytes);
  if (recomputed === null) {
    return refuse(
      'CHAIN_BYTES_DIGEST_MISMATCH',
      'no signing digest could be recomputed from the decoded payload',
    );
  }
  if (recomputed !== binding.signingDigest) {
    return refuse(
      'CHAIN_BYTES_DIGEST_MISMATCH',
      `the signing digest recomputed from these bytes is ${recomputed.slice(0, 28)}…, not the ${binding.signingDigest.slice(0, 28)}… the ticket seals`,
    );
  }

  return { ok: true };
}

/**
 * The decoded envelope fields, for callers that want to compare the *transaction* the bytes describe
 * against the description the ticket also seals. Kept separate from `verifyEvmArtifact` because that
 * comparison needs the canonical string, and a verifier that reached for both at once would be harder
 * to test than two that each answer one question.
 */
export function readEvmArtifactFields(serializedBytes: Uint8Array):
  | { readonly ok: true; readonly chainId: string; readonly nonce: string; readonly to: string | null; readonly value: string; readonly gasLimit: string; readonly maxFeePerGas: string | null; readonly maxPriorityFeePerGas: string | null }
  | { readonly ok: false; readonly reason: string } {
  const decoded = decodeSigningPayload(serializedBytes);
  if (!decoded.ok) return { ok: false, reason: `${decoded.kind}: ${decoded.detail}` };
  const core = decoded.core;
  return {
    ok: true,
    chainId: core.chainId.toString(),
    nonce: core.nonce.toString(),
    to: core.to,
    value: core.value.toString(),
    gasLimit: core.gasLimit.toString(),
    maxFeePerGas: core.maxFeePerGas?.toString() ?? null,
    maxPriorityFeePerGas: core.maxPriorityFeePerGas?.toString() ?? null,
  };
}
