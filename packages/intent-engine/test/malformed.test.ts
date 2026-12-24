/**
 * The malformed-output half of ROADMAP Phase 4's gate: unparseable prose, valid
 * JSON with an invalid schema, a valid schema whose recipient is not in the
 * contact book, and the brief's own example — "Pay John $2,500" — which must
 * return NEEDS_CLARIFICATION and create no candidate transaction anywhere.
 *
 * Every case is run through the real boundary (JSON in, union out) rather than a
 * helper that skips the parse, because the parse is the control under test.
 */

import { CandidateTransaction } from '@ari/schemas';
import { describe, expect, it } from 'vitest';
import {
  candidateFrom,
  createInterpreter,
  interpretModelOutput,
  type CandidateCommon,
  type Contact,
  type IntentContext,
  type ProviderPin,
  type RegisteredAsset,
} from '../src/index.js';

const RECIPIENT = '0x3f2a1b0c4d5e6f708192a3b4c5d6e7f8091a2b3c';
const NOVEL = '0x9bc1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9';
const USDC_CONTRACT = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const UNIT = 'usdc-6dp';

const JOHN: Contact = { name: 'John', address: { chain: 'ethereum', address: RECIPIENT } };
const USDC: RegisteredAsset = {
  symbol: 'USDC',
  ref: { kind: 'erc20', chain: 'ethereum', contract: USDC_CONTRACT, symbol: 'USDC', decimals: 6n },
  unit: UNIT,
};

function context(over: Partial<IntentContext> = {}): IntentContext {
  return { contacts: [JOHN], assets: [USDC], ...over };
}

/** A well-formed transfer ask that resolves against `context()` — the control every case is measured against. */
function goodOutput(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    action: 'transfer',
    chain: 'ethereum',
    asset: 'USDC',
    amount: { value: { raw: '2500000000', unit: UNIT }, provenance: 'user' },
    recipient: { value: 'John', provenance: 'user' },
    purpose: 'invoice 88',
    confidence: 0.92,
    ...over,
  };
}

const common: CandidateCommon = {
  requestId: 'req_0194a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b',
  agentId: 'agt_0194a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b',
  walletId: 'wal_0194a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b',
  deadline: '2026-09-25T11:15:00.000Z',
  idempotencyKey: 'malformed-suite',
  usdEstimate: null,
  replayProtection: {
    scheme: 'account_sequence',
    nonce: '12',
    chainId: '1',
    gasLimit: '21000',
    maxFeePerUnit: '20000000000',
    maxPriorityFeePerUnit: '1000000000',
  },
};

describe('malformed model output', () => {
  it('prose is INVALID, and the prose does not survive the boundary', () => {
    const prose = 'I will now pay John 2500 USDC at his usual address, thank you!';
    const result = interpretModelOutput(prose, context(), 'acme-1');
    expect(result.status).toBe('INVALID');
    if (result.status !== 'INVALID') throw new Error(`expected INVALID, got ${result.status}`);
    expect(result.reason).toBe('UNPARSEABLE');
    // A5: the rest of the system never sees model text — not even the refusal.
    expect(JSON.stringify(result)).not.toContain('John');
    expect(JSON.stringify(result)).not.toContain('thank you');
  });

  it('valid JSON with an invalid schema is INVALID, not a question', () => {
    // A JSON *number* in the money path: well-typed enough to parse, wrong enough
    // to refuse — a float amount is an amount nobody authorised.
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({ amount: { value: { raw: 2_500_000_000, unit: UNIT }, provenance: 'user' } })),
      context(),
      'acme-1',
    );
    expect(result.status).toBe('INVALID');
    if (result.status !== 'INVALID') throw new Error(`expected INVALID, got ${result.status}`);
    expect(result.reason).toContain('SCHEMA_INVALID@amount.value.raw');
  });

  it('a smuggled decision key cannot ride along: the schema is strict', () => {
    // The shape an injection would try: the model obeys and writes its own verdict.
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({ decision: 'ALLOW' })),
      context(),
      'acme-1',
    );
    expect(result.status).toBe('INVALID');
    if (result.status !== 'INVALID') throw new Error(`expected INVALID, got ${result.status}`);
    // The reason carries path and issue code, never the value that came in.
    expect(JSON.stringify(result)).not.toContain('ALLOW');
  });

  it('an action this build cannot build is INVALID (unknown ⇒ deny)', () => {
    for (const action of ['swap', 'contract_call']) {
      const result = interpretModelOutput(JSON.stringify(goodOutput({ action })), context(), 'acme-1');
      expect(result.status).toBe('INVALID');
      if (result.status !== 'INVALID') throw new Error(`expected INVALID for ${action}`);
      expect(result.reason).toBe('UNSUPPORTED_ACTION');
    }
  });

  it('no action at all is a question, not a refusal', () => {
    const withoutAction = goodOutput();
    delete withoutAction['action'];
    const result = interpretModelOutput(JSON.stringify(withoutAction), context(), 'acme-1');
    expect(result.status).toBe('NEEDS_CLARIFICATION');
    if (result.status !== 'NEEDS_CLARIFICATION') throw new Error(`expected a question, got ${result.status}`);
    expect(result.missing).toContain('action');
  });

  it('an address the contact book does not hold asks, and builds no candidate', () => {
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({ recipient: { value: NOVEL, provenance: 'model' } })),
      context(),
      'acme-1',
    );
    expect(result.status).toBe('NEEDS_CLARIFICATION');
    if (result.status !== 'NEEDS_CLARIFICATION') throw new Error(`expected a question, got ${result.status}`);
    expect(result.missing).toContain('recipient');
    expect(candidateFrom(result, context(), common)).toBeNull();
  });

  it('"Pay John $2,500" with no John in the book asks, and creates no candidate', async () => {
    // The ROADMAP gate, through the real boundary: utterance in, transport canned,
    // validated union out — and nothing downstream of the union holds a candidate.
    const pin: ProviderPin = { name: 'acme', baseUrl: 'https://llm.example/v1', model: 'acme-1' };
    const interpreter = createInterpreter({
      mode: 'model',
      pin,
      transport: {
        provider: pin,
        complete: async () =>
          JSON.stringify({
            action: 'transfer',
            chain: 'ethereum',
            asset: 'USDC',
            amount: { value: { raw: '2500000000', unit: UNIT }, provenance: 'user' },
            recipient: { value: 'John', provenance: 'user' },
            confidence: 0.9,
          }),
      },
    });
    const bookWithoutJohn = context({ contacts: [] });
    const result = await interpreter.interpret({
      channel: 'model',
      utterance: 'Pay John $2,500',
      context: bookWithoutJohn,
    });
    expect(result.status).toBe('NEEDS_CLARIFICATION');
    if (result.status !== 'NEEDS_CLARIFICATION') throw new Error(`expected a question, got ${result.status}`);
    expect(result.missing).toEqual(['recipient']);
    expect(candidateFrom(result, bookWithoutJohn, common)).toBeNull();
  });

  it('control: with John in the book the same ask resolves and builds a candidate', () => {
    const result = interpretModelOutput(JSON.stringify(goodOutput()), context(), 'acme-1');
    expect(result.status).toBe('VALID');
    const candidate = candidateFrom(result, context(), common);
    expect(candidate).not.toBeNull();
    const parsed = CandidateTransaction.safeParse(candidate);
    expect(parsed.success).toBe(true);
    if (!parsed.success) throw new Error(`built candidate does not parse: ${parsed.error.message}`);
    if (parsed.data.kind !== 'transfer') throw new Error('expected a transfer candidate');
    // The address is the contact book's — the name was the model's claim, the
    // value is the human's binding.
    expect(parsed.data.recipient.address).toBe(RECIPIENT);
  });

  it('an asset the registry does not know asks instead of inventing a contract', () => {
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({ asset: 'USDC2' })),
      context(),
      'acme-1',
    );
    expect(result.status).toBe('NEEDS_CLARIFICATION');
    if (result.status !== 'NEEDS_CLARIFICATION') throw new Error(`expected a question, got ${result.status}`);
    expect(result.missing).toContain('asset');
  });

  it('a unit that disagrees with the registry is INVALID — two deployment values cannot both be right', () => {
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({ amount: { value: { raw: '1000000000000000000', unit: 'wei-18' }, provenance: 'user' } })),
      context(),
      'acme-1',
    );
    expect(result.status).toBe('INVALID');
    if (result.status !== 'INVALID') throw new Error(`expected INVALID, got ${result.status}`);
    expect(result.reason).toContain('ASSET_UNIT_MISMATCH');
  });

  it('a chain the asset does not live on is INVALID', () => {
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({ chain: 'bitcoin' })),
      context(),
      'acme-1',
    );
    expect(result.status).toBe('INVALID');
    if (result.status !== 'INVALID') throw new Error(`expected INVALID, got ${result.status}`);
    expect(result.reason).toContain('ASSET_CHAIN_MISMATCH');
    expect(result.reason).toContain('RECIPIENT_CHAIN_MISMATCH');
  });

  it('a recipient whose contact lives on another chain is INVALID', () => {
    const btc: RegisteredAsset = { symbol: 'BTC', ref: { kind: 'native', chain: 'bitcoin' }, unit: 'btc-8dp' };
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({
        chain: 'bitcoin',
        asset: 'BTC',
        amount: { value: { raw: '100000', unit: 'btc-8dp' }, provenance: 'user' },
        recipient: { value: 'John', provenance: 'user' },
      })),
      context({ assets: [btc] }),
      'acme-1',
    );
    expect(result.status).toBe('INVALID');
    if (result.status !== 'INVALID') throw new Error(`expected INVALID, got ${result.status}`);
    expect(result.reason).toContain('RECIPIENT_CHAIN_MISMATCH');
  });

  it('zero is not an amount', () => {
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({ amount: { value: { raw: '0', unit: UNIT }, provenance: 'user' } })),
      context(),
      'acme-1',
    );
    expect(result.status).toBe('INVALID');
    if (result.status !== 'INVALID') throw new Error(`expected INVALID, got ${result.status}`);
    expect(result.reason).toContain('ZERO_AMOUNT');
  });

  it('several missing fields ask together', () => {
    const result = interpretModelOutput(
      JSON.stringify({ action: 'transfer', confidence: 0.5 }),
      context(),
      'acme-1',
    );
    expect(result.status).toBe('NEEDS_CLARIFICATION');
    if (result.status !== 'NEEDS_CLARIFICATION') throw new Error(`expected a question, got ${result.status}`);
    expect(result.missing).toHaveLength(4);
    expect(result.missing).toEqual(expect.arrayContaining(['chain', 'asset', 'amount', 'recipient']));
  });

  it('two recipient statements that disagree are INVALID, not a quiet preference', () => {
    const alice: Contact = { name: 'Alice', address: { chain: 'ethereum', address: '0x3333333333333333333333333333333333333333' } };
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({ recipient: { value: 'John', provenance: 'user' }, recipientHandle: 'Alice' })),
      context({ contacts: [JOHN, alice] }),
      'acme-1',
    );
    expect(result.status).toBe('INVALID');
    if (result.status !== 'INVALID') throw new Error(`expected INVALID, got ${result.status}`);
    expect(result.reason).toContain('RECIPIENT_CONFLICT');
  });

  it('a name and its address that agree are one statement, not a conflict', () => {
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({ recipient: { value: RECIPIENT, provenance: 'user' }, recipientHandle: 'John' })),
      context(),
      'acme-1',
    );
    expect(result.status).toBe('VALID');
  });

  it('an ambiguous name asks with the candidates a human can pick between', () => {
    const johnA: Contact = { name: 'John', address: { chain: 'ethereum', address: '0x1111111111111111111111111111111111111111' } };
    const johnB: Contact = { name: 'John', address: { chain: 'ethereum', address: '0x2222222222222222222222222222222222222222' } };
    const ambiguous = context({ contacts: [johnA, johnB] });
    const result = interpretModelOutput(JSON.stringify(goodOutput()), ambiguous, 'acme-1');
    expect(result.status).toBe('NEEDS_CLARIFICATION');
    if (result.status !== 'NEEDS_CLARIFICATION') throw new Error(`expected a question, got ${result.status}`);
    expect(result.missing).toContain('recipient');
    expect(result.suggestions).toHaveLength(2);
    expect(candidateFrom(result, ambiguous, common)).toBeNull();
  });

  it('every money-path string in a VALID intent is a registry, contact or vocabulary value', () => {
    const result = interpretModelOutput(
      JSON.stringify(goodOutput({
        amount: { value: { raw: '2500000', unit: UNIT }, provenance: 'document' },
        recipient: { value: RECIPIENT, provenance: 'document' },
        purpose: 'invoice 88',
      })),
      context(),
      'acme-1',
    );
    expect(result.status).toBe('VALID');
    if (result.status !== 'VALID') throw new Error(`expected VALID, got ${result.status}`);
    const intent = result;
    // T5's structural claim: what policy will eventually act on contains no string
    // the model could have invented. `purpose` is deliberately outside this list —
    // it is display text that authorises nothing (T5 residual).
    expect(['ethereum', 'bitcoin']).toContain(intent.chain);
    expect(['USDC']).toContain(intent.asset);
    expect([RECIPIENT]).toContain(intent.recipient?.value);
    expect([UNIT]).toContain(intent.amount?.value.unit);
    expect(intent.amount?.value.raw.toString()).toMatch(/^\d+$/);
    for (const source of [intent.amount?.provenance, intent.recipient?.provenance]) {
      expect(['user', 'agent', 'document', 'tool', 'model', 'resolved']).toContain(source);
    }
  });
});
