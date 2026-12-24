/**
 * Provenance, as THREAT_MODEL T3 asks for it: tagged on every intent field the
 * schema tags, carried into the interpretation, and named — per field — for the
 * approval view to render as the thing a human should be most suspicious of.
 *
 * What these tests deliberately do *not* claim: that the tags are true. The
 * model's provenance claim is a claim; T3's decisive control is the type plus the
 * policy gate downstream, and the tag's job is to be visible, not verified.
 */

import { describe, expect, it } from 'vitest';
import { interpretModelOutput, notUserStated } from '../src/index.js';

const RECIPIENT = '0x3f2a1b0c4d5e6f708192a3b4c5d6e7f8091a2b3c';
const USDC_CONTRACT = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const UNIT = 'usdc-6dp';

const context = {
  contacts: [{ name: 'John', address: { chain: 'ethereum' as const, address: RECIPIENT } }],
  assets: [
    {
      symbol: 'USDC',
      ref: { kind: 'erc20' as const, chain: 'ethereum' as const, contract: USDC_CONTRACT, symbol: 'USDC', decimals: 6n },
      unit: UNIT,
    },
  ],
};

function output(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    action: 'transfer',
    chain: 'ethereum',
    asset: 'USDC',
    amount: { value: { raw: '2500000', unit: UNIT }, provenance: 'user' },
    recipient: { value: 'John', provenance: 'user' },
    confidence: 0.9,
    ...over,
  };
}

describe('provenance (T3)', () => {
  it('an output without provenance is INVALID — the tag is part of the contract', () => {
    const result = interpretModelOutput(
      JSON.stringify(output({ amount: { value: { raw: '2500000', unit: UNIT } } })),
      context,
      'acme-1',
    );
    expect(result.status).toBe('INVALID');
    if (result.status !== 'INVALID') throw new Error(`expected INVALID, got ${result.status}`);
    expect(result.reason).toContain('SCHEMA_INVALID@amount.provenance');
  });

  it('a provenance value outside the vocabulary is INVALID', () => {
    const result = interpretModelOutput(
      JSON.stringify(output({ amount: { value: { raw: '2500000', unit: UNIT }, provenance: 'inferred' } })),
      context,
      'acme-1',
    );
    expect(result.status).toBe('INVALID');
    if (result.status !== 'INVALID') throw new Error(`expected INVALID, got ${result.status}`);
    expect(result.reason).toContain('SCHEMA_INVALID@amount.provenance');
  });

  it('carries each field’s provenance into the VALID intent, field for field', () => {
    const result = interpretModelOutput(
      JSON.stringify(output({
        amount: { value: { raw: '2500000', unit: UNIT }, provenance: 'document' },
        // An address claim: the model said where it got the address, and the
        // address is in the book, so the claim itself is what a human inspects.
        recipient: { value: RECIPIENT, provenance: 'model' },
      })),
      context,
      'acme-1',
    );
    expect(result.status).toBe('VALID');
    if (result.status !== 'VALID') throw new Error(`expected VALID, got ${result.status}`);
    expect(result.amount?.provenance).toBe('document');
    expect(result.recipient?.provenance).toBe('model');
  });

  it('a name the model stated becomes an address Ari resolved, and is labelled so', () => {
    // The user said "John"; the address came out of the contact book. The label
    // `resolved` is the honest one for a value the model never stated, and the
    // name stays visible as the handle that drove the lookup.
    const result = interpretModelOutput(JSON.stringify(output()), context, 'acme-1');
    expect(result.status).toBe('VALID');
    if (result.status !== 'VALID') throw new Error(`expected VALID, got ${result.status}`);
    expect(result.recipient?.provenance).toBe('resolved');
    expect(result.recipient?.value).toBe(RECIPIENT);
    expect(result.recipientHandle).toBe('John');
  });

  it('notUserStated names exactly the fields the user did not say', () => {
    const bothModel = interpretModelOutput(
      JSON.stringify(output({
        amount: { value: { raw: '2500000', unit: UNIT }, provenance: 'model' },
        recipient: { value: RECIPIENT, provenance: 'document' },
      })),
      context,
      'acme-1',
    );
    expect(notUserStated(bothModel)).toEqual(['amount', 'recipient']);

    const amountOnly = interpretModelOutput(
      JSON.stringify(output({
        amount: { value: { raw: '2500000', unit: UNIT }, provenance: 'document' },
        recipient: { value: RECIPIENT, provenance: 'user' },
      })),
      context,
      'acme-1',
    );
    expect(notUserStated(amountOnly)).toEqual(['amount']);

    const userStated = interpretModelOutput(
      JSON.stringify(output({
        amount: { value: { raw: '2500000', unit: UNIT }, provenance: 'user' },
        recipient: { value: RECIPIENT, provenance: 'user' },
      })),
      context,
      'acme-1',
    );
    expect(notUserStated(userStated)).toEqual([]);
  });

  it('notUserStated is empty where there is nothing to approve', () => {
    expect(notUserStated(interpretModelOutput('prose, not JSON', context, 'acme-1'))).toEqual([]);
    expect(notUserStated(interpretModelOutput('{"action":"transfer"}', context, 'acme-1'))).toEqual([]);
  });
});
