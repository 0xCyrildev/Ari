/**
 * Provider pinning — T22's answer to a compromised model provider.
 *
 * The threat is whoever controls the inference endpoint: a malicious proxy, a
 * swapped base URL, a sub-account. Two of the three mitigations live here. The
 * provider identity (name, base URL, model id) is *pinned config* validated at
 * startup — a deployment that would call an endpoint nobody pinned refuses to
 * boot rather than boot quietly wrong — and `deterministic_only` mode exists as
 * the option that bypasses the model entirely, for tenants where a model in the
 * path at all is the wrong answer (T22 [B]).
 *
 * The third mitigation — the provider has no authority, so the worst it can do is
 * degrade intent quality while policy still decides — is not this file's to hold.
 * It is asserted end to end in `tests/security/intent.test.ts`, where a model that
 * fully obeys an injected instruction still cannot produce an ALLOW outside policy.
 *
 * Nothing here has a default. A missing pin in model mode is a deployment that
 * forgot to say who may answer, and the correct failure is the one that names it.
 */

import { z } from 'zod';

export type IntentMode = 'model' | 'deterministic_only';

/**
 * The one provider this deployment is allowed to call. Every field is compared
 * against the transport's own reported identity at construction, so a transport
 * configured with a different endpoint than the pin is a startup failure.
 */
export const ProviderPin = z
  .object({
    name: z.string().min(1).max(64),
    baseUrl: z.string().min(1).max(512),
    model: z.string().min(1).max(128),
  })
  .strict();
export type ProviderPin = z.infer<typeof ProviderPin>;

export class IntentConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IntentConfigError';
  }
}

/**
 * Validate that the transport will call exactly the pinned provider.
 *
 * Values are named in the message because this runs at startup, where the reader
 * is an operator holding the config — truncation keeps a pathological URL from
 * becoming the log line.
 */
export function assertProviderPin(pin: ProviderPin, observed: ProviderPin): void {
  for (const field of ['name', 'baseUrl', 'model'] as const) {
    const expected = pin[field];
    const actual = observed[field];
    if (expected !== actual) {
      throw new IntentConfigError(
        `provider ${field} is not the pinned value: pinned "${truncate(expected)}" but the transport reports "${truncate(actual)}"`,
      );
    }
  }
}

function truncate(value: string): string {
  return value.length > 200 ? `${value.slice(0, 200)}…` : value;
}
