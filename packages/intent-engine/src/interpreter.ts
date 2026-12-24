/**
 * `IntentInterpreter` — the only AI touchpoint in the request path
 * (ARCHITECTURE §13, ASSUMPTIONS A5).
 *
 * One interface, two channels:
 *
 * - **model** — an utterance plus its attachments go to a transport, the transport's
 *   text comes back, and `interpretModelOutput` terminates it as a validated union.
 *   The raw text exists only inside this call; no caller of `interpret` ever holds it.
 * - **structured** — the caller already has structured output (an agent that
 *   interprets client-side, or `deterministic_only` mode) and Ari's job is still the
 *   same validation and the same resolution. Both channels share one code path after
 *   the JSON boundary, so a structured input cannot be a looser contract.
 *
 * `deterministic_only` (T22) is this file's second answer to a compromised provider:
 * a deployment that configures it gets an interpreter with no transport at all, and
 * a model-channel request against it is INVALID rather than quietly degraded — the
 * mode exists so a regulated tenant can say "no model in my payment path", and a
 * mode that answers anyway would be a lie with a name.
 *
 * Failures that are not interpretations: a transport error propagates as a rejection,
 * because an outage is not a malformed answer and folding one into INVALID would
 * make "the provider is down" and "the provider is lying" the same event in the
 * audit trail.
 */

import { IntentInput, IntentInterpretation } from '@ari/schemas';
import { z } from 'zod';
import type { IntentContext } from './context.js';
import { IntentConfigError, assertProviderPin, type IntentMode, type ProviderPin } from './config.js';
import {
  STRUCTURED_SOURCE,
  interpretModelOutput,
  interpretStructuredValue,
  invalidInterpretation,
  schemaReason,
} from './interpret.js';

/** An attachment as `IntentInput` declares it — untrusted content, held apart (T3). */
export interface IntentAttachment {
  readonly kind: string;
  readonly content: string;
}

/** What a transport is asked for. Structurally `IntentInput`; the parse enforces it. */
export interface IntentModelCall {
  readonly utterance: string;
  readonly attachments: readonly IntentAttachment[];
}

/**
 * How raw text gets produced. Injected, never imported: the boundary must be
 * testable without a network, and a real adapter is a deployment concern.
 *
 * `utterance` and `attachments` stay separate fields all the way to the adapter —
 * T3's [B] control is that external content is never concatenated into the
 * instruction channel, and a `complete` taking one pre-joined string would make
 * that control invisible at the type level.
 */
export interface ModelTransport {
  readonly provider: ProviderPin;
  complete(input: IntentModelCall): Promise<string>;
}

export type InterpretRequest =
  | {
      readonly channel: 'model';
      readonly utterance: string;
      readonly attachments?: readonly IntentAttachment[] | undefined;
      readonly context: IntentContext;
    }
  | {
      readonly channel: 'structured';
      readonly value: unknown;
      readonly context: IntentContext;
    };

export interface IntentInterpreter {
  /** Which mode answered — recorded with the interpretation, per call (T22). */
  readonly mode: IntentMode;
  interpret(request: InterpretRequest): Promise<IntentInterpretation>;
}

export interface InterpreterOptions {
  readonly mode: IntentMode;
  /** Required in `model` mode; forbidden in `deterministic_only` (T22). */
  readonly pin?: ProviderPin | null | undefined;
  /** Required in `model` mode; forbidden in `deterministic_only` (T22). */
  readonly transport?: ModelTransport | undefined;
}

/**
 * Build the interpreter. Every misconfiguration here throws at construction —
 * startup, not first request — which is what "validated at startup" in T22 means
 * in practice: a deployment either boots knowing who may answer, or does not boot.
 */
export function createInterpreter(options: InterpreterOptions): IntentInterpreter {
  if (options.mode === 'model') {
    const { pin, transport } = options;
    if (pin === undefined || pin === null) {
      throw new IntentConfigError(
        'mode "model" requires a pinned provider: `pin` is missing, and a model endpoint nobody pinned is T22 with the door open',
      );
    }
    if (transport === undefined) {
      throw new IntentConfigError('mode "model" requires a transport that can answer');
    }
    // A swapped base URL or model id fails here, before the process serves a request.
    assertProviderPin(pin, transport.provider);

    return {
      mode: 'model',
      interpret: async (request): Promise<IntentInterpretation> => {
        if (request.channel === 'structured') {
          return interpretStructuredValue(request.value, request.context, STRUCTURED_SOURCE);
        }
        const input = IntentInput.safeParse({
          utterance: request.utterance,
          attachments: request.attachments ?? [],
        });
        if (!input.success) {
          return invalidInterpretation(schemaReason(input.error, 'INPUT_INVALID'), pin.model);
        }
        // Transport failures propagate (see the file header): an outage is not an
        // interpretation, and this call has no arm for one.
        const text = await transport.complete(input.data);
        return interpretModelOutput(text, request.context, pin.model);
      },
    };
  }

  if (options.pin !== undefined && options.pin !== null) {
    throw new IntentConfigError(
      'mode "deterministic_only" must not configure a provider: T22 says this mode bypasses the model entirely, and a configured provider is one that might still be called',
    );
  }
  if (options.transport !== undefined) {
    throw new IntentConfigError('mode "deterministic_only" must not carry a transport');
  }

  return {
    mode: 'deterministic_only',
    interpret: async (request): Promise<IntentInterpretation> =>
      request.channel === 'structured'
        ? interpretStructuredValue(request.value, request.context, STRUCTURED_SOURCE)
        : // `deterministic_only` is the honest thing to record: no model exists in
          // this deployment to name, and the request asked for one anyway.
          invalidInterpretation('MODEL_CHANNEL_DISABLED', 'deterministic_only'),
  };
}

/** The type `IntentInput` declares, for callers that want to name it. */
export type ParsedIntentInput = z.infer<typeof IntentInput>;
