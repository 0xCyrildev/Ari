/**
 * `@ari/intent-engine` — the LLM boundary (ASSUMPTIONS A5, ARCHITECTURE §13).
 *
 * One interface, one union, and the registries that turn claims into values.
 * Nothing outside this package needs the model's text: `interpret` returns
 * `IntentInterpretation` from `@ari/schemas`, and that is the only shape any
 * caller — route, approval view, test — ever holds.
 */

export {
  Contact,
  IntentContext,
  IntentContextError,
  RegisteredAsset,
  parseContext,
} from './context.js';
export { ModelTransferOutput } from './output.js';
export {
  STRUCTURED_SOURCE,
  interpretModelOutput,
  interpretStructuredValue,
  invalidInterpretation,
  notUserStated,
  schemaReason,
} from './interpret.js';
export {
  IntentConfigError,
  ProviderPin,
  assertProviderPin,
  type IntentMode,
} from './config.js';
export {
  createInterpreter,
  type IntentAttachment,
  type IntentInterpreter,
  type IntentModelCall,
  type InterpretRequest,
  type InterpreterOptions,
  type ModelTransport,
  type ParsedIntentInput,
} from './interpreter.js';
export {
  CandidateConstructionError,
  candidateFrom,
  type CandidateCommon,
} from './candidate.js';
